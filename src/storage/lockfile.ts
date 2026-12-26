import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';

export interface LockOptions {
  timeoutMs?: number;
  staleMs?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
}

interface LockPayload {
  pid: number;
  acquiredAt: number;
  nonce: string;
}

const DEFAULT_TIMEOUT_MS = 60_000;
const DEFAULT_STALE_MS = 30_000;
const DEFAULT_BASE_DELAY_MS = 5;
const DEFAULT_MAX_DELAY_MS = 150;

const inProcessQueues = new Map<string, Promise<void>>();

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    // EPERM means process exists but belongs to another user.
    return code === 'EPERM';
  }
}

async function runWithInProcessMutex<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const previous = inProcessQueues.get(key) ?? Promise.resolve();
  let releaseCurrent!: () => void;
  const current = new Promise<void>((resolve) => {
    releaseCurrent = resolve;
  });
  const tail = previous.then(() => current);
  inProcessQueues.set(key, tail);

  await previous;
  try {
    return await fn();
  } finally {
    releaseCurrent();
    if (inProcessQueues.get(key) === tail) {
      inProcessQueues.delete(key);
    }
  }
}

async function tryReapStaleLock(lockPath: string, staleMs: number): Promise<boolean> {
  let stat: Awaited<ReturnType<typeof fs.lstat>>;
  let raw: string;
  try {
    stat = await fs.lstat(lockPath);
    raw = await fs.readFile(lockPath, 'utf8');
  } catch {
    return false;
  }

  const ageMs = Date.now() - stat.mtimeMs;
  let isStale = false;
  let parsed: Partial<LockPayload> | null = null;

  try {
    parsed = JSON.parse(raw) as Partial<LockPayload>;
  } catch {
    parsed = null;
  }

  if (
    parsed &&
    typeof parsed.pid === 'number' &&
    typeof parsed.acquiredAt === 'number' &&
    typeof parsed.nonce === 'string'
  ) {
    const heldMs = Date.now() - parsed.acquiredAt;
    if (heldMs > staleMs) {
      isStale = true;
    } else if (parsed.pid !== process.pid && !isProcessAlive(parsed.pid) && ageMs > 500) {
      isStale = true;
    }
  } else if (ageMs > staleMs) {
    isStale = true;
  }

  if (!isStale) {
    return false;
  }

  const reapPath = `${lockPath}.reap`;
  let reapHandle: fs.FileHandle | null = null;
  try {
    reapHandle = await fs.open(reapPath, 'wx', 0o600);
  } catch {
    return false;
  }

  try {
    const currentStat = await fs.lstat(lockPath);
    const currentRaw = await fs.readFile(lockPath, 'utf8');
    if (currentStat.ino === stat.ino && currentRaw === raw) {
      await fs.unlink(lockPath);
      return true;
    }
    return false;
  } catch {
    return false;
  } finally {
    await reapHandle.close().catch(() => {});
    await fs.unlink(reapPath).catch(() => {});
  }
}

async function releaseLock(lockPath: string, nonce: string): Promise<void> {
  try {
    const raw = await fs.readFile(lockPath, 'utf8');
    const parsed = JSON.parse(raw) as Partial<LockPayload>;
    if (parsed.nonce === nonce) {
      await fs.unlink(lockPath);
    }
  } catch {
    // Lock already released or reaped.
  }
}

/**
 * Serializes concurrent async and cross-process access using an atomic `wx` lockfile
 * with `{ pid, acquiredAt, nonce }` payload, stale-lock detection, and exponential+jitter backoff.
 */
export async function withProjectLock<T>(
  lockPath: string,
  fn: () => Promise<T>,
  opts: LockOptions = {},
): Promise<T> {
  const resolvedLockPath = path.resolve(lockPath);
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const staleMs = opts.staleMs ?? DEFAULT_STALE_MS;
  const baseDelayMs = opts.baseDelayMs ?? DEFAULT_BASE_DELAY_MS;
  const maxDelayMs = opts.maxDelayMs ?? DEFAULT_MAX_DELAY_MS;

  return runWithInProcessMutex(resolvedLockPath, async () => {
    const nonce = crypto.randomBytes(16).toString('hex');
    const deadline = Date.now() + timeoutMs;
    let attempt = 0;

    while (true) {
      await fs.mkdir(path.dirname(resolvedLockPath), { recursive: true });

      let handle: fs.FileHandle | null = null;
      try {
        handle = await fs.open(resolvedLockPath, 'wx', 0o600);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === 'ENOENT') {
          continue;
        }
        const isWinTransient = process.platform === 'win32' && (code === 'EPERM' || code === 'EACCES');
        if (code !== 'EEXIST' && !isWinTransient) {
          throw err;
        }

        const reaped = await tryReapStaleLock(resolvedLockPath, staleMs);
        if (reaped) {
          continue;
        }

        if (Date.now() >= deadline) {
          throw new Error(`Timed out after ${timeoutMs}ms waiting for lockfile: ${resolvedLockPath}`);
        }

        const expDelay = Math.min(maxDelayMs, baseDelayMs * Math.pow(2, Math.min(attempt, 6)));
        const jitter = Math.floor(Math.random() * Math.max(1, expDelay));
        const waitMs = Math.min(expDelay + jitter, Math.max(1, deadline - Date.now()));
        attempt += 1;
        await sleep(waitMs);
        continue;
      }

      try {
        const payload: LockPayload = {
          pid: process.pid,
          acquiredAt: Date.now(),
          nonce,
        };
        await handle.writeFile(JSON.stringify(payload) + '\n', 'utf8');
        await handle.sync().catch(() => {});
      } catch (writeErr) {
        await handle.close().catch(() => {});
        await fs.unlink(resolvedLockPath).catch(() => {});
        throw writeErr;
      }
      await handle.close();

      try {
        return await fn();
      } finally {
        await releaseLock(resolvedLockPath, nonce);
      }
    }
  });
}

/**
 * Atomically writes a file by writing to a sibling temp file, fsyncing, and renaming.
 */
export async function atomicWriteFile(
  filePath: string,
  data: string | Buffer | Uint8Array,
  mode?: number,
): Promise<void> {
  const resolvedPath = path.resolve(filePath);
  const dir = path.dirname(resolvedPath);
  await fs.mkdir(dir, { recursive: true });

  const tmpName = `.${path.basename(resolvedPath)}.tmp-${process.pid}-${crypto.randomBytes(8).toString('hex')}`;
  const tmpPath = path.join(dir, tmpName);
  const openMode = mode ?? 0o644;

  let handle: fs.FileHandle | null = null;
  try {
    handle = await fs.open(tmpPath, 'wx', openMode);
    if (typeof data === 'string') {
      await handle.writeFile(data, 'utf8');
    } else {
      await handle.writeFile(data);
    }
    await handle.sync();
    await handle.close();
    handle = null;

    if (mode !== undefined) {
      await fs.chmod(tmpPath, mode);
    }
    await fs.rename(tmpPath, resolvedPath);
  } catch (err) {
    if (handle) {
      await handle.close().catch(() => {});
    }
    await fs.unlink(tmpPath).catch(() => {});
    throw err;
  }
}
