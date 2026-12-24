import { spawn } from 'node:child_process';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type {
  CleanroomExecOptions,
  CleanroomExecResult,
  CleanroomKilledReason,
  SandboxDriverKind,
} from '../types/index.js';
import {
  buildBwrapCommand,
  buildSeatbeltCommand,
  reapWindowsProcessTree,
  resolveEffectiveSandboxDriver,
  SandboxUnavailableError,
} from './drivers.js';
import { buildCleanroomEnv } from './env.js';
import {
  assertPathWithinRoot,
  assertWorkspaceSecure,
  resolveAllHostDataDirs,
} from './fs-guard.js';

export const DEFAULT_TIMEOUT_MS = 30_000;
export const DEFAULT_MAX_CAPTURE_BYTES = 4 * 1024 * 1024; // 4 MiB ring buffer
export const DEFAULT_MAX_TOTAL_OUTPUT_BYTES = 64 * 1024 * 1024; // 64 MiB hard kill

interface StreamEntry {
  stream: 'stdout' | 'stderr';
  chunk: Buffer;
}

/**
 * Dual-stream byte ring buffer retaining the most recent `maxBytes` across
 * stdout and stderr without exceeding memory bounds during output floods.
 */
class DualStreamRingBuffer {
  private readonly maxBytes: number;
  private readonly entries: StreamEntry[] = [];
  private currentBytes = 0;
  truncated = false;

  constructor(maxBytes: number) {
    this.maxBytes = Math.max(0, maxBytes);
  }

  push(stream: 'stdout' | 'stderr', chunk: Buffer): void {
    if (chunk.length === 0) return;
    if (this.maxBytes === 0) {
      this.truncated = true;
      return;
    }

    if (chunk.length >= this.maxBytes) {
      this.entries.length = 0;
      const tail = chunk.subarray(chunk.length - this.maxBytes);
      this.entries.push({ stream, chunk: Buffer.from(tail) });
      this.currentBytes = tail.length;
      this.truncated = true;
      return;
    }

    this.entries.push({ stream, chunk: Buffer.from(chunk) });
    this.currentBytes += chunk.length;

    while (this.currentBytes > this.maxBytes && this.entries.length > 0) {
      this.truncated = true;
      const head = this.entries[0]!;
      const excess = this.currentBytes - this.maxBytes;
      if (head.chunk.length <= excess) {
        this.currentBytes -= head.chunk.length;
        this.entries.shift();
      } else {
        head.chunk = head.chunk.subarray(excess);
        this.currentBytes -= excess;
      }
    }
  }

  toStrings(): { stdout: string; stderr: string } {
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    for (const entry of this.entries) {
      if (entry.stream === 'stdout') {
        outChunks.push(entry.chunk);
      } else {
        errChunks.push(entry.chunk);
      }
    }
    return {
      stdout: Buffer.concat(outChunks).toString('utf8'),
      stderr: Buffer.concat(errChunks).toString('utf8'),
    };
  }
}

function killProcessGroupPosix(pid: number): void {
  if (!Number.isInteger(pid) || pid <= 0) return;
  try {
    process.kill(-pid, 'SIGKILL');
  } catch {
    // Group may already be empty / exited.
  }
  try {
    process.kill(pid, 'SIGKILL');
  } catch {
    // Leader may already be dead.
  }
}

async function reapTree(pid: number | undefined): Promise<void> {
  if (!pid || pid <= 0) return;
  if (process.platform === 'win32') {
    await reapWindowsProcessTree(pid);
  } else {
    killProcessGroupPosix(pid);
  }
}

export class CleanroomRunner {
  /**
   * Executes a command inside an OS-kernel Cleanroom sandbox (or `unsandboxed-dev` ONLY
   * when `allowUnsandboxed: true` is explicitly passed and no OS driver is available).
   */
  static async exec(opts: CleanroomExecOptions): Promise<CleanroomExecResult> {
    const startTime = Date.now();
    const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const maxCaptureBytes = opts.maxCaptureBytes ?? DEFAULT_MAX_CAPTURE_BYTES;
    const maxTotalOutputBytes = opts.maxTotalOutputBytes ?? DEFAULT_MAX_TOTAL_OUTPUT_BYTES;

    // 1. Pre-flight workspace security scan (symlinks, hardlinks, FIFOs, sockets, devices)
    await assertWorkspaceSecure(opts.workspaceDir, {
      rejectHardlinks: opts.rejectHardlinks ?? true,
      projectConfigDir: opts.projectConfigDir,
      hostDataDir: opts.hostDataDir,
    });

    const workspaceReal = await fs.realpath(path.resolve(opts.workspaceDir));

    // Auto-detect project .tobi-verify in workspace or parent directories when not explicitly passed
    let effectiveProjectConfigDir = opts.projectConfigDir;
    if (!effectiveProjectConfigDir) {
      let cursor = workspaceReal;
      for (let depth = 0; depth < 3; depth++) {
        if (cursor === '/' || cursor === path.dirname(cursor)) break;
        const candidate = path.join(cursor, '.tobi-verify');
        if (fsSync.existsSync(candidate)) {
          effectiveProjectConfigDir = candidate;
          break;
        }
        cursor = path.dirname(cursor);
      }
    }
    const allHostDataDirs = resolveAllHostDataDirs(opts.hostDataDir);

    // 2. Validate cwd (must stay within workspace and never enter .tobi-verify / hostDataDir)
    const effectiveCwd = opts.cwd
      ? await assertPathWithinRoot(workspaceReal, opts.cwd, {
          projectConfigDir: opts.projectConfigDir,
          hostDataDir: opts.hostDataDir,
          allowNonExistent: false,
        })
      : workspaceReal;

    // 3. Validate relative/path command does not traverse out or into .tobi-verify
    if (
      opts.command.includes('/') ||
      opts.command.includes('\\') ||
      opts.command.startsWith('.')
    ) {
      if (path.isAbsolute(opts.command)) {
        // Absolute system binaries (e.g. /usr/bin/true, node) are allowed as long as they don't touch .tobi-verify or hostDataDir
        const parts = path.resolve(opts.command).split(path.sep);
        if (parts.includes('.tobi-verify')) {
          await assertPathWithinRoot(workspaceReal, opts.command, {
            projectConfigDir: opts.projectConfigDir,
            hostDataDir: opts.hostDataDir,
          });
        }
      } else {
        await assertPathWithinRoot(workspaceReal, opts.command, {
          projectConfigDir: opts.projectConfigDir,
          hostDataDir: opts.hostDataDir,
        });
      }
    }

    // 4. Resolve effective OS sandbox driver (prefers real OS sandbox even if allowUnsandboxed=true;
    // fails closed unless allowUnsandboxed=true when OS sandbox is unavailable)
    const { driver: initialDriver } = await resolveEffectiveSandboxDriver({
      allowUnsandboxed: opts.allowUnsandboxed,
    });
    let activeDriver: SandboxDriverKind = initialDriver;

    // 5. Create isolated TMPDIR & HOME and build scrubbed cleanroom env
    const isolatedRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'tobi-verify-cleanroom-'));
    const isolatedRootReal = await fs.realpath(isolatedRoot);
    const isolatedTmp = path.join(isolatedRootReal, 'tmp');
    const isolatedHome = path.join(isolatedRootReal, 'home');

    try {
      await fs.mkdir(isolatedTmp, { mode: 0o700, recursive: true });
      await fs.mkdir(isolatedHome, { mode: 0o700, recursive: true });

      const cleanEnv = buildCleanroomEnv({
        tmpDir: isolatedTmp,
        homeDir: isolatedHome,
        extraEnvAllowlist: opts.extraEnvAllowlist,
      });

      let spawnCmd = opts.command;
      let spawnArgs = opts.args ? [...opts.args] : [];

      if (activeDriver === 'macos-seatbelt') {
        const profilePath = path.join(isolatedRootReal, 'seatbelt.sb');
        const sb = buildSeatbeltCommand({
          workspaceDir: workspaceReal,
          tmpDir: isolatedTmp,
          homeDir: isolatedHome,
          projectConfigDir: effectiveProjectConfigDir,
          projectVerifyDir: effectiveProjectConfigDir,
          hostDataDir: opts.hostDataDir,
          hostDataDirs: allHostDataDirs,
          command: opts.command,
          args: opts.args,
          profileFilePath: profilePath,
        });
        await fs.writeFile(profilePath, sb.profile, { mode: 0o600 });
        spawnCmd = sb.command;
        spawnArgs = sb.args;
      } else if (activeDriver === 'linux-bwrap') {
        const bw = buildBwrapCommand({
          workspaceDir: workspaceReal,
          tmpDir: isolatedTmp,
          homeDir: isolatedHome,
          projectConfigDir: effectiveProjectConfigDir,
          hostDataDir: opts.hostDataDir,
          command: opts.command,
          args: opts.args,
          cwd: effectiveCwd,
        });
        spawnCmd = bw.command;
        spawnArgs = bw.args;
      } else if (activeDriver === 'win32-appcontainer-jobobject') {
        // Never spawn an unsandboxed child while reporting win32-appcontainer-jobobject
        if (opts.allowUnsandboxed === true) {
          activeDriver = 'unsandboxed-dev';
        } else {
          throw new SandboxUnavailableError(
            'win32-appcontainer-jobobject',
            'Windows AppContainer + Job Object native launcher is not yet integrated; failing closed unless --allow-unsandboxed is explicitly passed.',
          );
        }
      }

      // 6. Spawn child in its own process group (POSIX detached: true) and enforce quotas
      return await new Promise<CleanroomExecResult>((resolve, reject) => {
        const child = spawn(spawnCmd, spawnArgs, {
          cwd: effectiveCwd,
          env: cleanEnv,
          detached: process.platform !== 'win32',
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
        });

        const ring = new DualStreamRingBuffer(maxCaptureBytes);
        let totalOutputBytes = 0;
        let killedReason: CleanroomKilledReason | undefined;
        let settled = false;
        let timeoutHandle: NodeJS.Timeout | undefined;
        let postExitTimer: NodeJS.Timeout | undefined;

        const clearTimers = () => {
          if (timeoutHandle) {
            clearTimeout(timeoutHandle);
            timeoutHandle = undefined;
          }
          if (postExitTimer) {
            clearTimeout(postExitTimer);
            postExitTimer = undefined;
          }
        };

        const triggerKill = (reason: CleanroomKilledReason) => {
          if (!killedReason) {
            killedReason = reason;
          }
          ring.truncated = ring.truncated || reason === 'stdout_quota_exceeded';
          child.stdout?.destroy();
          child.stderr?.destroy();
          void reapTree(child.pid);
        };

        if (timeoutMs > 0) {
          timeoutHandle = setTimeout(() => {
            triggerKill('timeout');
          }, timeoutMs);
        }

        const handleChunk = (stream: 'stdout' | 'stderr', data: Buffer | string) => {
          if (killedReason === 'stdout_quota_exceeded') return;
          const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
          totalOutputBytes += buf.length;
          if (totalOutputBytes > maxTotalOutputBytes) {
            ring.push(stream, buf);
            triggerKill('stdout_quota_exceeded');
            return;
          }
          ring.push(stream, buf);
        };

        child.stdout?.on('data', (chunk: Buffer) => handleChunk('stdout', chunk));
        child.stderr?.on('data', (chunk: Buffer) => handleChunk('stderr', chunk));

        // Pipe stdin if provided (e.g. secret holdout payload)
        if (child.stdin) {
          child.stdin.on('error', () => {
            // Child may exit before reading all stdin; ignore EPIPE.
          });
          if (opts.stdin !== undefined) {
            child.stdin.end(opts.stdin);
          } else {
            child.stdin.end();
          }
        }

        child.once('error', async (err) => {
          if (settled) return;
          settled = true;
          clearTimers();
          await reapTree(child.pid);
          reject(err);
        });

        // If a background grandchild inherited stdout/stderr, 'close' would hang until it dies.
        // Give pipes 50ms to flush after leader exit, then reap the entire process group.
        child.once('exit', () => {
          postExitTimer = setTimeout(() => {
            child.stdout?.destroy();
            child.stderr?.destroy();
            void reapTree(child.pid);
          }, 50);
        });

        child.once('close', async (code, signal) => {
          if (settled) return;
          settled = true;
          clearTimers();

          // Always reap the entire process group on completion to eliminate detached/background grandchildren
          await reapTree(child.pid);

          const { stdout, stderr } = ring.toStrings();
          const finalKilledReason: CleanroomKilledReason | undefined =
            killedReason ?? (signal ? 'signal' : undefined);

          resolve({
            driver: activeDriver,
            exit_code: code ?? (finalKilledReason ? 137 : 1),
            signal: signal ?? null,
            duration_ms: Date.now() - startTime,
            stdout,
            stderr,
            log_truncated: ring.truncated,
            total_output_bytes: totalOutputBytes,
            ...(finalKilledReason ? { killed_reason: finalKilledReason } : {}),
          });
        });
      });
    } finally {
      await fs.rm(isolatedRoot, { recursive: true, force: true }).catch(() => undefined);
    }
  }
}

export async function cleanroomExec(
  opts: CleanroomExecOptions,
): Promise<CleanroomExecResult> {
  return CleanroomRunner.exec(opts);
}
