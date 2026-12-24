import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

/**
 * Resolves the host-level data directory strictly outside any repository tree.
 * Precedence:
 * 1. Explicit overrideDir argument
 * 2. TOBI_VERIFY_HOME environment variable (for tests and custom host homes)
 * 3. Windows %LOCALAPPDATA%\tobi-verify
 * 4. ~/.local/share/tobi-verify
 */
export function getHostDataDir(overrideDir?: string): string {
  if (overrideDir && overrideDir.trim().length > 0) {
    return path.resolve(overrideDir.trim());
  }

  const envHome = process.env.TOBI_VERIFY_HOME;
  if (envHome && envHome.trim().length > 0) {
    return path.resolve(envHome.trim());
  }

  if (process.platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA?.trim();
    const base =
      localAppData && localAppData.length > 0
        ? localAppData
        : path.join(os.homedir(), 'AppData', 'Local');
    return path.join(base, 'tobi-verify');
  }

  return path.join(os.homedir(), '.local', 'share', 'tobi-verify');
}

export function getHostKeysDir(hostDir?: string): string {
  return path.join(getHostDataDir(hostDir), 'keys');
}

export function getHostPrivateKeyPath(hostDir?: string): string {
  return path.join(getHostKeysDir(hostDir), 'host-ed25519.key');
}

export function getHostPublicKeyPath(hostDir?: string): string {
  return path.join(getHostKeysDir(hostDir), 'host-ed25519.pub');
}

export function getHoldoutsRootDir(hostDir?: string): string {
  return path.join(getHostDataDir(hostDir), 'holdouts');
}

function assertSafeSegment(value: string, label: string): string {
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed === '.' ||
    trimmed === '..' ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    trimmed.includes('\0')
  ) {
    throw new Error(`Invalid ${label}: "${value}"`);
  }
  return trimmed;
}

export function getHoldoutsDir(repoId: string, hostDir?: string): string {
  const safeRepoId = assertSafeSegment(repoId, 'repoId');
  return path.join(getHoldoutsRootDir(hostDir), safeRepoId);
}

export function getProjectVerifyDir(projectDir: string): string {
  return path.join(path.resolve(projectDir), '.tobi-verify');
}

export function getProjectConfigPath(projectDir: string): string {
  return path.join(getProjectVerifyDir(projectDir), 'verify.json');
}

export function getProjectLockPath(projectDir: string): string {
  return path.join(getProjectVerifyDir(projectDir), 'verify.lock');
}

export function getBundlesRootDir(projectDir: string): string {
  return path.join(getProjectVerifyDir(projectDir), 'bundles');
}

/**
 * Normalizes a bundle ID into canonical `ev-<id>` form and computes the 2-char shard `<ab>`.
 */
export function normalizeBundleId(evId: string): { id: string; shard: string } {
  const trimmed = evId.trim();
  if (!/^(?:ev-)?[a-zA-Z0-9_-]+$/.test(trimmed)) {
    throw new Error(`Invalid evidence bundle id: "${evId}"`);
  }
  const id = trimmed.startsWith('ev-') ? trimmed : `ev-${trimmed}`;
  const suffix = id.slice(3).toLowerCase();
  if (suffix.length === 0) {
    throw new Error(`Invalid evidence bundle id (empty suffix): "${evId}"`);
  }
  const shard = suffix.slice(0, 2).padEnd(2, '0');
  return { id, shard };
}

export function getBundleShardDir(projectDir: string, evId: string): string {
  const { shard } = normalizeBundleId(evId);
  return path.join(getBundlesRootDir(projectDir), shard);
}

export function getBundleFilePath(projectDir: string, evId: string): string {
  const { id, shard } = normalizeBundleId(evId);
  return path.join(getBundlesRootDir(projectDir), shard, `${id}.dsse.json`);
}

export function getLegacyBundleArtifactsDir(projectDir: string, evId: string): string {
  return path.join(getBundleShardDir(projectDir, evId), 'artifacts');
}

export function getBundleArtifactsDir(projectDir: string, evId: string): string {
  const { id } = normalizeBundleId(evId);
  return path.join(getBundleShardDir(projectDir, evId), 'artifacts', id);
}

async function resolveCanonicalPath(targetPath: string): Promise<string> {
  const abs = path.resolve(targetPath);
  try {
    return await fs.realpath(abs);
  } catch (err) {
    const nodeErr = err as NodeJS.ErrnoException;
    if (nodeErr.code !== 'ENOENT') {
      throw err;
    }
    const parent = path.dirname(abs);
    if (parent === abs) {
      return abs;
    }
    const resolvedParent = await resolveCanonicalPath(parent);
    return path.join(resolvedParent, path.basename(abs));
  }
}

/**
 * Computes a deterministic SHA-256 repository identifier from the canonical realpath of projectDir.
 */
export async function computeRepoId(projectDir: string): Promise<string> {
  const canonical = await resolveCanonicalPath(projectDir);
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}
