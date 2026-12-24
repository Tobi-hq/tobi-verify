import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type {
  SecurityViolationKind,
  WorkspaceSecurityReport,
  WorkspaceViolation,
} from '../types/index.js';

export interface PathGuardOptions {
  projectConfigDir?: string;
  hostDataDir?: string;
  allowNonExistent?: boolean;
  allowInternalSymlinks?: boolean;
}

export interface ScanWorkspaceOptions {
  rejectHardlinks?: boolean;
  allowInternalSymlinks?: boolean;
  projectConfigDir?: string;
  hostDataDir?: string;
  throwOnViolation?: boolean;
}

export class WorkspaceSecurityError extends Error {
  readonly code = 'ERR_WORKSPACE_SECURITY';
  readonly violations: WorkspaceViolation[];

  constructor(violations: WorkspaceViolation[], message?: string) {
    const summary =
      message ??
      `Workspace security check failed (${violations.length} violation${violations.length === 1 ? '' : 's'}): ${violations.map((v) => `${v.kind}:${v.path}`).join(', ')}`;
    super(summary);
    this.name = 'WorkspaceSecurityError';
    this.violations = violations;
  }
}

/**
 * Resolves the active host data directory (TOBI_VERIFY_HOME override, Windows LOCALAPPDATA,
 * or ~/.local/share/tobi-verify).
 */
export function resolveHostDataDir(hostDataDir?: string): string {
  if (hostDataDir && hostDataDir.trim().length > 0) {
    return path.resolve(hostDataDir);
  }
  const envOverride = process.env.TOBI_VERIFY_HOME;
  if (envOverride && envOverride.trim().length > 0) {
    return path.resolve(envOverride);
  }
  if (process.platform === 'win32') {
    const localAppData =
      process.env.LOCALAPPDATA ?? path.join(os.homedir(), 'AppData', 'Local');
    return path.join(localAppData, 'tobi-verify');
  }
  return path.join(os.homedir(), '.local', 'share', 'tobi-verify');
}

/**
 * Returns all sensitive host data directory paths that cleanroom sandboxes and
 * fs-guard must always block (both active override and default ~/.local/share/tobi-verify).
 */
export function resolveAllHostDataDirs(hostDataDir?: string): string[] {
  const candidates = new Set<string>();
  candidates.add(resolveHostDataDir(hostDataDir));
  candidates.add(path.join(os.homedir(), '.local', 'share', 'tobi-verify'));
  if (process.env.TOBI_VERIFY_HOME && process.env.TOBI_VERIFY_HOME.trim().length > 0) {
    candidates.add(path.resolve(process.env.TOBI_VERIFY_HOME));
  }
  if (process.env.LOCALAPPDATA && process.env.LOCALAPPDATA.trim().length > 0) {
    candidates.add(path.join(path.resolve(process.env.LOCALAPPDATA), 'tobi-verify'));
  }
  return Array.from(candidates);
}

function normalizeForCompare(p: string): string {
  const resolved = path.resolve(p);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

/**
 * Returns true if candidate === parent or candidate is strictly beneath parent.
 */
export function isPathInside(parentDir: string, candidatePath: string): boolean {
  const parent = normalizeForCompare(parentDir);
  const candidate = normalizeForCompare(candidatePath);
  if (candidate === parent) return true;
  const prefix = parent.endsWith(path.sep) ? parent : parent + path.sep;
  return candidate.startsWith(prefix);
}

function hasTobiVerifySegment(targetPath: string): boolean {
  const parts = path.resolve(targetPath).split(path.sep);
  return parts.some((seg) =>
    process.platform === 'win32' ? seg.toLowerCase() === '.tobi-verify' : seg === '.tobi-verify',
  );
}

async function resolveSensitiveDirs(
  projectConfigDir?: string,
  hostDataDir?: string,
): Promise<string[]> {
  const rawDirs = resolveAllHostDataDirs(hostDataDir);
  if (projectConfigDir) {
    rawDirs.push(path.resolve(projectConfigDir));
  }
  const expanded = new Set<string>();
  for (const d of rawDirs) {
    expanded.add(path.resolve(d));
    try {
      expanded.add(await fs.realpath(d));
    } catch {
      // Directory may not exist yet; lexical path is still guarded.
    }
  }
  return Array.from(expanded);
}

function checkSensitivePath(
  candidatePath: string,
  sensitiveDirs: string[],
): string | null {
  if (hasTobiVerifySegment(candidatePath)) {
    return 'Access to .tobi-verify directory is forbidden';
  }
  for (const sDir of sensitiveDirs) {
    if (isPathInside(sDir, candidatePath)) {
      return `Access to sensitive host/project directory (${sDir}) is forbidden`;
    }
  }
  return null;
}

function makeViolation(
  kind: SecurityViolationKind,
  filePath: string,
  message: string,
  target?: string,
): WorkspaceViolation {
  return target !== undefined
    ? { kind, path: filePath, target, message }
    : { kind, path: filePath, message };
}

/**
 * Resolves a symlink chain component-by-component starting from linkPath without
 * blindly following symlinks outside rootDirs. Catches broken escaping symlinks,
 * multi-hop symlink escapes, symlink loops, and sensitive directory targets.
 */
async function validateSymlinkTarget(
  linkPath: string,
  rootResolved: string,
  rootReal: string,
  sensitiveDirs: string[],
): Promise<{ safe: boolean; reason?: string; target?: string }> {
  let current = linkPath;
  const visited = new Set<string>();

  for (let depth = 0; depth < 40; depth++) {
    if (visited.has(current)) {
      return { safe: false, reason: 'Symlink loop detected', target: current };
    }
    visited.add(current);

    let rawTarget: string;
    try {
      rawTarget = await fs.readlink(current);
    } catch (err) {
      return {
        safe: false,
        reason: `Unable to read symlink target: ${(err as Error).message}`,
      };
    }

    if (rawTarget.includes('\0')) {
      return { safe: false, reason: 'Null byte in symlink target', target: rawTarget };
    }

    const nextCandidate = path.isAbsolute(rawTarget)
      ? path.resolve(rawTarget)
      : path.resolve(path.dirname(current), rawTarget);

    const sensitiveReason = checkSensitivePath(nextCandidate, sensitiveDirs);
    if (sensitiveReason) {
      return { safe: false, reason: sensitiveReason, target: rawTarget };
    }

    const insideRoot =
      isPathInside(rootReal, nextCandidate) || isPathInside(rootResolved, nextCandidate);
    if (!insideRoot) {
      return {
        safe: false,
        reason: `Symlink target "${rawTarget}" resolves to "${nextCandidate}" outside workspace root`,
        target: rawTarget,
      };
    }

    // Check intermediate path components of nextCandidate within root in case an ancestor is a symlink
    const baseForWalk = isPathInside(rootReal, nextCandidate) ? rootReal : rootResolved;
    const rel = path.relative(baseForWalk, nextCandidate);
    const segments = rel ? rel.split(path.sep).filter(Boolean) : [];
    let walk = baseForWalk;
    let hopped = false;

    for (const seg of segments) {
      walk = path.join(walk, seg);
      try {
        const st = await fs.lstat(walk);
        if (st.isSymbolicLink()) {
          current = walk;
          hopped = true;
          break;
        }
      } catch {
        // Broken symlink inside workspace: lexical target is already verified inside root & non-sensitive.
        return { safe: true, target: rawTarget };
      }
    }

    if (!hopped) {
      return { safe: true, target: rawTarget };
    }
  }

  return { safe: false, reason: 'Symlink resolution depth exceeded (possible loop)' };
}

/**
 * Verifies that `targetPath` is strictly contained within `rootDir`, does not
 * traverse `..` into `.tobi-verify` or host data directories, and does not follow
 * any symlink/magiclink escape or special device file.
 * Mimics `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)` using component-wise `lstat`.
 */
export async function assertPathWithinRoot(
  rootDir: string,
  targetPath: string,
  opts?: PathGuardOptions,
): Promise<string> {
  if (!rootDir || rootDir.includes('\0') || targetPath.includes('\0')) {
    throw new WorkspaceSecurityError([
      makeViolation('path_escape', targetPath, 'Invalid empty or null-byte path'),
    ]);
  }

  const rootResolved = path.resolve(rootDir);
  let rootReal: string;
  try {
    rootReal = await fs.realpath(rootResolved);
  } catch (err) {
    throw new WorkspaceSecurityError([
      makeViolation(
        'path_escape',
        rootDir,
        `Workspace root does not exist or cannot be resolved: ${(err as Error).message}`,
      ),
    ]);
  }

  const sensitiveDirs = await resolveSensitiveDirs(opts?.projectConfigDir, opts?.hostDataDir);

  const resolvedTarget = path.isAbsolute(targetPath)
    ? path.resolve(targetPath)
    : path.resolve(rootResolved, targetPath);

  const sensitiveReason = checkSensitivePath(resolvedTarget, sensitiveDirs);
  if (sensitiveReason) {
    throw new WorkspaceSecurityError([
      makeViolation('sensitive_dir_access', targetPath, sensitiveReason, resolvedTarget),
    ]);
  }

  const lexicallyInside =
    isPathInside(rootResolved, resolvedTarget) || isPathInside(rootReal, resolvedTarget);
  if (!lexicallyInside) {
    throw new WorkspaceSecurityError([
      makeViolation(
        'path_escape',
        targetPath,
        `Path "${targetPath}" resolves to "${resolvedTarget}" outside workspace root "${rootResolved}"`,
        resolvedTarget,
      ),
    ]);
  }

  const baseRoot = isPathInside(rootReal, resolvedTarget) ? rootReal : rootResolved;
  const rel = path.relative(baseRoot, resolvedTarget);
  const segments = rel ? rel.split(path.sep).filter(Boolean) : [];

  let current = rootReal;
  for (const seg of segments) {
    if (seg === '.tobi-verify') {
      throw new WorkspaceSecurityError([
        makeViolation(
          'sensitive_dir_access',
          targetPath,
          'Access to .tobi-verify directory is forbidden',
        ),
      ]);
    }

    current = path.join(current, seg);
    let st;
    try {
      st = await fs.lstat(current);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT' && opts?.allowNonExistent !== false) {
        return resolvedTarget;
      }
      throw new WorkspaceSecurityError([
        makeViolation(
          'path_escape',
          targetPath,
          `Path component "${current}" could not be stat'd: ${(err as Error).message}`,
        ),
      ]);
    }

    if (st.isSymbolicLink()) {
      if (opts?.allowInternalSymlinks === false) {
        throw new WorkspaceSecurityError([
          makeViolation('symlink_escape', current, 'Symlinks are disabled in workspace path guard'),
        ]);
      }
      const check = await validateSymlinkTarget(current, rootResolved, rootReal, sensitiveDirs);
      if (!check.safe) {
        throw new WorkspaceSecurityError([
          makeViolation(
            'symlink_escape',
            current,
            check.reason ?? 'Symlink escapes workspace root',
            check.target,
          ),
        ]);
      }
    } else if (st.isFIFO()) {
      throw new WorkspaceSecurityError([
        makeViolation('fifo_detected', current, 'FIFO named pipe is not permitted in workspace'),
      ]);
    } else if (st.isSocket()) {
      throw new WorkspaceSecurityError([
        makeViolation('socket_detected', current, 'Unix socket is not permitted in workspace'),
      ]);
    } else if (st.isBlockDevice() || st.isCharacterDevice()) {
      throw new WorkspaceSecurityError([
        makeViolation('device_detected', current, 'Block/character device is not permitted in workspace'),
      ]);
    }
  }

  try {
    const realTarget = await fs.realpath(resolvedTarget);
    const realSensitive = checkSensitivePath(realTarget, sensitiveDirs);
    if (realSensitive) {
      throw new WorkspaceSecurityError([
        makeViolation('sensitive_dir_access', targetPath, realSensitive, realTarget),
      ]);
    }
    if (!isPathInside(rootReal, realTarget)) {
      throw new WorkspaceSecurityError([
        makeViolation(
          'symlink_escape',
          targetPath,
          `Resolved realpath "${realTarget}" escapes workspace root "${rootReal}"`,
          realTarget,
        ),
      ]);
    }
    return realTarget;
  } catch (err) {
    if (err instanceof WorkspaceSecurityError) throw err;
    if (opts?.allowNonExistent !== false) {
      return resolvedTarget;
    }
    throw new WorkspaceSecurityError([
      makeViolation('path_escape', targetPath, (err as Error).message),
    ]);
  }
}

/**
 * Recursively inspects a workspace directory using `lstat` (never blindly following
 * symlinks) to detect escaping symlinks, hard links, FIFOs, sockets, and block/char devices.
 */
export async function scanWorkspaceSecurity(
  rootDir: string,
  opts?: ScanWorkspaceOptions,
): Promise<WorkspaceSecurityReport> {
  const rejectHardlinks = opts?.rejectHardlinks ?? true;
  const allowInternalSymlinks = opts?.allowInternalSymlinks ?? true;

  const rootResolved = path.resolve(rootDir);
  const rootReal = await fs.realpath(rootResolved);
  const sensitiveDirs = await resolveSensitiveDirs(opts?.projectConfigDir, opts?.hostDataDir);

  const violations: WorkspaceViolation[] = [];
  let scannedFiles = 0;

  const inodeTracker = new Map<
    string,
    { nlink: number; paths: string[]; allInGit: boolean }
  >();

  async function walk(dir: string): Promise<void> {
    const entries = await fs.readdir(dir);
    for (const entryName of entries) {
      const fullPath = path.join(dir, entryName);
      const relPath = path.relative(rootReal, fullPath);
      const st = await fs.lstat(fullPath);
      scannedFiles++;

      if (st.isSymbolicLink()) {
        const check = await validateSymlinkTarget(fullPath, rootResolved, rootReal, sensitiveDirs);
        if (!check.safe || !allowInternalSymlinks) {
          violations.push(
            makeViolation(
              'symlink_escape',
              fullPath,
              check.reason ?? 'Symlink is not permitted inside cleanroom workspace',
              check.target,
            ),
          );
        }
        continue;
      }

      if (st.isFIFO()) {
        violations.push(
          makeViolation('fifo_detected', fullPath, `FIFO named pipe detected at ${relPath}`),
        );
        continue;
      }

      if (st.isSocket()) {
        violations.push(
          makeViolation('socket_detected', fullPath, `Socket file detected at ${relPath}`),
        );
        continue;
      }

      if (st.isBlockDevice() || st.isCharacterDevice()) {
        violations.push(
          makeViolation(
            'device_detected',
            fullPath,
            `Block/character device detected at ${relPath}`,
          ),
        );
        continue;
      }

      if (st.isDirectory()) {
        await walk(fullPath);
        continue;
      }

      if (st.isFile() && st.nlink > 1) {
        const inGit =
          relPath === '.git' || relPath.startsWith(`.git${path.sep}`);
        const key = `${st.dev}:${st.ino}`;
        const existing = inodeTracker.get(key);
        if (existing) {
          existing.paths.push(fullPath);
          existing.allInGit = existing.allInGit && inGit;
        } else {
          inodeTracker.set(key, {
            nlink: st.nlink,
            paths: [fullPath],
            allInGit: inGit,
          });
        }
      }
    }
  }

  await walk(rootReal);

  if (rejectHardlinks) {
    for (const info of inodeTracker.values()) {
      const hasExternalLink = info.paths.length < info.nlink;
      if (hasExternalLink) {
        // Hardlink points to at least one file outside rootReal — always block, even in .git
        for (const p of info.paths) {
          violations.push(
            makeViolation(
              'hardlink_detected',
              p,
              `External hardlink detected (nlink=${info.nlink}, links inside workspace=${info.paths.length})`,
            ),
          );
        }
      } else if (!info.allInGit) {
        // Non-.git regular file with nlink > 1 inside workspace
        for (const p of info.paths) {
          violations.push(
            makeViolation(
              'hardlink_detected',
              p,
              `Hardlinked file detected in workspace (nlink=${info.nlink})`,
            ),
          );
        }
      }
    }
  }

  const report: WorkspaceSecurityReport = {
    clean: violations.length === 0,
    rootDir: rootResolved,
    scannedFiles,
    violations,
  };

  if (opts?.throwOnViolation && !report.clean) {
    throw new WorkspaceSecurityError(violations);
  }

  return report;
}

/**
 * Convenience wrapper around `scanWorkspaceSecurity` that throws `WorkspaceSecurityError`
 * if any violation is detected.
 */
export async function assertWorkspaceSecure(
  rootDir: string,
  opts?: Omit<ScanWorkspaceOptions, 'throwOnViolation'>,
): Promise<WorkspaceSecurityReport> {
  return scanWorkspaceSecurity(rootDir, { ...opts, throwOnViolation: true });
}
