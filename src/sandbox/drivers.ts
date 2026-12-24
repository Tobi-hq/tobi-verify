import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import type { SandboxDriverKind, SandboxDriverProbe } from '../types/index.js';
import { resolveAllHostDataDirs } from './fs-guard.js';

const execFileAsync = promisify(execFile);

export class SandboxUnavailableError extends Error {
  readonly code = 'ERR_SANDBOX_UNAVAILABLE';
  readonly driver: SandboxDriverKind;
  readonly reason: string;

  constructor(driver: SandboxDriverKind, reason: string) {
    super(
      `OS sandbox driver "${driver}" is unavailable (${reason}). Failing closed; pass allowUnsandboxed (--allow-unsandboxed) only for local development.`,
    );
    this.name = 'SandboxUnavailableError';
    this.driver = driver;
    this.reason = reason;
  }
}

export interface SeatbeltProfileOptions {
  workspaceDir: string;
  tmpDir: string;
  homeDir?: string;
  projectConfigDir?: string;
  projectVerifyDir?: string;
  hostDataDir?: string;
  hostDataDirs?: string[];
  allowReadPaths?: string[];
  allowWritePaths?: string[];
}

export interface BwrapCommandOptions {
  workspaceDir: string;
  tmpDir: string;
  homeDir?: string;
  projectConfigDir?: string;
  hostDataDir?: string;
  command: string;
  args?: string[];
  cwd?: string;
}

export interface WindowsAppContainerSpec {
  driver: 'win32-appcontainer-jobobject';
  containerName: string;
  capabilities: [];
  jobObjectFlags: string[];
  handleAllowlist: string[];
  deniedPaths: string[];
  command: string;
  args: string[];
  cwd: string;
  env: Record<string, string>;
}

function escapeSeatbeltString(input: string): string {
  return input.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function safeRealpathSync(target: string): string {
  const resolved = path.resolve(target);
  try {
    return fsSync.realpathSync(resolved);
  } catch {
    // Walk up until an existing ancestor can be realpath'd so symlinks like /var -> /private/var
    // are still resolved even when the leaf directory does not exist yet.
    let current = resolved;
    const suffix: string[] = [];
    while (true) {
      const parent = path.dirname(current);
      if (parent === current) {
        return resolved;
      }
      suffix.unshift(path.basename(current));
      current = parent;
      try {
        const realAncestor = fsSync.realpathSync(current);
        return path.join(realAncestor, ...suffix);
      } catch {
        // Keep walking up.
      }
    }
  }
}

function addExecPathReadRoots(readOnlySubpaths: Set<string>): void {
  const execReal = safeRealpathSync(process.execPath);
  const execDir = path.dirname(execReal);
  const homeRoot = safeRealpathSync(process.env.HOME ?? '/Users');
  if (execDir !== '/' && execDir !== homeRoot) {
    readOnlySubpaths.add(execDir);
    const parent = path.dirname(execDir);
    const segments = parent.split(path.sep).filter(Boolean);
    // Include runtime prefix (e.g. ~/.nvm/versions/node/v22.x) when nested outside system dirs
    if (
      path.basename(execDir) === 'bin' &&
      segments.length >= 3 &&
      parent !== '/' &&
      parent !== homeRoot
    ) {
      readOnlySubpaths.add(parent);
    }
  }
}

function collectAutoVerifyDirs(workspaceRaw: string, workspaceReal: string): string[] {
  const dirs: string[] = [];
  for (const base of [workspaceReal, workspaceRaw]) {
    let current = base;
    for (let depth = 0; depth < 3; depth++) {
      if (current === '/' || current === path.dirname(current)) break;
      const candidate = path.join(current, '.tobi-verify');
      if (depth <= 1 || fsSync.existsSync(candidate)) {
        dirs.push(candidate);
      }
      current = path.dirname(current);
    }
  }
  return dirs;
}

/**
 * Generates a strict deny-default macOS Seatbelt SBPL profile:
 * - Denies all network access (`(deny network*)`)
 * - Allows read-only access to workspace and trusted system runtimes
 * - Allows read-write ONLY to isolated TMPDIR & HOME
 * - Explicitly denies `<project>/.tobi-verify` and host data dir (`~/.local/share/tobi-verify` / `TOBI_VERIFY_HOME`)
 */
export function generateSeatbeltProfile(opts: SeatbeltProfileOptions): string {
  const workspaceRaw = path.resolve(opts.workspaceDir);
  const workspaceReal = safeRealpathSync(workspaceRaw);
  const tmpRaw = path.resolve(opts.tmpDir);
  const tmpReal = safeRealpathSync(tmpRaw);
  const homeRaw = path.resolve(opts.homeDir ?? opts.tmpDir);
  const homeReal = safeRealpathSync(homeRaw);

  const readOnlySubpaths = new Set<string>([
    workspaceReal,
    workspaceRaw,
    '/System',
    '/usr/lib',
    '/usr/share',
    '/usr/bin',
    '/usr/sbin',
    '/bin',
    '/sbin',
    '/Library/Apple',
    '/Library/Frameworks',
    '/Library/Developer',
    '/usr/local',
    '/opt/homebrew',
    '/private/etc',
    '/private/var/db/dyld',
    '/private/var/db/timezone',
    '/etc',
  ]);
  addExecPathReadRoots(readOnlySubpaths);
  for (const extra of opts.allowReadPaths ?? []) {
    readOnlySubpaths.add(path.resolve(extra));
    readOnlySubpaths.add(safeRealpathSync(extra));
  }

  const readWriteSubpaths = new Set<string>([tmpReal, tmpRaw, homeReal, homeRaw]);
  for (const extra of opts.allowWritePaths ?? []) {
    readWriteSubpaths.add(path.resolve(extra));
    readWriteSubpaths.add(safeRealpathSync(extra));
  }

  const deniedSubpaths = new Set<string>();
  for (const autoVerify of collectAutoVerifyDirs(workspaceRaw, workspaceReal)) {
    deniedSubpaths.add(path.resolve(autoVerify));
    deniedSubpaths.add(safeRealpathSync(autoVerify));
  }
  for (const explicitCfg of [opts.projectConfigDir, opts.projectVerifyDir]) {
    if (explicitCfg) {
      deniedSubpaths.add(path.resolve(explicitCfg));
      deniedSubpaths.add(safeRealpathSync(explicitCfg));
    }
  }
  for (const hostDir of [
    ...resolveAllHostDataDirs(opts.hostDataDir),
    ...(opts.hostDataDirs ?? []),
  ]) {
    deniedSubpaths.add(path.resolve(hostDir));
    deniedSubpaths.add(safeRealpathSync(hostDir));
  }

  const roLines = Array.from(readOnlySubpaths)
    .map((p) => `  (subpath "${escapeSeatbeltString(p)}")`)
    .join('\n');

  const rwLines = Array.from(readWriteSubpaths)
    .map((p) => `  (subpath "${escapeSeatbeltString(p)}")`)
    .join('\n');

  const denyLines = Array.from(deniedSubpaths)
    .map((p) => `  (subpath "${escapeSeatbeltString(p)}")`)
    .join('\n');

  return [
    '(version 1)',
    '(deny default)',
    '',
    ';; Allow process execution, fork, signals within sandbox, and dyld/runtime primitives',
    '(allow process-exec)',
    '(allow process-fork)',
    '(allow signal (target same-sandbox))',
    '(allow sysctl-read)',
    '(allow mach-lookup)',
    '(allow mach-register (local-name-prefix ""))',
    '(allow ipc-posix-shm*)',
    '(allow system-fcntl)',
    '(allow system-mac-syscall)',
    '(allow syscall-mig)',
    '(allow file-read-metadata)',
    '(allow file-test-existence)',
    '(allow file-map-executable)',
    '',
    ';; Read-only access to workspace, "/" (dyld openat root), and trusted system toolchains',
    '(allow file-read*',
    '  (literal "/")',
    roLines,
    '  (literal "/dev/null")',
    '  (literal "/dev/urandom")',
    '  (literal "/dev/random")',
    '  (literal "/dev/zero")',
    '  (literal "/dev/tty")',
    '  (literal "/dev/dtracehelper")',
    '  (subpath "/dev/fd")',
    ')',
    '',
    ';; Allow writing to standard character device sinks and inherited file descriptors',
    '(allow file-write-data',
    '  (literal "/dev/null")',
    '  (literal "/dev/zero")',
    '  (literal "/dev/dtracehelper")',
    '  (subpath "/dev/fd")',
    ')',
    '',
    ';; Read-write ONLY inside isolated TMPDIR and HOME',
    '(allow file-read* file-write*',
    rwLines,
    ')',
    '',
    ';; Hard Invariant 1: Deny all network access',
    '(deny network*)',
    '',
    ';; Explicit late-bound DENY for .tobi-verify and host data dir (wins over broader allows)',
    '(deny file-read* file-read-metadata file-test-existence file-write*',
    '  (regex #"^.*/\\.tobi-verify(/.*)?$")',
    denyLines,
    ')',
    '',
  ].join('\n');
}

/**
 * Builds the `sandbox-exec` invocation for macOS Seatbelt.
 */
export function buildSeatbeltCommand(
  opts: SeatbeltProfileOptions & {
    command: string;
    args?: string[];
    profileFilePath?: string;
  },
): { command: string; args: string[]; profile: string } {
  const profile = generateSeatbeltProfile(opts);
  const flagArgs = opts.profileFilePath
    ? ['-f', opts.profileFilePath]
    : ['-p', profile];
  return {
    command: 'sandbox-exec',
    args: [...flagArgs, opts.command, ...(opts.args ?? [])],
    profile,
  };
}

/**
 * Builds the zero-daemon Linux `bubblewrap` (`bwrap`) command with `--unshare-net`,
 * `--die-with-parent`, read-only system/workspace binds, and writable isolated TMPDIR.
 */
export function buildBwrapCommand(
  opts: BwrapCommandOptions,
): { command: string; args: string[] } {
  const workspaceAbs = path.resolve(opts.workspaceDir);
  const tmpAbs = path.resolve(opts.tmpDir);
  const homeAbs = path.resolve(opts.homeDir ?? opts.tmpDir);
  const cwdAbs = path.resolve(opts.cwd ?? workspaceAbs);

  const bwrapArgs: string[] = [
    '--unshare-net',
    '--unshare-pid',
    '--unshare-ipc',
    '--unshare-uts',
    '--die-with-parent',
    '--new-session',
    '--ro-bind',
    '/usr',
    '/usr',
    '--ro-bind-try',
    '/bin',
    '/bin',
    '--ro-bind-try',
    '/lib',
    '/lib',
    '--ro-bind-try',
    '/lib64',
    '/lib64',
    '--ro-bind-try',
    '/etc',
    '/etc',
    '--ro-bind-try',
    '/opt',
    '/opt',
    '--proc',
    '/proc',
    '--dev',
    '/dev',
    '--ro-bind',
    workspaceAbs,
    workspaceAbs,
    '--bind',
    tmpAbs,
    '/tmp',
    '--bind',
    tmpAbs,
    tmpAbs,
    '--bind',
    homeAbs,
    homeAbs,
  ];

  // Mask <workspace>/.tobi-verify and any explicit projectConfigDir / hostDataDir inside sandbox when present
  const wsTobiVerify = path.join(workspaceAbs, '.tobi-verify');
  if (fsSync.existsSync(wsTobiVerify)) {
    bwrapArgs.push('--tmpfs', wsTobiVerify);
  }
  if (opts.projectConfigDir) {
    const cfgAbs = path.resolve(opts.projectConfigDir);
    if (cfgAbs !== wsTobiVerify && fsSync.existsSync(cfgAbs)) {
      bwrapArgs.push('--tmpfs', cfgAbs);
    }
  }
  for (const hostDir of resolveAllHostDataDirs(opts.hostDataDir)) {
    if (
      (hostDir.startsWith(homeAbs) || hostDir.startsWith(workspaceAbs)) &&
      fsSync.existsSync(hostDir)
    ) {
      bwrapArgs.push('--tmpfs', hostDir);
    }
  }

  bwrapArgs.push('--chdir', cwdAbs, '--', opts.command, ...(opts.args ?? []));

  return {
    command: 'bwrap',
    args: bwrapArgs,
  };
}

/**
 * Generates a Windows AppContainer (zero capabilities) + Job Object
 * (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) execution specification.
 */
export function buildWindowsAppContainerSpec(opts: {
  workspaceDir: string;
  tmpDir: string;
  homeDir?: string;
  projectConfigDir?: string;
  hostDataDir?: string;
  command: string;
  args?: string[];
  cwd?: string;
  env: Record<string, string>;
  workId?: string;
}): WindowsAppContainerSpec {
  const workspaceAbs = path.resolve(opts.workspaceDir);
  const tmpAbs = path.resolve(opts.tmpDir);
  const homeAbs = path.resolve(opts.homeDir ?? opts.tmpDir);
  const cwdAbs = path.resolve(opts.cwd ?? workspaceAbs);

  const deniedPaths = new Set<string>([
    path.join(workspaceAbs, '.tobi-verify'),
    ...resolveAllHostDataDirs(opts.hostDataDir),
  ]);
  if (opts.projectConfigDir) {
    deniedPaths.add(path.resolve(opts.projectConfigDir));
  }

  return {
    driver: 'win32-appcontainer-jobobject',
    containerName: `tobi-verify-${opts.workId ?? 'cleanroom'}`,
    capabilities: [],
    jobObjectFlags: [
      'JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE',
      'JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION',
      'JOB_OBJECT_LIMIT_BREAKAWAY_OK_DISABLED',
    ],
    handleAllowlist: [workspaceAbs, tmpAbs, homeAbs, 'stdin', 'stdout', 'stderr'],
    deniedPaths: Array.from(deniedPaths),
    command: opts.command,
    args: [...(opts.args ?? [])],
    cwd: cwdAbs,
    env: opts.env,
  };
}

/**
 * Reaps a Windows process tree via `taskkill /PID <pid> /T /F` fallback.
 */
export async function reapWindowsProcessTree(pid: number): Promise<void> {
  if (process.platform !== 'win32' || !Number.isInteger(pid) || pid <= 0) {
    return;
  }
  try {
    await execFileAsync('taskkill', ['/PID', String(pid), '/T', '/F'], {
      timeout: 5000,
    });
  } catch {
    // Process may already have exited.
  }
}

/**
 * Probes whether macOS Seatbelt (`sandbox-exec`) is actually permitted in the
 * current kernel context (detects nested sandbox blocks such as `sandbox_apply: Operation not permitted`).
 */
export async function probeMacosSeatbelt(): Promise<SandboxDriverProbe> {
  try {
    await execFileAsync(
      'sandbox-exec',
      ['-p', '(version 1)(allow default)', '/usr/bin/true'],
      { timeout: 3000 },
    );
    return {
      platform: 'darwin',
      preferredDriver: 'macos-seatbelt',
      available: true,
    };
  } catch (err) {
    const e = err as Error & { stderr?: string; code?: string | number };
    const detail = (e.stderr ?? e.message ?? 'unknown error').trim();
    return {
      platform: 'darwin',
      preferredDriver: 'macos-seatbelt',
      available: false,
      reason: detail,
    };
  }
}

/**
 * Probes whether Linux `bubblewrap` (`bwrap`) can create unprivileged user + network
 * namespaces, checking Ubuntu's `apparmor_restrict_unprivileged_userns` sysctl as well.
 */
export async function probeLinuxBwrap(): Promise<SandboxDriverProbe> {
  let sysctlHint = '';
  try {
    const val = (
      await fs.readFile('/proc/sys/kernel/apparmor_restrict_unprivileged_userns', 'utf8')
    ).trim();
    if (val === '1') {
      sysctlHint = 'apparmor_restrict_unprivileged_userns=1; ';
    }
  } catch {
    // Not present on non-Ubuntu / older kernels.
  }

  const trueBin = fsSync.existsSync('/bin/true') ? '/bin/true' : '/usr/bin/true';
  try {
    await execFileAsync(
      'bwrap',
      ['--unshare-net', '--ro-bind', '/', '/', trueBin],
      { timeout: 3000 },
    );
    return {
      platform: 'linux',
      preferredDriver: 'linux-bwrap',
      available: true,
    };
  } catch (err) {
    const e = err as Error & { stderr?: string };
    const detail = (e.stderr ?? e.message ?? 'bwrap probe failed').trim();
    return {
      platform: 'linux',
      preferredDriver: 'linux-bwrap',
      available: false,
      reason: `${sysctlHint}${detail}`,
    };
  }
}

/**
 * Probes whether Windows AppContainer + Job Object execution is available.
 * Fails closed until the native Win32 AppContainer + Job Object launcher is integrated.
 */
export async function probeWindowsAppContainer(): Promise<SandboxDriverProbe> {
  return {
    platform: 'win32',
    preferredDriver: 'win32-appcontainer-jobobject',
    available: false,
    reason:
      'Windows AppContainer + Job Object native launcher is not yet integrated; failing closed unless --allow-unsandboxed is explicitly passed.',
  };
}

/**
 * Detects the appropriate OS sandbox driver and verifies whether it works in the
 * current kernel context.
 */
export async function probeSandboxDriver(
  platform: NodeJS.Platform = process.platform,
): Promise<SandboxDriverProbe> {
  switch (platform) {
    case 'darwin':
      return probeMacosSeatbelt();
    case 'linux':
      return probeLinuxBwrap();
    case 'win32':
      return probeWindowsAppContainer();
    default:
      return {
        platform,
        preferredDriver: 'unsandboxed-dev',
        available: false,
        reason: `No kernel sandbox driver implemented for platform "${platform}"`,
      };
  }
}

/**
 * Shared effective sandbox driver selection used by both CleanroomRunner and Orchestrator.
 * Always prefers a live OS kernel sandbox (`macos-seatbelt` / `linux-bwrap`) when available,
 * even if `allowUnsandboxed: true` is passed. Falls back to `unsandboxed-dev` ONLY when
 * no OS sandbox driver is available AND `allowUnsandboxed: true`.
 */
export async function resolveEffectiveSandboxDriver(opts?: {
  allowUnsandboxed?: boolean;
  platform?: NodeJS.Platform;
  probe?: SandboxDriverProbe;
}): Promise<{ driver: SandboxDriverKind; probe: SandboxDriverProbe }> {
  const probe = opts?.probe ?? (await probeSandboxDriver(opts?.platform));
  if (probe.available && probe.preferredDriver !== 'win32-appcontainer-jobobject') {
    return { driver: probe.preferredDriver, probe };
  }
  if (opts?.allowUnsandboxed === true) {
    return { driver: 'unsandboxed-dev', probe };
  }
  const reason =
    probe.preferredDriver === 'win32-appcontainer-jobobject' && probe.available
      ? 'Windows AppContainer + Job Object native launcher is not yet integrated; failing closed unless --allow-unsandboxed is explicitly passed.'
      : (probe.reason ?? 'OS sandbox primitive unavailable');
  throw new SandboxUnavailableError(probe.preferredDriver, reason);
}
