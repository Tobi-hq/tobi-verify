import path from 'node:path';

export interface CleanroomEnvOptions {
  tmpDir: string;
  homeDir?: string;
  extraEnvAllowlist?: Record<string, string>;
  extraPathDirs?: string[];
  platform?: NodeJS.Platform;
}

/**
 * Exact environment variable names that must NEVER enter a cleanroom child process.
 */
export const FORBIDDEN_ENV_KEYS = new Set<string>([
  'ANTHROPIC_API_KEY',
  'OPENAI_API_KEY',
  'DEEPSEEK_API_KEY',
  'GOOGLE_API_KEY',
  'GEMINI_API_KEY',
  'OPENROUTER_API_KEY',
  'XAI_API_KEY',
  'MISTRAL_API_KEY',
  'COHERE_API_KEY',
  'AZURE_OPENAI_API_KEY',
  'AWS_ACCESS_KEY_ID',
  'AWS_SECRET_ACCESS_KEY',
  'AWS_SESSION_TOKEN',
  'AWS_PROFILE',
  'AWS_DEFAULT_PROFILE',
  'GOOGLE_APPLICATION_CREDENTIALS',
  'SSH_AUTH_SOCK',
  'SSH_AGENT_PID',
  'GPG_AGENT_INFO',
  'GITHUB_TOKEN',
  'GH_TOKEN',
  'NPM_TOKEN',
  'DOCKER_AUTH_CONFIG',
  'TOBI_VERIFY_HOME',
]);

const FORBIDDEN_KEY_PREFIXES = [
  'AWS_',
  'GCP_',
  'AZURE_',
  'TOBI_VERIFY_',
  'SSH_',
  'OPENAI_',
  'ANTHROPIC_',
  'DEEPSEEK_',
];

const FORBIDDEN_KEY_PATTERN =
  /(_API_KEY|_SECRET|_SECRET_KEY|_TOKEN|_PASSWORD|_PRIVATE_KEY|_CREDENTIALS)$/i;

/**
 * Keys managed exclusively by the cleanroom builder that extraEnvAllowlist cannot override.
 */
const PROTECTED_CLEANROOM_KEYS = new Set<string>([
  'PATH',
  'HOME',
  'USERPROFILE',
  'TMPDIR',
  'TEMP',
  'TMP',
  'TZ',
  'LANG',
  'LC_ALL',
  'GOPROXY',
  'GOSUMDB',
  'GOTOOLCHAIN',
  'PIP_NO_INDEX',
  'npm_config_ignore_scripts',
  'npm_config_offline',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'NODE_OPTIONS',
]);

/**
 * Offline & deterministic flags enforced in every cleanroom execution.
 */
export const OFFLINE_ENV_DEFAULTS: Readonly<Record<string, string>> = Object.freeze({
  TZ: 'UTC',
  LANG: 'C.UTF-8',
  LC_ALL: 'C.UTF-8',
  GOPROXY: 'off',
  GOSUMDB: 'off',
  GOTOOLCHAIN: 'local',
  PIP_NO_INDEX: '1',
  npm_config_ignore_scripts: 'true',
  npm_config_offline: 'true',
});

/**
 * Returns true if an environment variable name is considered a secret or forbidden key.
 */
export function isForbiddenEnvKey(key: string): boolean {
  const upper = key.toUpperCase();
  if (FORBIDDEN_ENV_KEYS.has(key) || FORBIDDEN_ENV_KEYS.has(upper)) {
    return true;
  }
  for (const prefix of FORBIDDEN_KEY_PREFIXES) {
    if (upper.startsWith(prefix)) {
      return true;
    }
  }
  return FORBIDDEN_KEY_PATTERN.test(key);
}

/**
 * Returns the pinned, trusted PATH directories for the target platform without
 * reading process.env.PATH.
 */
export function getTrustedPathDirs(
  platform: NodeJS.Platform = process.platform,
  extraPathDirs?: string[],
): string[] {
  const nodeBinDir = path.dirname(process.execPath);
  const baseDirs =
    platform === 'win32'
      ? [nodeBinDir, 'C:\\Windows\\System32', 'C:\\Windows', 'C:\\Windows\\System32\\Wbem']
      : platform === 'darwin'
        ? [nodeBinDir, '/opt/homebrew/bin', '/usr/local/bin', '/usr/bin', '/bin', '/usr/local/go/bin']
        : [nodeBinDir, '/usr/local/bin', '/usr/bin', '/bin', '/usr/local/go/bin'];

  const seen = new Set<string>();
  const result: string[] = [];

  for (const dir of [...baseDirs, ...(extraPathDirs ?? [])]) {
    const trimmed = dir.trim();
    if (!trimmed || trimmed.includes('\0')) continue;
    // Never allow .tobi-verify in PATH
    if (trimmed.split(/[\\/]/).includes('.tobi-verify')) continue;
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      result.push(trimmed);
    }
  }

  return result;
}

/**
 * Builds a strict cleanroom environment object from scratch.
 * Never inherits process.env.
 */
export function buildCleanroomEnv(opts: CleanroomEnvOptions): Record<string, string> {
  const platform = opts.platform ?? process.platform;
  const pathSep = platform === 'win32' ? ';' : ':';
  const trustedPath = getTrustedPathDirs(platform, opts.extraPathDirs).join(pathSep);
  const isolatedHome = opts.homeDir ?? opts.tmpDir;

  const env: Record<string, string> = {
    PATH: trustedPath,
    HOME: isolatedHome,
    TMPDIR: opts.tmpDir,
    TEMP: opts.tmpDir,
    TMP: opts.tmpDir,
    ...OFFLINE_ENV_DEFAULTS,
  };

  if (platform === 'win32') {
    env.USERPROFILE = isolatedHome;
    env.SystemRoot = 'C:\\Windows';
  }

  if (opts.extraEnvAllowlist) {
    for (const [rawKey, rawVal] of Object.entries(opts.extraEnvAllowlist)) {
      if (!rawKey || rawKey.includes('\0') || typeof rawVal !== 'string') continue;
      if (isForbiddenEnvKey(rawKey)) continue;
      if (PROTECTED_CLEANROOM_KEYS.has(rawKey) || PROTECTED_CLEANROOM_KEYS.has(rawKey.toUpperCase())) {
        continue;
      }
      env[rawKey] = rawVal;
    }
  }

  return env;
}
