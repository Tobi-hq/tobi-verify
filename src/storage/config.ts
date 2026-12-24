import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { ensureHostKeypair } from '../crypto/keys.js';
import type {
  KeypairInfo,
  TierPolicyConfig,
  VerificationTier,
  VerifyConfig,
} from '../types/index.js';
import { atomicWriteFile, withProjectLock } from './lockfile.js';
import {
  getBundlesRootDir,
  getProjectConfigPath,
  getProjectLockPath,
  getProjectVerifyDir,
} from './paths.js';

export const DEFAULT_ALLOWED_SENTINEL_ERRORS: readonly string[] = [
  'io.EOF',
  'os.ErrNotExist',
  'sql.ErrNoRows',
  'context.Canceled',
];

export const DEFAULT_LOW_RISK_AUTO_ALLOWLIST: readonly string[] = [
  '**/*.md',
  '**/*.txt',
  'LICENSE',
  'LICENSE.*',
  'docs/**',
];

export const DEFAULT_PROTECTED_PATHS: readonly string[] = [
  '.tobi-verify/**',
];

export const DEFAULT_FORBIDDEN_EGRESS: readonly string[] = [
  '*',
];

export const DEFAULT_SECRET_FILES: readonly string[] = [
  '.env',
  '.env.*',
  '**/*.pem',
  '**/*.key',
  '**/id_rsa',
  '**/id_ed25519',
];

export const DEFAULT_TIERS: Record<VerificationTier, TierPolicyConfig> = {
  fast: {
    enabled: true,
    max_cost_pct_of_builder: 0,
    max_cost_usd: 0,
    timeout_ms: 15_000,
  },
  standard: {
    enabled: true,
    max_cost_pct_of_builder: 15,
    max_cost_usd: 0.15,
    timeout_ms: 30_000,
  },
  milestone: {
    enabled: true,
    max_cost_pct_of_builder: 25,
    max_cost_usd: 0.5,
    timeout_ms: 120_000,
  },
};

export interface InitProjectOptions {
  hostDir?: string;
  projectName?: string;
  force?: boolean;
  protectedPaths?: string[];
  lowRiskAutoAllowlist?: string[];
  allowedSentinelErrors?: string[];
  forbiddenEgress?: string[];
  secretFiles?: string[];
}

export interface InitProjectResult {
  config: VerifyConfig;
  configPath: string;
  keypair: KeypairInfo;
  created: boolean;
}

export function createDefaultConfig(
  projectDir: string,
  hostPubkeyFingerprint: string,
  overrides: Partial<VerifyConfig> = {},
): VerifyConfig {
  return {
    schema_version: 2,
    project_name: overrides.project_name ?? path.basename(path.resolve(projectDir)),
    host_pubkey_fingerprint: hostPubkeyFingerprint,
    protected_paths: overrides.protected_paths ?? [...DEFAULT_PROTECTED_PATHS],
    low_risk_auto_allowlist:
      overrides.low_risk_auto_allowlist ?? [...DEFAULT_LOW_RISK_AUTO_ALLOWLIST],
    allowed_sentinel_errors:
      overrides.allowed_sentinel_errors ?? [...DEFAULT_ALLOWED_SENTINEL_ERRORS],
    forbidden_egress: overrides.forbidden_egress ?? [...DEFAULT_FORBIDDEN_EGRESS],
    secret_files: overrides.secret_files ?? [...DEFAULT_SECRET_FILES],
    holdout_query_budget: overrides.holdout_query_budget ?? 3,
    tiers: overrides.tiers ?? structuredClone(DEFAULT_TIERS),
    probes: overrides.probes ?? {},
  };
}

function normalizeLoadedConfig(raw: Partial<VerifyConfig>, projectDir: string): VerifyConfig {
  if (raw.schema_version !== 2) {
    throw new Error(
      `Unsupported verify.json schema_version: ${String(raw.schema_version)}`,
    );
  }

  return {
    schema_version: 2,
    project_name: raw.project_name ?? path.basename(path.resolve(projectDir)),
    host_pubkey_fingerprint: raw.host_pubkey_fingerprint ?? '',
    protected_paths: Array.isArray(raw.protected_paths)
      ? raw.protected_paths
      : [...DEFAULT_PROTECTED_PATHS],
    low_risk_auto_allowlist: Array.isArray(raw.low_risk_auto_allowlist)
      ? raw.low_risk_auto_allowlist
      : [...DEFAULT_LOW_RISK_AUTO_ALLOWLIST],
    allowed_sentinel_errors: Array.isArray(raw.allowed_sentinel_errors)
      ? raw.allowed_sentinel_errors
      : [...DEFAULT_ALLOWED_SENTINEL_ERRORS],
    forbidden_egress: Array.isArray(raw.forbidden_egress)
      ? raw.forbidden_egress
      : [...DEFAULT_FORBIDDEN_EGRESS],
    secret_files: Array.isArray(raw.secret_files)
      ? raw.secret_files
      : [...DEFAULT_SECRET_FILES],
    holdout_query_budget:
      typeof raw.holdout_query_budget === 'number' ? raw.holdout_query_budget : 3,
    tiers: {
      fast: { ...DEFAULT_TIERS.fast, ...(raw.tiers?.fast ?? {}) },
      standard: { ...DEFAULT_TIERS.standard, ...(raw.tiers?.standard ?? {}) },
      milestone: { ...DEFAULT_TIERS.milestone, ...(raw.tiers?.milestone ?? {}) },
    },
    probes: raw.probes && typeof raw.probes === 'object' ? raw.probes : {},
  };
}

/**
 * Initializes `<project>/.tobi-verify/verify.json` (lockfile-serialized) and ensures
 * the host Ed25519 keypair exists, recording its fingerprint in verify.json.
 */
export async function initProject(
  projectDir: string,
  opts: InitProjectOptions = {},
): Promise<InitProjectResult> {
  const keypair = await ensureHostKeypair(opts.hostDir);
  const verifyDir = getProjectVerifyDir(projectDir);
  const configPath = getProjectConfigPath(projectDir);
  const lockPath = getProjectLockPath(projectDir);
  const bundlesRoot = getBundlesRootDir(projectDir);

  return withProjectLock(lockPath, async () => {
    await fs.mkdir(verifyDir, { recursive: true });
    await fs.mkdir(bundlesRoot, { recursive: true });

    let existingRaw: string | null = null;
    try {
      existingRaw = await fs.readFile(configPath, 'utf8');
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw err;
      }
    }

    if (existingRaw !== null && !opts.force) {
      const existingCfg = normalizeLoadedConfig(
        JSON.parse(existingRaw) as Partial<VerifyConfig>,
        projectDir,
      );
      if (!existingCfg.host_pubkey_fingerprint) {
        existingCfg.host_pubkey_fingerprint = keypair.keyid;
        await atomicWriteFile(
          configPath,
          JSON.stringify(existingCfg, null, 2) + '\n',
          0o644,
        );
      }
      return {
        config: existingCfg,
        configPath,
        keypair,
        created: false,
      };
    }

    const config = createDefaultConfig(projectDir, keypair.keyid, {
      project_name: opts.projectName,
      protected_paths: opts.protectedPaths,
      low_risk_auto_allowlist: opts.lowRiskAutoAllowlist,
      allowed_sentinel_errors: opts.allowedSentinelErrors,
      forbidden_egress: opts.forbiddenEgress,
      secret_files: opts.secretFiles,
    });

    await atomicWriteFile(
      configPath,
      JSON.stringify(config, null, 2) + '\n',
      0o644,
    );

    return {
      config,
      configPath,
      keypair,
      created: true,
    };
  });
}

/**
 * Loads `<project>/.tobi-verify/verify.json` and merges default policy fields.
 */
export async function loadConfig(projectDir: string): Promise<VerifyConfig> {
  const configPath = getProjectConfigPath(projectDir);
  let raw: string;
  try {
    raw = await fs.readFile(configPath, 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      throw new Error(
        `Project not initialized at ${getProjectVerifyDir(projectDir)} (run "tobi-verify init")`,
      );
    }
    throw err;
  }

  const parsed = JSON.parse(raw) as Partial<VerifyConfig>;
  return normalizeLoadedConfig(parsed, projectDir);
}

/**
 * Persists `<project>/.tobi-verify/verify.json` atomically under the project lockfile.
 */
export async function saveConfig(
  projectDir: string,
  cfg: VerifyConfig,
): Promise<void> {
  const lockPath = getProjectLockPath(projectDir);
  const configPath = getProjectConfigPath(projectDir);
  const normalized = normalizeLoadedConfig(cfg, projectDir);

  await withProjectLock(lockPath, async () => {
    await atomicWriteFile(
      configPath,
      JSON.stringify(normalized, null, 2) + '\n',
      0o644,
    );
  });
}
