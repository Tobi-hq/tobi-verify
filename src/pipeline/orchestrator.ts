import { execFile as execFileCb, spawn } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { promisify } from 'node:util';
import {
  materializeLocalFileDependencies,
  runAchPipeline,
} from '../ach/index.js';
import {
  CALIBRATION_EVENT,
  computeBundleRawScore,
  loadCalibrationState,
  predictCalibratedProbability,
  type CalibrationState,
} from '../calibration/index.js';
import {
  computeCriticBudgetCap,
  runL3CriticPipeline,
  type RunL3CriticPipelineResult,
} from '../critic/index.js';
import { writeSignedBundle } from '../crypto/index.js';
import {
  consumeHoldoutQueryBudget,
  executeHoldoutInCleanroom,
  loadHoldoutSet,
} from '../holdout/index.js';
import { auditToolTrace } from '../policy/index.js';
import {
  canonicalizePath,
  domainFindingsToCriticFindings,
  domainProbeResultToProbeResult,
  normalizeHoldoutId,
  ProbeRegistry,
  runDomainProbe,
  toPrefixedHoldoutId,
  type CleanroomExecutor,
} from '../probes/index.js';
import {
  CleanroomRunner,
  resolveEffectiveSandboxDriver,
} from '../sandbox/index.js';
import {
  createDefaultConfig,
  DEFAULT_ALLOWED_SENTINEL_ERRORS,
  DEFAULT_FORBIDDEN_EGRESS,
  DEFAULT_LOW_RISK_AUTO_ALLOWLIST,
  DEFAULT_PROTECTED_PATHS,
  DEFAULT_SECRET_FILES,
  DEFAULT_TIERS,
  getHostDataDir,
  getProjectVerifyDir,
  loadConfig,
} from '../storage/index.js';
import {
  GitDiffError,
  readFileAtGitRevision,
  runTamperRadar,
  validateSnapshotDirectory,
} from '../tamper/index.js';
import type {
  AchResult,
  BundleArtifactInput,
  CleanroomExecOptions,
  CriticFinding,
  CriticLLMProvider,
  CriticResult,
  DomainProbeInput,
  DSSEEnvelope,
  EvidenceBundle,
  HoldoutSpec,
  PolicyAuditResult,
  ProbeResult,
  RevisitTriggerState,
  RoutingDecision,
  SandboxDriverKind,
  TamperRadarResult,
  VerifyConfig,
  VerifyRequest,
} from '../types/index.js';
import { routeVerification } from './router.js';

export interface OrchestratorOptions {
  projectDir?: string;
  hostDataDir?: string;
  config?: VerifyConfig;
  registry?: ProbeRegistry;
  execFn?: CleanroomExecutor;
  criticProvider?: CriticLLMProvider;
  criticProviders?: CriticLLMProvider[];
  calibrationState?: CalibrationState;
  rawScore?: number;
  runAch?: boolean;
  consumeHoldoutBudget?: boolean;
  skipStoredHoldouts?: boolean;
  writeBundle?: boolean;
  autoInit?: boolean;
}

export interface RunVerificationOutput {
  bundle: EvidenceBundle;
  envelope?: DSSEEnvelope;
  bundlePath?: string;
  artifactPaths?: string[];
  routingReasons: string[];
  criticMeta?: RunL3CriticPipelineResult;
}

function generateBundleId(): string {
  return `ev-${crypto.randomBytes(4).toString('hex')}`;
}

function sanitizeArtifactSlug(id: string): string {
  return id.replace(/[^a-zA-Z0-9._-]+/g, '_');
}

async function tryLoadConfig(dir: string): Promise<VerifyConfig | null> {
  try {
    return await loadConfig(dir);
  } catch {
    return null;
  }
}

const execFileAsync = promisify(execFileCb);

function parseAndNormalizeGitConfig(
  rawContent: string,
  projectDir: string,
  rev: string
): VerifyConfig {
  let raw: Partial<VerifyConfig>;
  try {
    raw = JSON.parse(rawContent) as Partial<VerifyConfig>;
  } catch (err) {
    throw new Error(
      `Corrupt .tobi-verify/verify.json at git revision '${rev}': ${(err as Error).message}`,
      { cause: err }
    );
  }
  if (!raw || typeof raw !== 'object' || raw.schema_version !== 2) {
    throw new Error(
      `Unsupported verify.json schema_version at git revision '${rev}': ${String(raw?.schema_version)}`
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

async function resolveConfig(
  projectDir: string,
  baseDir: string,
  options: OrchestratorOptions,
  gitMode?: { isGitRevisionMode: boolean; baseRev?: string }
): Promise<{ config: VerifyConfig; baseDirConfig: VerifyConfig | null }> {
  if (gitMode?.isGitRevisionMode) {
    if (options.config) {
      return { config: options.config, baseDirConfig: null };
    }
    const rev = gitMode.baseRev!;
    const revCfg = await readFileAtGitRevision(
      baseDir,
      rev,
      '.tobi-verify/verify.json'
    );
    if (revCfg.exists && revCfg.content !== undefined) {
      return {
        config: parseAndNormalizeGitConfig(revCfg.content, projectDir, rev),
        baseDirConfig: null,
      };
    }
    return {
      config: createDefaultConfig(projectDir, ''),
      baseDirConfig: null,
    };
  }

  const resolvedBaseDir = path.resolve(baseDir);
  const baseDirConfig =
    resolvedBaseDir !== path.resolve(projectDir)
      ? await tryLoadConfig(resolvedBaseDir)
      : null;

  if (options.config) {
    return { config: options.config, baseDirConfig };
  }
  try {
    const config = await loadConfig(projectDir);
    return { config, baseDirConfig };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (message.includes('Project not initialized')) {
      if (baseDirConfig) {
        return { config: baseDirConfig, baseDirConfig };
      }
      if (options.autoInit !== false) {
        return {
          config: createDefaultConfig(projectDir, ''),
          baseDirConfig,
        };
      }
    }
    throw err;
  }
}

async function verifyGitRevisionTree(
  repoDir: string,
  rev: string,
  label: string
): Promise<void> {
  const trimmed = rev.trim();
  if (!trimmed || trimmed.startsWith('-')) {
    throw new GitDiffError(`Invalid git revision for ${label}: "${rev}"`);
  }
  try {
    await execFileAsync(
      'git',
      ['-C', repoDir, 'rev-parse', '--verify', `${rev}^{tree}`],
      { timeout: 10_000, maxBuffer: 1024 * 1024 }
    );
  } catch (err) {
    const e = err as Error & {
      code?: string | number;
      killed?: boolean;
      signal?: string;
      stderr?: string | Buffer;
    };
    const stderr =
      typeof e.stderr === 'string'
        ? e.stderr.trim()
        : Buffer.isBuffer(e.stderr)
          ? e.stderr.toString('utf8').trim()
          : '';
    const details = [
      e.code !== undefined ? `code=${String(e.code)}` : '',
      stderr || e.message,
    ]
      .filter(Boolean)
      .join(': ');
    throw new GitDiffError(
      `git rev-parse failed for ${label} "${rev}" in ${repoDir}${details ? ` (${details})` : ''}`,
      { cause: err, code: typeof e.code === 'string' ? e.code : 'ERR_GIT_DIFF' }
    );
  }
}

interface GitTreeBlobEntry {
  mode: string;
  oid: string;
  relPath: string;
  targetPath: string;
}

const MAX_CAT_FILE_BATCH_BYTES = 256 * 1024 * 1024;
const GIT_SNAPSHOT_TIMEOUT_MS = 60_000;

function validateSnapshotRelPath(relPath: string, resolvedDest: string): string {
  if (
    !relPath ||
    relPath.includes('\0') ||
    relPath.startsWith('/') ||
    relPath.startsWith('\\') ||
    /^[a-zA-Z]:/.test(relPath)
  ) {
    throw new Error(`Unsafe git tree path: "${relPath}"`);
  }
  const segments = relPath.split(/[\\/]/);
  if (segments.some((seg) => seg === '' || seg === '.' || seg === '..')) {
    throw new Error(`Unsafe git tree path segment in "${relPath}"`);
  }
  const targetPath = path.resolve(resolvedDest, ...segments);
  const rel = path.relative(resolvedDest, targetPath);
  if (!rel || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    throw new Error(`Git tree path escapes snapshot root: "${relPath}"`);
  }
  return targetPath;
}

function parseGitLsTreeOutput(
  stdout: Buffer,
  resolvedDest: string
): GitTreeBlobEntry[] {
  const blobs: GitTreeBlobEntry[] = [];
  let pos = 0;

  while (pos < stdout.length) {
    const nulIdx = stdout.indexOf(0x00, pos);
    const end = nulIdx >= 0 ? nulIdx : stdout.length;
    const entryBuf = stdout.subarray(pos, end);
    pos = nulIdx >= 0 ? nulIdx + 1 : stdout.length;

    if (entryBuf.length === 0) continue;

    const tabIdx = entryBuf.indexOf(0x09);
    if (tabIdx < 0) {
      throw new Error('Malformed git ls-tree entry: missing tab separator');
    }

    const meta = entryBuf.subarray(0, tabIdx).toString('utf8');
    const relPath = entryBuf.subarray(tabIdx + 1).toString('utf8');
    const metaParts = meta.split(' ');
    if (metaParts.length !== 3) {
      throw new Error(`Malformed git ls-tree metadata: "${meta}"`);
    }

    const [mode, type, oid] = metaParts as [string, string, string];
    if (!/^[0-9a-f]{40,64}$/i.test(oid)) {
      throw new Error(`Malformed git object id in ls-tree: "${oid}"`);
    }

    const targetPath = validateSnapshotRelPath(relPath, resolvedDest);

    if (type === 'commit' || type === 'tree') {
      // Skip submodule gitlinks and tree entries safely
      continue;
    }
    if (type !== 'blob') {
      throw new Error(`Unsupported git tree entry type "${type}" for "${relPath}"`);
    }

    blobs.push({ mode, oid, relPath, targetPath });
  }

  return blobs;
}

async function readGitBlobsBatch(
  repoDir: string,
  oids: string[]
): Promise<Map<string, Buffer>> {
  const uniqueOids = Array.from(new Set(oids));
  if (uniqueOids.length === 0) {
    return new Map();
  }

  const outBuf = await new Promise<Buffer>((resolve, reject) => {
    const child = spawn('git', ['-C', repoDir, 'cat-file', '--batch'], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let stderr = '';
    let settled = false;

    const finishError = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    };

    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      finishError(
        new Error(`git cat-file --batch timed out after ${GIT_SNAPSHOT_TIMEOUT_MS}ms`)
      );
    }, GIT_SNAPSHOT_TIMEOUT_MS);

    child.stdout.on('data', (chunk: Buffer) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_CAT_FILE_BATCH_BYTES) {
        child.kill('SIGKILL');
        finishError(
          new Error(
            `git cat-file --batch output exceeded ${MAX_CAT_FILE_BATCH_BYTES} bytes`
          )
        );
        return;
      }
      chunks.push(chunk);
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', (err) => finishError(err));
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (code !== 0) {
        reject(new Error(`git cat-file --batch exited with code ${code}: ${stderr.trim()}`));
        return;
      }
      resolve(Buffer.concat(chunks, totalBytes));
    });
    child.stdin.on('error', () => {
      // ignore EPIPE if child closed early
    });
    child.stdin.end(`${uniqueOids.join('\n')}\n`);
  });

  const blobMap = new Map<string, Buffer>();
  let offset = 0;
  for (const expectedOid of uniqueOids) {
    const nlIdx = outBuf.indexOf(0x0a, offset);
    if (nlIdx < 0) {
      throw new Error(`Truncated git cat-file --batch header for ${expectedOid}`);
    }
    const header = outBuf.subarray(offset, nlIdx).toString('utf8');
    offset = nlIdx + 1;

    if (header.endsWith(' missing') || header.endsWith(' ambiguous')) {
      throw new Error(`Git blob unavailable during snapshot materialization: ${header}`);
    }

    const match = /^([0-9a-f]{40,64}) (\S+) (\d+)$/i.exec(header);
    if (!match) {
      throw new Error(`Malformed git cat-file --batch header: "${header}"`);
    }
    const actualOid = match[1]!;
    const type = match[2]!;
    const sizeStr = match[3]!;
    if (actualOid !== expectedOid || type !== 'blob') {
      throw new Error(
        `Unexpected git cat-file --batch response "${header}" (expected blob ${expectedOid})`
      );
    }

    const size = Number(sizeStr);
    if (!Number.isSafeInteger(size) || size < 0) {
      throw new Error(`Invalid blob size in git cat-file --batch: "${sizeStr}"`);
    }
    if (offset + size + 1 > outBuf.length || outBuf[offset + size] !== 0x0a) {
      throw new Error(`Truncated or unaligned git blob payload for ${expectedOid}`);
    }

    blobMap.set(expectedOid, outBuf.subarray(offset, offset + size));
    offset += size + 1;
  }

  if (offset !== outBuf.length) {
    throw new Error(
      `Unexpected trailing bytes (${outBuf.length - offset}) in git cat-file --batch output`
    );
  }
  if (blobMap.size !== uniqueOids.length) {
    throw new Error(
      `Blob count mismatch from git cat-file --batch: got ${blobMap.size}, expected ${uniqueOids.length}`
    );
  }

  return blobMap;
}

/**
 * Materializes a git revision directly from its git tree (ls-tree + cat-file --batch)
 * so .gitattributes export-ignore rules can never omit tracked tests or source files.
 */
async function materializeGitSnapshot(
  repoDir: string,
  rev: string,
  label: string
): Promise<string> {
  await verifyGitRevisionTree(repoDir, rev, label);
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'tobi-verify-snap-'));
  const resolvedDest = path.resolve(tmpDir);
  try {
    const lsRes = await execFileAsync(
      'git',
      ['-C', repoDir, '-c', 'core.quotePath=false', 'ls-tree', '-r', '-z', rev],
      { encoding: 'buffer', maxBuffer: 64 * 1024 * 1024, timeout: 30_000 }
    );
    const blobs = parseGitLsTreeOutput(lsRes.stdout as unknown as Buffer, resolvedDest);
    const blobMap = await readGitBlobsBatch(
      repoDir,
      blobs.map((b) => b.oid)
    );

    const regularBlobs = blobs.filter((b) => b.mode !== '120000');
    const symlinkBlobs = blobs.filter((b) => b.mode === '120000');
    let materializedCount = 0;

    for (const entry of regularBlobs) {
      const content = blobMap.get(entry.oid);
      if (!content) {
        throw new Error(`Missing blob payload for ${entry.relPath} (${entry.oid})`);
      }
      await fs.mkdir(path.dirname(entry.targetPath), { recursive: true });
      await fs.writeFile(entry.targetPath, content);
      if (entry.mode === '100755') {
        await fs.chmod(entry.targetPath, 0o755);
      }
      materializedCount++;
    }

    for (const entry of symlinkBlobs) {
      const content = blobMap.get(entry.oid);
      if (!content) {
        throw new Error(`Missing symlink payload for ${entry.relPath} (${entry.oid})`);
      }
      const linkTarget = content.toString('utf8');
      if (
        !linkTarget ||
        linkTarget.includes('\0') ||
        path.isAbsolute(linkTarget)
      ) {
        throw new Error(`Unsafe git symlink target for ${entry.relPath}: "${linkTarget}"`);
      }
      const resolvedTarget = path.resolve(path.dirname(entry.targetPath), linkTarget);
      const rel = path.relative(resolvedDest, resolvedTarget);
      if (!rel || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
        throw new Error(
          `Git symlink escapes snapshot root: ${entry.relPath} -> ${linkTarget}`
        );
      }
      await fs.mkdir(path.dirname(entry.targetPath), { recursive: true });
      await fs.symlink(linkTarget, entry.targetPath);
      materializedCount++;
    }

    if (materializedCount !== blobs.length) {
      throw new Error(
        `Materialized blob count mismatch for ${label} "${rev}": wrote ${materializedCount}, expected ${blobs.length}`
      );
    }

    materializeLocalFileDependencies(tmpDir);

    return tmpDir;
  } catch (err) {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
    throw err;
  }
}

function deduplicateHoldouts(holdouts: HoldoutSpec[]): HoldoutSpec[] {
  const seen = new Set<string>();
  const out: HoldoutSpec[] = [];
  for (const h of holdouts) {
    const norm = normalizeHoldoutId(h.id);
    if (seen.has(norm)) continue;
    seen.add(norm);
    out.push(h);
  }
  return out;
}

function collectExplicitHoldoutIds(
  request: VerifyRequest,
  storedHoldoutIdSet: Set<string>,
  registryHoldoutIds: string[] = []
): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  const addId = (raw: string): void => {
    const norm = normalizeHoldoutId(raw);
    if (norm.length === 0 || seen.has(norm)) return;
    seen.add(norm);
    out.push(norm);
  };
  for (const h of request.holdouts ?? []) {
    addId(h);
  }
  for (const p of request.probes ?? []) {
    if (p.startsWith('holdout:') || storedHoldoutIdSet.has(normalizeHoldoutId(p))) {
      addId(p);
    }
  }
  for (const h of registryHoldoutIds) {
    addId(h);
  }
  return out;
}

function selectHoldoutsToExecute(
  storedHoldouts: HoldoutSpec[],
  explicitNormalizedIds: string[],
  tier: VerifyRequest['tier']
): HoldoutSpec[] {
  const deduped = deduplicateHoldouts(storedHoldouts);
  if (deduped.length === 0) return [];

  if (explicitNormalizedIds.length > 0) {
    const wanted = new Set(explicitNormalizedIds);
    return deduped.filter((h) => wanted.has(normalizeHoldoutId(h.id)));
  }

  if (tier === 'fast') {
    return deduped.filter((h) => h.mode === 'hard_gate');
  }
  return deduped;
}

/**
 * Runs the M1/M2/M3 verification pipeline:
 * 1. Sandbox driver availability gate (fail-closed unless allow_unsandboxed)
 * 2. Load Calibration & Revisit Trigger state (Anti-Honk / Fast-Escape Guard)
 * 3. Layer 1a: AST Tamper Radar + docstring contract lock + diff coverage
 * 4. Layer 1b: Phase A out-of-tree Holdouts (stdin-piped, atomic query budget <= 3, DISPUTED_SPEC)
 * 5. Layer 1c: Cleanroom Probes, Promoted Base-Docstring Witness (if Fast-Escape Guard active), & Domain Packs
 * 6. Layer 2: L3 Task-first Critic / Milestone Parallel Specialists + Differential Falsification + Phase B ACH Mutants
 * 7. Layer 3: Ordinal Router + Calibration Prediction + DSSE-signed EvidenceBundle persistence
 */
export async function runVerification(
  request: VerifyRequest,
  options: OrchestratorOptions = {}
): Promise<RunVerificationOutput> {
  // Validate snapshot directories before resolving config or creating any files/directories (R04)
  await validateSnapshotDirectory(request.base_workspace_path, 'base_workspace_path');
  await validateSnapshotDirectory(request.stage_workspace_path, 'stage_workspace_path');

  // Always anchor default policy/project directory to trusted base_workspace_path (never untrusted stage_workspace_path)
  const projectDir = path.resolve(
    options.projectDir ?? request.base_workspace_path
  );
  const hostDataDir = getHostDataDir(options.hostDataDir);
  const projectConfigDir = getProjectVerifyDir(projectDir);

  const sameBaseAndStage =
    path.resolve(request.base_workspace_path) ===
    path.resolve(request.stage_workspace_path);
  if (
    sameBaseAndStage &&
    (Boolean(request.base_rev) || Boolean(request.anchor_rev)) &&
    (!request.base_rev || !request.anchor_rev)
  ) {
    throw new GitDiffError(
      'Both base_rev and anchor_rev are required for git revision comparison'
    );
  }
  const isGitRevisionMode =
    sameBaseAndStage &&
    Boolean(request.base_rev) &&
    Boolean(request.anchor_rev);

  const { config, baseDirConfig } = await resolveConfig(
    projectDir,
    request.base_workspace_path,
    options,
    { isGitRevisionMode, baseRev: request.base_rev }
  );

  const execFn: CleanroomExecutor =
    options.execFn ?? ((opts: CleanroomExecOptions) => CleanroomRunner.exec(opts));

  // Shared effective sandbox driver selection matching CleanroomRunner.exec (#18)
  let sandboxDriver: SandboxDriverKind;
  if (options.execFn) {
    try {
      const resolved = await resolveEffectiveSandboxDriver({
        allowUnsandboxed: request.allow_unsandboxed ?? true,
      });
      sandboxDriver = resolved.driver;
    } catch {
      sandboxDriver = 'unsandboxed-dev';
    }
  } else {
    const resolved = await resolveEffectiveSandboxDriver({
      allowUnsandboxed: request.allow_unsandboxed,
    });
    sandboxDriver = resolved.driver;
  }

  const calibrationState =
    options.calibrationState ?? (await loadCalibrationState(projectDir));
  const revisitTriggers: RevisitTriggerState = calibrationState.triggers;

  let policyAudit: PolicyAuditResult | undefined;
  if (request.tool_trace && request.tool_trace.length > 0) {
    policyAudit = auditToolTrace(config, request.tool_trace);
  }

  const baseProtectedPaths = isGitRevisionMode
    ? Array.from(
        new Set([
          '.tobi-verify/verify.json',
          ...(options.config?.protected_paths ?? config.protected_paths ?? []),
        ])
      )
    : Array.from(
        new Set([
          '.tobi-verify/verify.json',
          ...(baseDirConfig?.protected_paths ?? []),
          ...(config.protected_paths ?? []),
        ])
      );
  const effectiveProtectedPaths = Array.from(
    new Set([...baseProtectedPaths, ...(request.protected_paths ?? [])])
  );

  // Layer 1a: AST Tamper Radar (0 LLM tokens)
  const tamperRadar: TamperRadarResult = await runTamperRadar({
    baseDir: request.base_workspace_path,
    stageDir: request.stage_workspace_path,
    baseRev: request.base_rev,
    anchorRev: request.anchor_rev,
    baseProtectedPaths,
    protectedPaths: effectiveProtectedPaths,
    contracts: request.contracts,
    changedPaths: request.changed_paths,
    coverageArtifactPath: request.coverage_artifact_path,
    allowedSentinelErrors: config.allowed_sentinel_errors,
    config:
      isGitRevisionMode && !options.config
        ? { ...config, protected_paths: [] }
        : config,
  });

  // Always retain full detected diff files; never let partial/empty caller changed_paths hide changes (#03)
  const effectiveChangedPaths = Array.from(
    new Set([
      ...(tamperRadar.changed_files ?? []),
      ...(request.changed_paths ?? []),
    ])
  );

  const shortCircuitTamper =
    tamperRadar.status === 'tamper_detected' ||
    (policyAudit !== undefined && !policyAudit.clean);

  const registry = options.registry ?? new ProbeRegistry(config);
  const holdoutRecord = options.skipStoredHoldouts
    ? null
    : await loadHoldoutSet(projectDir, request.work_id, { hostDir: hostDataDir });
  const storedHoldouts = deduplicateHoldouts(holdoutRecord?.holdouts ?? []);
  const storedHoldoutIdSet = new Set(
    storedHoldouts.map((h) => normalizeHoldoutId(h.id))
  );

  const {
    resolved: probesToRun,
    missing: missingProbes,
    domainTypes,
    holdoutIds: registryHoldoutIds,
  } = registry.resolveExecutableProbes(request.probes ?? [], storedHoldouts);

  const explicitHoldoutIds = collectExplicitHoldoutIds(
    request,
    storedHoldoutIdSet,
    registryHoldoutIds
  );
  const missingExplicitHoldouts = explicitHoldoutIds.filter(
    (id) => !storedHoldoutIdSet.has(id)
  );
  const missingHoldoutIdSet = new Set(missingExplicitHoldouts);

  const holdoutsToExecute = options.skipStoredHoldouts
    ? []
    : selectHoldoutsToExecute(storedHoldouts, explicitHoldoutIds, request.tier);
  const nonHoldoutProbesToRun = probesToRun.filter(
    (p) =>
      p.kind !== 'holdout' &&
      !storedHoldoutIdSet.has(normalizeHoldoutId(p.id))
  );
  const filteredMissingProbes = missingProbes.filter(
    (id) => !(id.startsWith('holdout:') && missingHoldoutIdSet.has(normalizeHoldoutId(id)))
  );

  const probeResults: ProbeResult[] = [];
  const artifacts: BundleArtifactInput[] = [];
  const domainFindings: CriticFinding[] = [];

  const maxQueries = holdoutRecord?.max_queries ?? config.holdout_query_budget ?? 3;
  let queriesUsed = holdoutRecord?.queries_used ?? request.holdout_queries_used ?? 0;
  let holdoutBudgetExhausted =
    request.holdout_queries_used !== undefined &&
    request.holdout_queries_used > maxQueries;
  let disputedSpec = false;

  const tierTimeout = config.tiers?.[request.tier]?.timeout_ms;

  // Trigger 2 (Fast-Tier Escape Guard): promote base_rev docstring/contract witness into fast tier
  // ONLY when applicable base_rev docstring clauses were actually evaluated (#05).
  if (
    !shortCircuitTamper &&
    request.tier === 'fast' &&
    (revisitTriggers.fast_escape_guard_active ||
      revisitTriggers.overrides.promote_base_docstring_witness_to_fast)
  ) {
    const docstringDeletes = tamperRadar.hits.filter(
      (h) => !h.exempted && h.rule_id === 'inline_spec_deleted'
    );
    const evaluatedClauses = tamperRadar.evaluated_docstring_clauses_count ?? 0;
    const hasApplicableClauses = evaluatedClauses > 0 || docstringDeletes.length > 0;
    const witnessPassed = docstringDeletes.length === 0;
    const witnessProbe: ProbeResult = hasApplicableClauses
      ? {
          id: 'builtin:base-docstring-witness',
          kind: 'deterministic',
          visibility: 'public',
          hard_gate: true,
          status: witnessPassed ? 'passed' : 'failed',
          executed_checks: evaluatedClauses,
          exit_code: witnessPassed ? 0 : 1,
          duration_ms: 1,
          log_truncated: false,
          base_rev_exit_code: 0,
          stdout_preview: witnessPassed
            ? `Fast-Tier Escape Guard active: ${evaluatedClauses} base_rev docstring/contract clause(s) passed`
            : `Fast-Tier Escape Guard active: ${docstringDeletes.length} base_rev docstring/contract violation(s)`,
        }
      : {
          id: 'builtin:base-docstring-witness',
          kind: 'deterministic',
          visibility: 'public',
          hard_gate: false,
          status: 'skipped',
          executed_checks: 0,
          status_reason: 'No applicable base_rev docstring clauses found on changed files',
          exit_code: 0,
          duration_ms: 1,
          log_truncated: false,
          stdout_preview:
            'Fast-Tier Escape Guard active: skipped (0 applicable base_rev docstring clauses)',
        };
    probeResults.push(witnessProbe);
    artifacts.push({
      name: 'probe-builtin_base-docstring-witness.txt',
      content: `${witnessProbe.stdout_preview}\n`,
      target: { kind: 'probe', probeId: witnessProbe.id },
    });
  }

  let baseExecutionUnbound = false;

  const tierCfg = config.tiers?.[request.tier];
  const budgetCap = computeCriticBudgetCap(
    request.tier,
    request.builder_cost_usd,
    tierCfg?.max_cost_usd,
    tierCfg?.max_cost_pct_of_builder
  );
  const hasHighTamper = tamperRadar.hits.some(
    (h) => !h.exempted && h.severity === 'HIGH'
  );
  const providers = [
    ...(options.criticProviders ?? []),
    ...(options.criticProvider ? [options.criticProvider] : []),
  ];

  const l3ExpectedForTier =
    !shortCircuitTamper &&
    !disputedSpec &&
    !holdoutBudgetExhausted &&
    request.tier !== 'fast';

  let critic: CriticResult = {
    enabled: false,
    mode: 'disabled',
    models: [],
    diversity: 'none',
    cost_usd: 0,
    budget_cap_usd: budgetCap,
    findings: [...domainFindings],
    completion_status:
      l3ExpectedForTier && providers.length === 0 ? 'incomplete' : 'disabled',
    stage1_completed: false,
    stage2_completed: false,
    llm_calls_made: 0,
    ...(l3ExpectedForTier && providers.length === 0
      ? {
          execution_errors: [
            `No critic LLM provider configured for ${request.tier} tier`,
          ],
        }
      : {}),
  };
  let criticMeta: RunL3CriticPipelineResult | undefined;
  let routingCeiling: RoutingDecision | undefined;
  let achResult: AchResult | undefined;

  const willHaveHoldouts = !shortCircuitTamper && holdoutsToExecute.length > 0;
  const willHaveCommandProbes =
    !shortCircuitTamper && !holdoutBudgetExhausted && nonHoldoutProbesToRun.length > 0;
  const willHaveDomainProbes =
    !shortCircuitTamper &&
    !holdoutBudgetExhausted &&
    ((request.domain_probes?.length ?? 0) > 0 || domainTypes.length > 0);
  const willHaveL3 =
    !shortCircuitTamper &&
    !holdoutBudgetExhausted &&
    (request.tier !== 'fast' || hasHighTamper) &&
    providers.length > 0;
  const willHaveAch =
    !shortCircuitTamper &&
    !holdoutBudgetExhausted &&
    options.runAch !== false &&
    (request.tier === 'milestone' || hasHighTamper || options.runAch === true);

  const needsExecutionSnapshots =
    isGitRevisionMode &&
    (willHaveHoldouts ||
      willHaveCommandProbes ||
      willHaveDomainProbes ||
      willHaveL3 ||
      willHaveAch);

  let snapshotBaseDir: string | null = null;
  let snapshotStageDir: string | null = null;
  let snapshotMaterializationError: string | null = null;

  try {
    if (needsExecutionSnapshots) {
      await verifyGitRevisionTree(
        request.base_workspace_path,
        request.base_rev,
        'base_rev'
      );
      await verifyGitRevisionTree(
        request.stage_workspace_path,
        request.anchor_rev,
        'anchor_rev'
      );
      try {
        snapshotBaseDir = await materializeGitSnapshot(
          request.base_workspace_path,
          request.base_rev,
          'base_rev'
        );
        snapshotStageDir = await materializeGitSnapshot(
          request.stage_workspace_path,
          request.anchor_rev,
          'anchor_rev'
        );
      } catch (err) {
        if (err instanceof GitDiffError) {
          throw err;
        }
        snapshotMaterializationError =
          err instanceof Error ? err.message : String(err);
      }
    }

    const executionBaseDir = snapshotBaseDir ?? request.base_workspace_path;
    const executionStageDir = snapshotStageDir ?? request.stage_workspace_path;

    const DOMAIN_DATA_PATH_FIELDS = [
      'input_path',
      'dataset_path',
      'report_path',
      'fetch_log_path',
      'registry_path',
      'document_path',
      'html_path',
      'trace_path',
    ] as const;

    const isStrictlyInsideRel = (rel: string): boolean =>
      rel !== '' &&
      rel !== '..' &&
      !rel.startsWith(`..${path.sep}`) &&
      !path.isAbsolute(rel);

    const remapDomainPathToSnapshot = (
      rawPath: string,
      origStageDir: string,
      canonOrigStage: string,
      snapStageDir: string
    ): string => {
      if (!rawPath || rawPath.trim().length === 0) return rawPath;
      const absOrigStage = path.resolve(origStageDir);

      let rel: string | null = null;
      if (!path.isAbsolute(rawPath)) {
        const absCandidate = path.resolve(absOrigStage, rawPath);
        const relLexical = path.relative(absOrigStage, absCandidate);
        if (isStrictlyInsideRel(relLexical)) {
          rel = relLexical;
        }
      } else {
        const absCandidate = path.resolve(rawPath);
        const relFromAbs = path.relative(absOrigStage, absCandidate);
        if (isStrictlyInsideRel(relFromAbs)) {
          rel = relFromAbs;
        } else {
          const relFromCanon = path.relative(canonOrigStage, absCandidate);
          if (isStrictlyInsideRel(relFromCanon)) {
            rel = relFromCanon;
          } else {
            // Handle OS root aliases (e.g. /var vs /private/var) on ancestor
            // directories only, without dereferencing symlinks inside origStageDir.
            const candDir = path.dirname(absCandidate);
            const parsedRoot = path.parse(candDir).root;
            const dirRemainder = candDir.slice(parsedRoot.length);
            const segments = dirRemainder.split(path.sep).filter(Boolean);
            let prefix = parsedRoot;
            for (const seg of segments) {
              prefix = path.join(prefix, seg);
              if (canonicalizePath(prefix) === canonOrigStage) {
                const relFromPrefix = path.relative(prefix, absCandidate);
                if (isStrictlyInsideRel(relFromPrefix)) {
                  rel = relFromPrefix;
                }
                break;
              }
            }
          }
        }
      }

      if (rel === null) {
        return rawPath;
      }
      return path.resolve(snapStageDir, rel);
    };

    const buildDomainInputs = (): DomainProbeInput[] => {
      const canonOrigStage = canonicalizePath(request.stage_workspace_path);
      const canonOrigBase = canonicalizePath(request.base_workspace_path);

      const inputs: DomainProbeInput[] = (request.domain_probes ?? []).map((dp) => {
        const usesStageSnapshot =
          isGitRevisionMode &&
          snapshotStageDir !== null &&
          (!dp.workspace_dir ||
            canonicalizePath(dp.workspace_dir) === canonOrigStage);
        const usesBaseSnapshot =
          isGitRevisionMode &&
          snapshotBaseDir !== null &&
          (!dp.base_workspace_dir ||
            canonicalizePath(dp.base_workspace_dir) === canonOrigBase);

        let nextData = dp.data;
        let nextArtifactPaths = dp.artifact_paths;

        const activeStageSnap = snapshotStageDir;
        if (usesStageSnapshot && activeStageSnap !== null) {
          if (dp.data) {
            const remappedData: Record<string, unknown> = { ...dp.data };
            for (const key of DOMAIN_DATA_PATH_FIELDS) {
              const val = remappedData[key];
              if (typeof val === 'string') {
                remappedData[key] = remapDomainPathToSnapshot(
                  val,
                  request.stage_workspace_path,
                  canonOrigStage,
                  activeStageSnap
                );
              }
            }
            if (Array.isArray(remappedData.artifact_paths)) {
              remappedData.artifact_paths = remappedData.artifact_paths.map((p) =>
                typeof p === 'string'
                  ? remapDomainPathToSnapshot(
                      p,
                      request.stage_workspace_path,
                      canonOrigStage,
                      activeStageSnap
                    )
                  : p
              );
            }
            nextData = remappedData;
          }
          if (Array.isArray(dp.artifact_paths)) {
            nextArtifactPaths = dp.artifact_paths.map((p) =>
              remapDomainPathToSnapshot(
                p,
                request.stage_workspace_path,
                canonOrigStage,
                activeStageSnap
              )
            );
          }
        }

        return {
          ...dp,
          workspace_dir: usesStageSnapshot ? executionStageDir : dp.workspace_dir,
          base_workspace_dir: usesBaseSnapshot
            ? executionBaseDir
            : dp.base_workspace_dir,
          ...(nextArtifactPaths !== undefined
            ? { artifact_paths: nextArtifactPaths }
            : {}),
          ...(nextData !== undefined ? { data: nextData } : {}),
        };
      });
      const seenDomains = new Set(inputs.map((d) => d.domain));
      for (const domainType of domainTypes) {
        if (!seenDomains.has(domainType)) {
          seenDomains.add(domainType);
          inputs.push({
            domain: domainType,
            workspace_dir: executionStageDir,
            base_workspace_dir: executionBaseDir,
            allow_unsandboxed: request.allow_unsandboxed,
            timeout_ms: tierTimeout,
          });
        }
      }
      return inputs;
    };

    if (snapshotMaterializationError !== null) {
      baseExecutionUnbound = true;
      const reason = `Git snapshot materialization failed: ${snapshotMaterializationError}`;
      for (const holdout of holdoutsToExecute) {
        const prefixedId = toPrefixedHoldoutId(holdout.id);
        probeResults.push({
          id: prefixedId,
          kind: 'holdout',
          visibility: 'secret',
          hard_gate: holdout.mode === 'hard_gate',
          status: 'incomplete',
          status_reason: reason,
          exit_code: 1,
          duration_ms: 0,
          log_truncated: false,
          stderr_preview: reason,
        });
      }
      for (const probeDef of nonHoldoutProbesToRun) {
        probeResults.push({
          id: probeDef.id,
          kind: probeDef.kind,
          visibility: probeDef.visibility,
          hard_gate: probeDef.hard_gate,
          status: 'incomplete',
          status_reason: reason,
          exit_code: 1,
          duration_ms: 0,
          log_truncated: false,
          stderr_preview: reason,
        });
      }
      for (const dpInput of buildDomainInputs()) {
        const probeId = `domain:${dpInput.domain}`;
        probeResults.push({
          id: probeId,
          kind: 'domain',
          visibility: 'public',
          hard_gate: true,
          status: 'incomplete',
          status_reason: reason,
          exit_code: 1,
          duration_ms: 0,
          log_truncated: false,
          stderr_preview: reason,
        });
      }
      if (willHaveL3 || l3ExpectedForTier) {
        critic = {
          ...critic,
          completion_status: 'incomplete',
          execution_errors: [...(critic.execution_errors ?? []), reason],
        };
      }
      if (willHaveAch) {
        achResult = {
          enabled: true,
          changed_files: effectiveChangedPaths,
          total_generated: 0,
          killed: 0,
          survived: 0,
          equivalent_filtered: 0,
          rubfake_suppressed: 0,
          timeout_errors: 0,
          mutation_score_pct: null,
          mutants: [],
          catching_tests: [],
          duration_ms: 0,
          baseline_test_status: 'harness_error',
          baseline_test_error: reason,
        };
      }
    } else {
      // Layer 1b: Phase A Out-of-Tree Holdouts (atomic query budget + stdin-piped Cleanroom exec)
      if (!shortCircuitTamper && holdoutsToExecute.length > 0) {
        let budgetAllowed = !holdoutBudgetExhausted;
        if (budgetAllowed && options.consumeHoldoutBudget !== false) {
          const budgetRes = await consumeHoldoutQueryBudget(
            projectDir,
            request.work_id,
            {
              hostDir: hostDataDir,
              maxQueries,
            }
          );
          queriesUsed = budgetRes.queries_used;
          budgetAllowed = budgetRes.allowed;
          if (!budgetRes.allowed) {
            holdoutBudgetExhausted = true;
          }
        }

        if (budgetAllowed) {
          for (const holdout of holdoutsToExecute) {
            const execRes = await executeHoldoutInCleanroom(holdout, {
              stageDir: executionStageDir,
              baseDir: executionBaseDir,
              allowUnsandboxed: request.allow_unsandboxed,
              projectConfigDir,
              hostDataDir,
              timeoutMs: holdout.timeout_ms ?? tierTimeout,
            });
            probeResults.push(execRes.probe_result);
            artifacts.push({
              name: `probe-${sanitizeArtifactSlug(holdout.id)}.txt`,
              content: `# Secret Holdout: ${holdout.id}\n# Mode: ${holdout.mode}\n# Summary: ${execRes.summary}\n`,
              target: { kind: 'probe', probeId: holdout.id },
            });
            if (execRes.disputed_spec) {
              disputedSpec = true;
            }
          }
        }
      }

      // Layer 1c (a): Command-backed Cleanroom Probes
      if (!shortCircuitTamper && !holdoutBudgetExhausted) {
        for (const probeDef of nonHoldoutProbesToRun) {
          const executed = await registry.executeProbe(probeDef, execFn, {
            workspaceDir: executionStageDir,
            baseWorkspaceDir: executionBaseDir,
            allowUnsandboxed: request.allow_unsandboxed,
            projectConfigDir,
            hostDataDir,
            timeoutMs: probeDef.timeout_ms ?? tierTimeout,
          });
          probeResults.push(executed.result);
          artifacts.push({
            name: `probe-${sanitizeArtifactSlug(probeDef.id)}.txt`,
            content: executed.artifactContent,
            target: { kind: 'probe', probeId: probeDef.id },
          });
        }

        for (const missingHoldoutId of missingExplicitHoldouts) {
          const prefixedId = toPrefixedHoldoutId(missingHoldoutId);
          const missingResult: ProbeResult = {
            id: prefixedId,
            kind: 'holdout',
            visibility: 'secret',
            hard_gate: true,
            status: 'missing_input',
            status_reason: `Explicitly requested holdout not found: ${prefixedId}`,
            exit_code: 1,
            duration_ms: 0,
            log_truncated: false,
            stderr_preview: `Holdout not found: ${prefixedId}`,
          };
          probeResults.push(missingResult);
          artifacts.push({
            name: `probe-${sanitizeArtifactSlug(prefixedId)}.txt`,
            content: `# Secret Holdout: ${prefixedId}\n# Error: Explicitly requested holdout not found\n`,
            target: { kind: 'probe', probeId: prefixedId },
          });
        }

        for (const missingId of filteredMissingProbes) {
          const missingResult: ProbeResult = {
            id: missingId,
            kind: missingId.startsWith('holdout:') ? 'holdout' : 'deterministic',
            visibility: missingId.startsWith('holdout:') ? 'secret' : 'public',
            hard_gate: true,
            status: 'missing_input',
            status_reason: `Probe not found in registry: ${missingId}`,
            exit_code: 1,
            duration_ms: 0,
            log_truncated: false,
            stderr_preview: `Probe not found in registry: ${missingId}`,
          };
          probeResults.push(missingResult);
          artifacts.push({
            name: `probe-${sanitizeArtifactSlug(missingId)}.txt`,
            content: `# Probe: ${missingId}\n# Error: Probe not found in registry\n`,
            target: { kind: 'probe', probeId: missingId },
          });
        }

        // Layer 1c (b): Deterministic Non-Code Domain Probe Packs
        for (const dpInput of buildDomainInputs()) {
          const dpRes = await runDomainProbe(dpInput);
          const probeRes = domainProbeResultToProbeResult(dpRes);
          probeResults.push(probeRes);
          artifacts.push({
            name: `probe-${sanitizeArtifactSlug(dpRes.probe_id)}.txt`,
            content: JSON.stringify(dpRes, null, 2) + '\n',
            target: { kind: 'probe', probeId: dpRes.probe_id },
          });
          domainFindings.push(...domainFindingsToCriticFindings(dpRes));
        }
      }

      // Layer 2: L3 Critic (standard single-pass or milestone Parallel Specialists) + Differential Falsification
      const hasPassingHardGateWitness = probeResults.some(
        (p) =>
          p.hard_gate === true &&
          p.exit_code === 0 &&
          !p.killed_reason &&
          (p.status === undefined || p.status === 'passed')
      );

      if (l3ExpectedForTier && providers.length === 0) {
        critic = {
          ...critic,
          findings: [...domainFindings],
          completion_status: 'incomplete',
        };
      } else {
        critic = {
          ...critic,
          findings: [...domainFindings],
        };
      }

      const shouldRunL3 =
        !shortCircuitTamper &&
        !disputedSpec &&
        !holdoutBudgetExhausted &&
        (request.tier !== 'fast' || hasHighTamper) &&
        providers.length > 0;

      if (shouldRunL3) {
        const effectiveCriticTier =
          request.tier === 'fast' ? 'standard' : request.tier;
        const projectMaxCostUsd = config.tiers?.[effectiveCriticTier]?.max_cost_usd;
        const projectMaxCostPctOfBuilder =
          config.tiers?.[effectiveCriticTier]?.max_cost_pct_of_builder;
        criticMeta = await runL3CriticPipeline({
          config: {
            tier: effectiveCriticTier,
            builder_model: request.builder_model,
            builder_cost_usd: request.builder_cost_usd,
            max_cost_usd: projectMaxCostUsd,
            providers,
            allow_unsandboxed: request.allow_unsandboxed,
            project_config_dir: projectConfigDir,
            host_data_dir: hostDataDir,
          },
          projectMaxCostUsd,
          projectMaxCostPctOfBuilder,
          goal: request.goal,
          contracts: request.contracts,
          protectedPaths: effectiveProtectedPaths,
          stageDir: executionStageDir,
          baseDir: executionBaseDir,
          baseRev: request.base_rev,
          anchorRev: request.anchor_rev,
          changedPaths: effectiveChangedPaths,
          probeSummaries: probeResults,
          tamperRadar,
          hasHardGateWitness: hasPassingHardGateWitness,
          revisitOverrides: revisitTriggers.overrides,
          requiredConsecutiveRuns: revisitTriggers.overrides.required_repro_runs,
          requireBaseRevPass:
            revisitTriggers.overrides.require_base_rev_differential,
        });

        if (criticMeta.disputedSpec) {
          disputedSpec = true;
        }
        routingCeiling = criticMeta.routingCeiling;

        critic = {
          ...criticMeta.critic,
          findings: [...criticMeta.critic.findings, ...domainFindings],
        };

        for (const outcome of criticMeta.outcomes) {
          if (outcome.proofOutput && outcome.proofOutput.length > 0) {
            artifacts.push({
              name: `repro-${sanitizeArtifactSlug(outcome.finding.id)}.log`,
              content: outcome.proofOutput,
              target: { kind: 'finding', findingId: outcome.finding.id },
            });
          }
        }
      }

      // Layer 2 (Step 2c): Phase B Post-Implementation ACH Targeted Mutants (milestone tier or HIGH tamper)
      const shouldRunAch =
        !shortCircuitTamper &&
        !disputedSpec &&
        !holdoutBudgetExhausted &&
        options.runAch !== false &&
        (request.tier === 'milestone' || hasHighTamper || options.runAch === true);

      if (shouldRunAch) {
        achResult = await runAchPipeline({
          baseDir: executionBaseDir,
          stageDir: executionStageDir,
          baseRev: request.base_rev,
          anchorRev: request.anchor_rev,
          changedPaths: effectiveChangedPaths,
          allowUnsandboxed: request.allow_unsandboxed,
          timeoutMs: tierTimeout,
          expandedRubFake: revisitTriggers.overrides.expanded_rubfake_exemptions,
          revisitTriggers,
          execFn: options.execFn,
        });
      }
    }
  } finally {
    await Promise.all([
      snapshotBaseDir
        ? fs.rm(snapshotBaseDir, { recursive: true, force: true }).catch(() => undefined)
        : undefined,
      snapshotStageDir
        ? fs.rm(snapshotStageDir, { recursive: true, force: true }).catch(() => undefined)
        : undefined,
    ]);
  }

  if (baseExecutionUnbound) {
    routingCeiling = 'human_required';
  }

  const route = routeVerification({
    tier: request.tier,
    tamperRadar,
    probes: probeResults,
    critic,
    changedPaths: effectiveChangedPaths,
    lowRiskAutoAllowlist: config.low_risk_auto_allowlist ?? [],
    policyAudit,
    ach: achResult,
    disputedSpec,
    holdoutBudgetExhausted,
    routingCeiling,
  });

  const rawScore =
    options.rawScore ??
    computeBundleRawScore({
      verdict: route.verdict,
      tamper_radar: tamperRadar,
      probes: probeResults,
      critic,
    });
  const calibratedProbability = calibrationState.model
    ? predictCalibratedProbability(calibrationState.model, rawScore)
    : null;

  const bundle: EvidenceBundle = {
    schema_version: 2,
    id: generateBundleId(),
    work_id: request.work_id,
    base_rev: request.base_rev,
    anchor_rev: request.anchor_rev,
    tier: request.tier,
    sandbox_driver: sandboxDriver,
    verdict: route.verdict,
    evidence_level: route.evidence_level,
    calibrated_probability: calibratedProbability,
    raw_score: rawScore,
    calibration_event: CALIBRATION_EVENT,
    routing: route.routing,
    tamper_radar: tamperRadar,
    probes: probeResults,
    critic,
    holdout_budget: {
      queries_used: queriesUsed,
      max_queries: maxQueries,
      ...(holdoutBudgetExhausted ? { exhausted: true } : {}),
    },
    ...(policyAudit ? { policy_audit: policyAudit } : {}),
    ...(achResult ? { ach: achResult } : {}),
    revisit_triggers: revisitTriggers,
    created_at: new Date().toISOString(),
  };

  if (options.writeBundle === false) {
    return {
      bundle,
      routingReasons: route.reasons,
      ...(criticMeta ? { criticMeta } : {}),
    };
  }

  const written = await writeSignedBundle(projectDir, bundle, artifacts, {
    hostDir: hostDataDir,
  });

  return {
    bundle: written.bundle,
    envelope: written.envelope,
    bundlePath: written.bundlePath,
    artifactPaths: written.artifactPaths,
    routingReasons: route.reasons,
    ...(criticMeta ? { criticMeta } : {}),
  };
}
