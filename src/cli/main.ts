#!/usr/bin/env node
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { runAchPipeline } from '../ach/index.js';
import {
  computeBundleRawScore,
  recordHumanResolution,
  runProjectCalibration,
} from '../calibration/index.js';
import {
  HttpCriticProvider,
  MockCriticProvider,
} from '../critic/index.js';
import {
  formatBundleView,
  readBundle,
  verifyStoredBundle,
} from '../crypto/index.js';
import {
  generatePhaseAHoldouts,
  promoteHoldoutMode,
  type HoldoutPromotionReason,
} from '../holdout/index.js';
import {
  exportPolicy,
  type PolicyExportFormat,
} from '../policy/index.js';
import { runVerification } from '../pipeline/index.js';
import { ProbeRegistry, runDomainProbe } from '../probes/index.js';
import { CleanroomRunner } from '../sandbox/index.js';
import {
  createDefaultConfig,
  getHostDataDir,
  getProjectVerifyDir,
  initProject,
  loadConfig,
} from '../storage/index.js';
import { GitDiffError, runTamperRadar, validateSnapshotDirectory } from '../tamper/index.js';
import type {
  CalibrationMethod,
  ContractSpec,
  CriticLLMProvider,
  DomainProbeInput,
  DomainProbeType,
  HumanResolutionOutcome,
  HumanResolutionRecord,
  ModelFamily,
  OrdinalEvidenceLevel,
  ProbeKind,
  VerificationTier,
  VerifyConfig,
  VerifyRequest,
} from '../types/index.js';

interface ParsedArgs {
  positionals: string[];
  flags: Record<string, string | boolean | string[]>;
}

const BOOLEAN_FLAGS = new Set([
  'json',
  'help',
  'version',
  'force',
  'allow-unsandboxed',
  'proven-only',
  'for-worker',
  'no-holdouts',
  'no-ach',
  'expanded-rubfake',
  'had-proven',
  'use-playwright',
]);

function parseCliArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean | string[]> = {};

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;
    if (!token.startsWith('-')) {
      positionals.push(token);
      continue;
    }

    if (token === '-h' || token === '--help') {
      flags.help = true;
      continue;
    }
    if (token === '-v' || token === '--version') {
      flags.version = true;
      continue;
    }

    const eqIdx = token.indexOf('=');
    let key: string;
    let val: string | boolean;
    if (eqIdx !== -1) {
      const stripped = token.replace(/^--?/, '');
      const sEq = stripped.indexOf('=');
      key = stripped.slice(0, sEq);
      val = stripped.slice(sEq + 1);
    } else {
      key = token.replace(/^--?/, '');
      const next = argv[i + 1];
      if (
        !BOOLEAN_FLAGS.has(key) &&
        next !== undefined &&
        !next.startsWith('-')
      ) {
        val = next;
        i += 1;
      } else {
        val = true;
      }
    }

    const existing = flags[key];
    if (existing === undefined) {
      flags[key] = val;
    } else if (Array.isArray(existing)) {
      if (typeof val === 'string') existing.push(val);
    } else if (typeof existing === 'string' && typeof val === 'string') {
      flags[key] = [existing, val];
    } else {
      flags[key] = val;
    }
  }

  return { positionals, flags };
}

function getStringFlag(
  flags: ParsedArgs['flags'],
  key: string
): string | undefined {
  const val = flags[key];
  if (typeof val === 'string') return val;
  if (Array.isArray(val)) return val[val.length - 1];
  return undefined;
}

function getStringArrayFlag(
  flags: ParsedArgs['flags'],
  key: string
): string[] {
  const val = flags[key];
  if (typeof val === 'string') return [val];
  if (Array.isArray(val)) return val;
  return [];
}

function getBoolFlag(flags: ParsedArgs['flags'], key: string): boolean {
  return flags[key] === true || flags[key] === 'true';
}

async function isExistingDirectory(p: string): Promise<boolean> {
  try {
    const st = await fs.stat(p);
    return st.isDirectory();
  } catch {
    return false;
  }
}

async function loadConfigOrDefault(projectDir: string): Promise<VerifyConfig> {
  try {
    return await loadConfig(projectDir);
  } catch {
    return createDefaultConfig(projectDir, '');
  }
}

async function loadContractsFromPaths(paths: string[]): Promise<ContractSpec[]> {
  const contracts: ContractSpec[] = [];
  for (const rawPath of paths) {
    const raw = await fs.readFile(path.resolve(rawPath), 'utf8');
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (Array.isArray(parsed)) {
        contracts.push(...(parsed as ContractSpec[]));
        continue;
      }
      if (parsed && typeof parsed === 'object' && 'body' in parsed) {
        contracts.push(parsed as ContractSpec);
        continue;
      }
    } catch {
      // Plain text/markdown contract
    }
    contracts.push({
      id: path.basename(rawPath, path.extname(rawPath)),
      pinned_by: 'human',
      body: raw,
    });
  }
  return contracts;
}

function printOutput(
  data: unknown,
  jsonMode: boolean,
  humanFormatter: () => string
): void {
  if (jsonMode) {
    process.stdout.write(JSON.stringify(data, null, 2) + '\n');
  } else {
    process.stdout.write(humanFormatter() + '\n');
  }
}

function buildDomainProbeInputFromFlags(
  domain: DomainProbeType,
  workspaceDir: string,
  flags: ParsedArgs['flags'],
  baseWorkspaceDir?: string
): DomainProbeInput {
  const rawInput =
    getStringFlag(flags, 'domain-input') ?? getStringFlag(flags, 'dataset');
  const resolvedInput = rawInput ? path.resolve(rawInput) : undefined;
  const usePlaywright = getBoolFlag(flags, 'use-playwright');
  const data: Record<string, unknown> = {};

  if (resolvedInput) {
    data.input_path = resolvedInput;
  }
  if (usePlaywright) {
    data.use_playwright = true;
  }

  return {
    domain,
    workspace_dir: workspaceDir,
    ...(baseWorkspaceDir ? { base_workspace_dir: baseWorkspaceDir } : {}),
    allow_unsandboxed: getBoolFlag(flags, 'allow-unsandboxed'),
    ...(Object.keys(data).length > 0 ? { data } : {}),
  };
}

interface MockFixtureEntry {
  name?: string;
  model?: string;
  defaultModel?: string;
  family?: ModelFamily;
  costPerCallUsd?: number;
  cost_per_call_usd?: number;
  responses?: Record<string, unknown>;
}

function normalizeMockResponses(
  raw?: Record<string, unknown>
): Partial<Record<'task_first_checklist' | 'diff_analysis' | 'repro_repair', string>> | undefined {
  if (!raw) return undefined;
  const out: Partial<
    Record<'task_first_checklist' | 'diff_analysis' | 'repro_repair', string>
  > = {};
  for (const stage of [
    'task_first_checklist',
    'diff_analysis',
    'repro_repair',
  ] as const) {
    if (raw[stage] !== undefined) {
      out[stage] =
        typeof raw[stage] === 'string'
          ? (raw[stage] as string)
          : JSON.stringify(raw[stage]);
    }
  }
  return out;
}

async function loadMockFixtureProviders(
  fixturePath: string,
  modelOverride?: string
): Promise<CriticLLMProvider[]> {
  const raw = await fs.readFile(path.resolve(fixturePath), 'utf8');
  const parsed = JSON.parse(raw) as
    | MockFixtureEntry
    | { providers: MockFixtureEntry[] };
  const entries =
    'providers' in parsed && Array.isArray(parsed.providers)
      ? parsed.providers
      : [parsed as MockFixtureEntry];

  return entries.map((entry, idx) => {
    const defaultModel =
      modelOverride ?? entry.defaultModel ?? entry.model ?? 'claude-sonnet-5.5';
    return new MockCriticProvider({
      name: entry.name ?? `mock-fixture-${idx + 1}`,
      defaultModel,
      family: entry.family,
      costPerCallUsd: entry.costPerCallUsd ?? entry.cost_per_call_usd ?? 0.01,
      responses: normalizeMockResponses(entry.responses),
      isMock: true,
      providerOrigin: 'mock_fixture',
    });
  });
}

async function buildCliCriticProviders(
  flags: ParsedArgs['flags']
): Promise<CriticLLMProvider[]> {
  const providerFlag = getStringFlag(flags, 'critic-provider');
  const modelFlag = getStringFlag(flags, 'critic-model');
  const mockFixtureFlag = getStringFlag(flags, 'critic-mock-fixture');

  const mode = providerFlag ?? (mockFixtureFlag ? 'mock-fixture' : 'auto');

  if (mode === 'mock-fixture') {
    if (!mockFixtureFlag) {
      throw new Error(
        '--critic-provider mock-fixture requires --critic-mock-fixture <JSON_PATH>'
      );
    }
    return loadMockFixtureProviders(mockFixtureFlag, modelFlag);
  }

  if (
    mode === 'anthropic' ||
    mode === 'openai' ||
    mode === 'google' ||
    mode === 'deepseek'
  ) {
    const defaults: Record<
      'anthropic' | 'openai' | 'google' | 'deepseek',
      { model: string; apiKey: string | undefined }
    > = {
      anthropic: {
        model: modelFlag ?? 'claude-sonnet-4-20250514',
        apiKey: process.env.ANTHROPIC_API_KEY,
      },
      openai: {
        model: modelFlag ?? 'gpt-4.1',
        apiKey: process.env.OPENAI_API_KEY,
      },
      google: {
        model: modelFlag ?? 'gemini-2.5-pro',
        apiKey: process.env.GEMINI_API_KEY ?? process.env.GOOGLE_API_KEY,
      },
      deepseek: {
        model: modelFlag ?? 'deepseek-chat',
        apiKey: process.env.DEEPSEEK_API_KEY,
      },
    };
    const spec = defaults[mode];
    return [
      new HttpCriticProvider({
        family: mode,
        defaultModel: spec.model,
        apiKey: spec.apiKey,
      }),
    ];
  }

  if (mode !== 'auto') {
    throw new Error(
      `Invalid --critic-provider: ${mode} (expected auto|anthropic|openai|google|deepseek|mock-fixture)`
    );
  }

  if (mockFixtureFlag) {
    return loadMockFixtureProviders(mockFixtureFlag, modelFlag);
  }

  const providers: CriticLLMProvider[] = [];
  if (process.env.ANTHROPIC_API_KEY) {
    providers.push(
      new HttpCriticProvider({
        family: 'anthropic',
        defaultModel: modelFlag ?? 'claude-sonnet-4-20250514',
        apiKey: process.env.ANTHROPIC_API_KEY,
      })
    );
  }
  if (process.env.OPENAI_API_KEY) {
    providers.push(
      new HttpCriticProvider({
        family: 'openai',
        defaultModel: modelFlag ?? 'gpt-4.1',
        apiKey: process.env.OPENAI_API_KEY,
      })
    );
  }
  if (process.env.GEMINI_API_KEY ?? process.env.GOOGLE_API_KEY) {
    providers.push(
      new HttpCriticProvider({
        family: 'google',
        defaultModel: modelFlag ?? 'gemini-2.5-pro',
        apiKey: process.env.GEMINI_API_KEY ?? process.env.GOOGLE_API_KEY,
      })
    );
  }
  if (process.env.DEEPSEEK_API_KEY) {
    providers.push(
      new HttpCriticProvider({
        family: 'deepseek',
        defaultModel: modelFlag ?? 'deepseek-chat',
        apiKey: process.env.DEEPSEEK_API_KEY,
      })
    );
  }
  return providers;
}

function printHelp(): void {
  process.stdout.write(`tobi-verify (v2.0) — Anti-Tampering Verification & Proof-Carrying Evidence Engine

Usage:
  tobi-verify init [DIR] [--json]
  tobi-verify tamper --base <REV_OR_DIR> --head <REV_OR_DIR> [DIR] [--coverage <PATH>] [--json]
  tobi-verify holdout generate --work <WK_ID> [--contract <CT_PATH>] [--dir <DIR>] [--mode soft_check|hard_gate] [--json]
  tobi-verify holdout promote --work <WK_ID> --id <HO_ID> --reason <human_pinned|base_rev_passed> [--dir <DIR>] [--json]
  tobi-verify ach --base <DIR_OR_REV> --head <DIR_OR_REV> [--work <WK_ID>] [--allow-unsandboxed] [--json]
  tobi-verify calibrate [--method auto|isotonic|platt] [--input <JSON>] [--dir <DIR>] [--json]
  tobi-verify calibrate record --bundle <EV_ID> --outcome <confirmed|false_alarm|fast_escape|clean> [--dir <DIR>] [--json]
  tobi-verify run --work <WK_ID> --tier <fast|standard|milestone> --base-dir <BASE_PATH> --stage-dir <STAGE_PATH> [--project-dir <DIR>] [--domain <DOMAIN>] [--domain-input <PATH>] [--dataset <PATH>] [--critic-provider <auto|anthropic|openai|google|deepseek|mock-fixture>] [--critic-model <MODEL>] [--critic-mock-fixture <JSON_PATH>] [--allow-unsandboxed] [--json]
  tobi-verify bundle show <EV_ID> [--dir <DIR>] [--proven-only] [--for-worker] [--json]
  tobi-verify bundle verify-sig <EV_ID> [--dir <DIR>] [--json]
  tobi-verify policy export --format <seatbelt|bwrap|json|sandbox-profile> [--dir <DIR>] [--json]
  tobi-verify probe list [--dir <DIR>] [--kind <deterministic|holdout|domain>] [--json]
  tobi-verify probe test <PROBE_ID> [--dir <DIR>] [--workspace <DIR>] [--domain-input <PATH>] [--dataset <PATH>] [--use-playwright] [--allow-unsandboxed] [--json]

Exit codes: 0=ok, 1=error/failed, 2=tamper/conflict
`);
}

export async function runCli(argv: string[]): Promise<number> {
  const { positionals, flags } = parseCliArgs(argv);
  const jsonMode = getBoolFlag(flags, 'json');

  if (getBoolFlag(flags, 'help') || positionals.length === 0) {
    printHelp();
    return 0;
  }

  if (getBoolFlag(flags, 'version')) {
    printOutput({ version: '2.0.0' }, jsonMode, () => 'tobi-verify 2.0.0');
    return 0;
  }

  const cmd = positionals[0]!;
  const hostDir = getStringFlag(flags, 'host-dir');

  try {
    if (cmd === 'init') {
      const targetDir = path.resolve(
        positionals[1] ?? getStringFlag(flags, 'dir') ?? process.cwd()
      );
      const res = await initProject(targetDir, {
        hostDir,
        force: getBoolFlag(flags, 'force'),
      });
      printOutput(
        {
          created: res.created,
          configPath: res.configPath,
          keyid: res.keypair.keyid,
          projectDir: targetDir,
        },
        jsonMode,
        () =>
          `${res.created ? 'Initialized' : 'Loaded'} tobi-verify at ${res.configPath} (keyid: ${res.keypair.keyid})`
      );
      return 0;
    }

    if (cmd === 'tamper') {
      const baseFlag =
        getStringFlag(flags, 'base-dir') ?? getStringFlag(flags, 'base');
      const headFlag =
        getStringFlag(flags, 'stage-dir') ?? getStringFlag(flags, 'head');

      if (!baseFlag || !headFlag) {
        throw new Error(
          'tamper requires --base <REV|DIR> and --head <REV|DIR> (or --base-dir / --stage-dir)'
        );
      }

      const baseIsDir = await isExistingDirectory(baseFlag);
      const headIsDir = await isExistingDirectory(headFlag);
      const repoDir = path.resolve(
        positionals[1] ??
          getStringFlag(flags, 'dir') ??
          (baseIsDir ? baseFlag : process.cwd())
      );
      const cliProtected = getStringArrayFlag(flags, 'protected');

      let result;
      if (baseIsDir || headIsDir) {
        const config = await loadConfigOrDefault(repoDir);
        const protectedPaths = Array.from(
          new Set([
            '.tobi-verify/verify.json',
            ...config.protected_paths,
            ...cliProtected,
          ])
        );
        result = await runTamperRadar({
          baseDir: baseIsDir ? path.resolve(baseFlag) : repoDir,
          stageDir: headIsDir ? path.resolve(headFlag) : repoDir,
          baseRev: baseIsDir ? undefined : baseFlag,
          anchorRev: headIsDir ? undefined : headFlag,
          baseProtectedPaths: config.protected_paths,
          protectedPaths,
          coverageArtifactPath: getStringFlag(flags, 'coverage'),
          allowedSentinelErrors: config.allowed_sentinel_errors,
          config,
        });
      } else {
        // Git revision mode: let runTamperRadar load .tobi-verify/verify.json from baseRev
        // rather than reading working-tree verify.json (R06).
        const protectedPaths = Array.from(
          new Set(['.tobi-verify/verify.json', ...cliProtected])
        );
        result = await runTamperRadar({
          baseDir: repoDir,
          stageDir: repoDir,
          baseRev: baseFlag,
          anchorRev: headFlag,
          protectedPaths,
          coverageArtifactPath: getStringFlag(flags, 'coverage'),
        });
      }

      printOutput(result, jsonMode, () => {
        const lines = [
          `Tamper Radar: ${result.status} (hits=${result.hits.length}, diff_coverage=${result.diff_line_coverage_pct ?? 'n/a'}%)`,
        ];
        for (const hit of result.hits) {
          lines.push(
            `  [${hit.severity}] ${hit.rule_id} ${hit.file}${hit.line ? `:${hit.line}` : ''} - ${hit.message}`
          );
        }
        return lines.join('\n');
      });

      return result.status === 'tamper_detected' ? 2 : 0;
    }

    if (cmd === 'ach') {
      const repoDir = path.resolve(
        positionals[1] ?? getStringFlag(flags, 'dir') ?? process.cwd()
      );
      const baseFlag =
        getStringFlag(flags, 'base-dir') ?? getStringFlag(flags, 'base');
      const headFlag =
        getStringFlag(flags, 'stage-dir') ?? getStringFlag(flags, 'head');

      if (!baseFlag || !headFlag) {
        throw new Error(
          'ach requires --base <REV|DIR> and --head <REV|DIR> (or --base-dir / --stage-dir)'
        );
      }

      const baseIsDir = await isExistingDirectory(baseFlag);
      const headIsDir = await isExistingDirectory(headFlag);

      const result = await runAchPipeline({
        baseDir: baseIsDir ? path.resolve(baseFlag) : repoDir,
        stageDir: headIsDir ? path.resolve(headFlag) : repoDir,
        baseRev: baseIsDir ? undefined : baseFlag,
        anchorRev: headIsDir ? undefined : headFlag,
        allowUnsandboxed: getBoolFlag(flags, 'allow-unsandboxed'),
        expandedRubFake: getBoolFlag(flags, 'expanded-rubfake'),
      });

      printOutput(result, jsonMode, () =>
        `ACH Mutants: generated=${result.total_generated} killed=${result.killed} survived=${result.survived} equiv=${result.equivalent_filtered} rubfake=${result.rubfake_suppressed} score=${result.mutation_score_pct ?? 'n/a'}%`
      );
      return 0;
    }

    if (cmd === 'calibrate') {
      const sub = positionals[1];
      const projectDir = path.resolve(
        getStringFlag(flags, 'dir') ?? process.cwd()
      );

      if (sub === 'record') {
        const bundleId = getStringFlag(flags, 'bundle');
        const outcomeRaw = getStringFlag(flags, 'outcome');
        if (!bundleId || !outcomeRaw) {
          throw new Error(
            'calibrate record requires --bundle <EV_ID> and --outcome <confirmed|false_alarm|fast_escape|clean>'
          );
        }
        const validOutcomes: HumanResolutionOutcome[] = [
          'confirmed',
          'false_alarm',
          'fast_escape',
          'clean',
        ];
        if (!validOutcomes.includes(outcomeRaw as HumanResolutionOutcome)) {
          throw new Error(`Invalid --outcome: ${outcomeRaw}`);
        }

        let workId = getStringFlag(flags, 'work');
        let tier = getStringFlag(flags, 'tier') as VerificationTier | undefined;
        let evidenceLevel = getStringFlag(flags, 'evidence-level') as
          | OrdinalEvidenceLevel
          | undefined;
        let hadProven = getBoolFlag(flags, 'had-proven');
        let persistedRawScore: number | null = null;

        try {
          const { bundle } = await readBundle(projectDir, bundleId);
          workId = workId ?? bundle.work_id;
          tier = tier ?? bundle.tier;
          evidenceLevel = evidenceLevel ?? bundle.evidence_level;
          persistedRawScore = bundle.raw_score ?? computeBundleRawScore(bundle);
          if (!flags['had-proven']) {
            hadProven = bundle.critic.findings.some((f) => f.grade === 'PROVEN');
          }
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
            throw new Error(
              `Failed to read stored bundle "${bundleId}": ${err instanceof Error ? err.message : String(err)}`,
              { cause: err },
            );
          }
          // Bundle not found locally: record with raw_score: null unless --raw-score is supplied
        }

        const rawScoreStr = getStringFlag(flags, 'raw-score');
        let resolvedRawScore: number | null;
        if (rawScoreStr !== undefined) {
          const parsedFlagScore = Number(rawScoreStr);
          if (!Number.isFinite(parsedFlagScore)) {
            throw new Error(`Invalid --raw-score: ${rawScoreStr}`);
          }
          resolvedRawScore = parsedFlagScore;
        } else {
          resolvedRawScore = persistedRawScore;
        }

        const record: HumanResolutionRecord = {
          bundle_id: bundleId,
          ...(workId ? { work_id: workId } : {}),
          outcome: outcomeRaw as HumanResolutionOutcome,
          ...(tier ? { tier } : {}),
          ...(evidenceLevel ? { evidence_level: evidenceLevel } : {}),
          raw_score: resolvedRawScore,
          had_proven_finding: hadProven,
          notes: getStringFlag(flags, 'notes'),
          resolved_at: new Date().toISOString(),
        };

        const state = await recordHumanResolution(projectDir, record);
        printOutput(
          {
            recorded: record,
            total_records: state.records.length,
            triggers: state.triggers,
          },
          jsonMode,
          () =>
            `Recorded resolution for ${bundleId} (${record.outcome}). Total records=${state.records.length}, anti_honk=${state.triggers.anti_honk_active}, fast_escape_guard=${state.triggers.fast_escape_guard_active}`
        );
        return 0;
      }

      // `tobi-verify calibrate [--method auto|isotonic|platt] [--input <JSON>]`
      const methodRaw = getStringFlag(flags, 'method') ?? 'auto';
      if (
        methodRaw !== 'auto' &&
        methodRaw !== 'isotonic' &&
        methodRaw !== 'platt'
      ) {
        throw new Error(`Invalid --method: ${methodRaw}`);
      }

      const inputPath = getStringFlag(flags, 'input');
      let records: HumanResolutionRecord[] | undefined;
      if (inputPath) {
        const raw = await fs.readFile(path.resolve(inputPath), 'utf8');
        const parsed = JSON.parse(raw) as
          | HumanResolutionRecord[]
          | { records: HumanResolutionRecord[] };
        records = Array.isArray(parsed) ? parsed : parsed.records;
      }

      const minSamplesRaw = getStringFlag(flags, 'min-samples');
      const maxEceRaw = getStringFlag(flags, 'max-ece');
      const minSamples = minSamplesRaw !== undefined ? Number(minSamplesRaw) : undefined;
      const maxEce = maxEceRaw !== undefined ? Number(maxEceRaw) : undefined;
      if (minSamples !== undefined && !Number.isFinite(minSamples)) {
        throw new Error(`Invalid --min-samples: ${minSamplesRaw}`);
      }
      if (maxEce !== undefined && !Number.isFinite(maxEce)) {
        throw new Error(`Invalid --max-ece: ${maxEceRaw}`);
      }

      const result = await runProjectCalibration(projectDir, {
        method: methodRaw as CalibrationMethod | 'auto',
        records,
        minSamples,
        maxEce,
      });

      printOutput(result, jsonMode, () =>
        `Calibration (${result.model.method}${result.model.experimental ? ', experimental' : ''}): unlocked=${result.model.unlocked}, samples=${result.model.sample_count}/${result.model.min_samples_required}, ece=${result.model.ece ?? 'n/a'}`
      );
      return 0;
    }

    if (cmd === 'holdout') {
      const sub = positionals[1];
      const projectDir = path.resolve(
        getStringFlag(flags, 'dir') ??
          getStringFlag(flags, 'project-dir') ??
          process.cwd()
      );
      const workId = getStringFlag(flags, 'work');
      if (!workId) {
        throw new Error(`holdout ${sub ?? ''} requires --work <WK_ID>`);
      }

      if (sub === 'generate') {
        const contractPath = getStringFlag(flags, 'contract');
        const contractBody = getStringFlag(flags, 'contract-body');
        const contractId = getStringFlag(flags, 'contract-id') ?? 'ct-cli@v1';
        const modeRaw = getStringFlag(flags, 'mode');
        const mode =
          modeRaw === 'hard_gate'
            ? 'hard_gate'
            : modeRaw === 'soft_check' || !modeRaw
              ? 'soft_check'
              : (() => {
                  throw new Error(`Invalid --mode: ${modeRaw}`);
                })();
        const maxQueriesRaw = getStringFlag(flags, 'max-queries');
        const maxQueries = maxQueriesRaw ? Number(maxQueriesRaw) : undefined;

        const contracts: ContractSpec[] = contractBody
          ? [{ id: contractId, pinned_by: 'human', body: contractBody }]
          : [];

        if (!contractPath && contracts.length === 0) {
          throw new Error(
            'holdout generate requires --contract <CT_PATH> or --contract-body <TEXT>'
          );
        }

        const res = await generatePhaseAHoldouts({
          work_id: workId,
          contracts,
          contract_path: contractPath ? path.resolve(contractPath) : undefined,
          project_dir: projectDir,
          base_dir: getStringFlag(flags, 'base-dir'),
          stage_dir: getStringFlag(flags, 'stage-dir'),
          mode,
          max_queries: maxQueries,
          host_dir: hostDir,
        });

        printOutput(res, jsonMode, () =>
          `Generated ${res.holdouts.length} Phase A holdout(s) for ${workId} (${res.holdouts.map((h) => `${h.id}:${h.mode}`).join(', ')})`
        );
        return 0;
      }

      if (sub === 'promote') {
        const holdoutId = getStringFlag(flags, 'id');
        const reason = getStringFlag(flags, 'reason') as
          | HoldoutPromotionReason
          | undefined;
        if (!holdoutId || !reason) {
          throw new Error(
            'holdout promote requires --id <HO_ID> and --reason <human_pinned|base_rev_passed>'
          );
        }
        const promoted = await promoteHoldoutMode(
          projectDir,
          workId,
          holdoutId,
          reason,
          { hostDir }
        );
        printOutput(promoted, jsonMode, () =>
          `Promoted holdout ${promoted.id} to ${promoted.mode} (${promoted.promoted_by})`
        );
        return 0;
      }

      throw new Error(`Unknown holdout subcommand: ${sub ?? '(missing)'}`);
    }

    if (cmd === 'run') {
      const workId = getStringFlag(flags, 'work') ?? `wk-${Date.now()}`;
      const tierRaw = getStringFlag(flags, 'tier') ?? 'fast';
      if (
        tierRaw !== 'fast' &&
        tierRaw !== 'standard' &&
        tierRaw !== 'milestone'
      ) {
        throw new Error(`Invalid --tier: ${tierRaw}`);
      }
      const tier: VerificationTier = tierRaw;

      const baseDir = getStringFlag(flags, 'base-dir');
      const stageDir = getStringFlag(flags, 'stage-dir');
      if (!baseDir || !stageDir) {
        throw new Error(
          'run requires --base-dir <BASE_PATH> and --stage-dir <STAGE_PATH>'
        );
      }

      // Validate both snapshot directories before loading config or creating any files/directories (R04)
      await validateSnapshotDirectory(path.resolve(baseDir), 'base_workspace_path');
      await validateSnapshotDirectory(path.resolve(stageDir), 'stage_workspace_path');

      // Always load trusted policy from explicit --project-dir / --dir or baseDir (never untrusted stageDir) (#02)
      const projectDir = path.resolve(
        getStringFlag(flags, 'project-dir') ??
          getStringFlag(flags, 'dir') ??
          baseDir
      );
      const probes = getStringArrayFlag(flags, 'probe');
      const protectedPaths = getStringArrayFlag(flags, 'protected');
      const contractPaths = getStringArrayFlag(flags, 'contract');
      const contracts =
        contractPaths.length > 0
          ? await loadContractsFromPaths(contractPaths)
          : [];
      const domains = getStringArrayFlag(flags, 'domain') as DomainProbeType[];
      const holdouts = getStringArrayFlag(flags, 'holdout');
      const builderCostRaw = getStringFlag(flags, 'builder-cost');

      const explicitDomains = new Set<DomainProbeType>(domains);
      const hasDomainInputOverrides = Boolean(
        getStringFlag(flags, 'domain-input') ??
          getStringFlag(flags, 'dataset') ??
          getBoolFlag(flags, 'use-playwright')
      );
      if (hasDomainInputOverrides) {
        for (const p of probes) {
          if (
            p === 'domain:research' ||
            p === 'domain:financial' ||
            p === 'domain:web' ||
            p === 'domain:legal'
          ) {
            explicitDomains.add(p.slice('domain:'.length) as DomainProbeType);
          }
        }
      }

      const domainProbes: DomainProbeInput[] = Array.from(explicitDomains).map(
        (domain) =>
          buildDomainProbeInputFromFlags(
            domain,
            path.resolve(stageDir),
            flags,
            path.resolve(baseDir)
          )
      );

      const criticProviders = await buildCliCriticProviders(flags);

      const request: VerifyRequest = {
        work_id: workId,
        tier,
        base_workspace_path: path.resolve(baseDir),
        stage_workspace_path: path.resolve(stageDir),
        base_rev: getStringFlag(flags, 'base-rev') ?? 'base',
        anchor_rev: getStringFlag(flags, 'anchor-rev') ?? 'head',
        builder_model: getStringFlag(flags, 'builder-model'),
        builder_cost_usd: builderCostRaw ? Number(builderCostRaw) : undefined,
        goal: getStringFlag(flags, 'goal') ?? `Verify work ${workId}`,
        contracts,
        protected_paths: protectedPaths,
        probes: probes.length > 0 ? probes : ['builtin:ast-tamper-radar'],
        holdouts: holdouts.length > 0 ? holdouts : undefined,
        domain_probes: domainProbes.length > 0 ? domainProbes : undefined,
        allow_unsandboxed: getBoolFlag(flags, 'allow-unsandboxed'),
        coverage_artifact_path: getStringFlag(flags, 'coverage'),
      };

      const out = await runVerification(request, {
        projectDir,
        hostDataDir: hostDir,
        criticProviders,
        skipStoredHoldouts: getBoolFlag(flags, 'no-holdouts'),
        runAch: getBoolFlag(flags, 'no-ach') ? false : undefined,
      });

      const criticDegraded =
        out.bundle.critic.completion_status === 'incomplete' ||
        out.bundle.critic.completion_status === 'failed';
      const degradationNotice = criticDegraded
        ? `L3 critic degraded (${out.bundle.critic.completion_status}): ${(out.bundle.critic.execution_errors ?? out.bundle.critic.parse_errors ?? out.routingReasons).join('; ')}; routed to ${out.bundle.routing}`
        : undefined;

      printOutput(
        {
          bundle: out.bundle,
          bundlePath: out.bundlePath,
          routingReasons: out.routingReasons,
          ...(degradationNotice ? { degradationNotice } : {}),
        },
        jsonMode,
        () => {
          const lines = [
            `Bundle ${out.bundle.id} (${out.bundle.work_id}): verdict=${out.bundle.verdict} level=${out.bundle.evidence_level} routing=${out.bundle.routing} driver=${out.bundle.sandbox_driver}`,
          ];
          if (degradationNotice) {
            lines.push(`WARNING: ${degradationNotice}`);
          }
          for (const p of out.bundle.probes) {
            if (
              p.status === 'missing_input' ||
              p.status === 'harness_error' ||
              p.status === 'incomplete' ||
              p.status === 'skipped'
            ) {
              lines.push(
                `Notice: probe ${p.id} status=${p.status}${p.status_reason ? ` (${p.status_reason})` : ''}`
              );
            }
          }
          return lines.join('\n');
        }
      );

      if (
        out.bundle.verdict === 'tamper_detected' ||
        out.bundle.verdict === 'disputed_spec'
      ) {
        return 2;
      }
      return out.bundle.verdict === 'passed' ? 0 : 1;
    }

    if (cmd === 'bundle') {
      const sub = positionals[1];
      const evId = positionals[2];
      const projectDir = path.resolve(
        getStringFlag(flags, 'dir') ?? process.cwd()
      );

      if (!evId) {
        throw new Error(`bundle ${sub ?? ''} requires <EV_ID>`);
      }

      if (sub === 'show') {
        const { bundle } = await readBundle(projectDir, evId);
        const view = formatBundleView(bundle, {
          provenOnly: getBoolFlag(flags, 'proven-only'),
          forWorker: getBoolFlag(flags, 'for-worker'),
        });
        printOutput(view, jsonMode, () => JSON.stringify(view, null, 2));
        return 0;
      }

      if (sub === 'verify-sig') {
        const res = await verifyStoredBundle(projectDir, evId, { hostDir });
        printOutput(res, jsonMode, () =>
          res.valid
            ? `VALID: ${evId} (keyid=${res.keyid}, artifacts=${res.verifiedArtifacts.length})`
            : `INVALID: ${evId} (${res.reason ?? 'verification failed'})`
        );
        return res.valid ? 0 : 1;
      }

      throw new Error(`Unknown bundle subcommand: ${sub ?? '(missing)'}`);
    }

    if (cmd === 'policy') {
      const sub = positionals[1];
      if (sub !== 'export') {
        throw new Error(`Unknown policy subcommand: ${sub ?? '(missing)'}`);
      }
      const projectDir = path.resolve(
        getStringFlag(flags, 'dir') ?? process.cwd()
      );
      const formatRaw = getStringFlag(flags, 'format') ?? 'sandbox-profile';
      const validFormats: PolicyExportFormat[] = [
        'seatbelt',
        'bwrap',
        'json',
        'sandbox-profile',
      ];
      if (!validFormats.includes(formatRaw as PolicyExportFormat)) {
        throw new Error(`Invalid policy export format: ${formatRaw}`);
      }

      const config = await loadConfigOrDefault(projectDir);
      const exported = exportPolicy(config, formatRaw as PolicyExportFormat, {
        workspaceDir: projectDir,
        hostDir,
      });

      if (jsonMode) {
        if (formatRaw === 'json' || formatRaw === 'sandbox-profile') {
          process.stdout.write(exported + '\n');
        } else {
          process.stdout.write(
            JSON.stringify({ format: formatRaw, policy: exported }, null, 2) +
              '\n'
          );
        }
      } else {
        process.stdout.write(exported + '\n');
      }
      return 0;
    }

    if (cmd === 'probe') {
      const sub = positionals[1];
      const projectDir = path.resolve(
        getStringFlag(flags, 'dir') ?? process.cwd()
      );
      const config = await loadConfigOrDefault(projectDir);
      const registry = new ProbeRegistry(config);

      if (sub === 'list') {
        const kindFlag = getStringFlag(flags, 'kind') as ProbeKind | undefined;
        const probes = registry.list(kindFlag ? { kind: kindFlag } : undefined);
        printOutput({ probes }, jsonMode, () =>
          probes
            .map(
              (p) =>
                `${p.id} [${p.kind}/${p.visibility}${p.hard_gate ? '/hard_gate' : ''}] - ${p.description ?? p.command}`
            )
            .join('\n')
        );
        return 0;
      }

      if (sub === 'test') {
        const probeId = positionals[2];
        if (!probeId) {
          throw new Error('probe test requires <PROBE_ID>');
        }
        const probe = registry.get(probeId);
        if (!probe) {
          throw new Error(`Probe not found: ${probeId}`);
        }
        const workspaceDir = path.resolve(
          getStringFlag(flags, 'workspace') ?? projectDir
        );
        const allowUnsandboxed = getBoolFlag(flags, 'allow-unsandboxed');

        if (probe.id === 'builtin:ast-tamper-radar') {
          const radarRes = await runTamperRadar({
            baseDir: workspaceDir,
            stageDir: workspaceDir,
            protectedPaths: config.protected_paths,
            allowedSentinelErrors: config.allowed_sentinel_errors,
            config,
          });
          printOutput(radarRes, jsonMode, () =>
            `Probe ${probe.id}: status=${radarRes.status}, hits=${radarRes.hits.length}`
          );
          return radarRes.status === 'tamper_detected' ? 2 : 0;
        }

        if (probe.command.startsWith('__domain_probe_')) {
          const domain = probe.id.replace(/^domain:/, '') as DomainProbeType;
          const baseDirFlag = getStringFlag(flags, 'base-dir');
          const dpInput = buildDomainProbeInputFromFlags(
            domain,
            workspaceDir,
            flags,
            baseDirFlag ? path.resolve(baseDirFlag) : undefined
          );
          const dpRes = await runDomainProbe(dpInput);
          printOutput(dpRes, jsonMode, () => {
            if (
              dpRes.status === 'missing_input' ||
              dpRes.status === 'skipped' ||
              dpRes.status === 'harness_error' ||
              dpRes.status === 'incomplete'
            ) {
              return `[${dpRes.status}] ${dpRes.summary}${dpRes.status_reason ? ` (${dpRes.status_reason})` : ''}`;
            }
            return dpRes.summary;
          });
          return dpRes.passed ? 0 : 1;
        }

        const out = await registry.executeProbe(
          probe,
          (opts) => CleanroomRunner.exec(opts),
          {
            workspaceDir,
            allowUnsandboxed,
            projectConfigDir: getProjectVerifyDir(projectDir),
            hostDataDir: getHostDataDir(hostDir),
          }
        );

        printOutput(out.result, jsonMode, () =>
          `Probe ${out.result.id}: exit_code=${out.result.exit_code} status=${out.result.status ?? (out.result.exit_code === 0 ? 'passed' : 'failed')} duration=${out.result.duration_ms}ms`
        );
        return out.result.exit_code === 0 &&
          out.result.status !== 'missing_input' &&
          out.result.status !== 'harness_error' &&
          out.result.status !== 'incomplete'
          ? 0
          : 1;
      }

      throw new Error(`Unknown probe subcommand: ${sub ?? '(missing)'}`);
    }

    throw new Error(`Unknown command: ${cmd}`);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const name = err instanceof Error ? err.name : 'Error';
    if (jsonMode) {
      process.stdout.write(
        JSON.stringify(
          {
            error: name,
            ...(err instanceof GitDiffError ? { code: err.code } : {}),
            message,
          },
          null,
          2
        ) + '\n'
      );
    } else {
      process.stderr.write(`Error (${name}): ${message}\n`);
    }
    return 1;
  }
}

async function isCliEntrypoint(): Promise<boolean> {
  if (!process.argv[1]) return false;
  try {
    const invoked = await fs.realpath(process.argv[1]);
    return import.meta.url === pathToFileURL(invoked).href;
  } catch {
    return import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
  }
}

if (await isCliEntrypoint()) {
  const code = await runCli(process.argv.slice(2));
  process.exitCode = code;
}
