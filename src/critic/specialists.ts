import crypto from 'node:crypto';
import type {
  ContractSpec,
  CriticCompletionStatus,
  CriticConfig,
  CriticHypothesis,
  CriticLLMProvider,
  CriticProviderOrigin,
  CriticResult,
  ParallelSpecialistResult,
  ProbeResult,
  RevisitPolicyOverrides,
  RoutingDecision,
  SpecialistRole,
  TamperRadarResult,
} from '../types/index.js';
import {
  computeCriticBudgetCap,
  CostCircuitBreaker,
  detectModelFamily,
  resolveProviderOrigin,
  selectCriticExecutionPlan,
} from './provider.js';
import { requestReproRepair, runTaskFirstCritic } from './task-first.js';
import {
  runDifferentialFalsification,
  type DifferentialFalsificationOutcome,
} from './falsifier.js';

export const SPECIALIST_ROLES: readonly SpecialistRole[] = [
  'logic',
  'security',
  'domain_visual',
];

export interface ParallelSpecialistCriticsOptions {
  config: CriticConfig;
  goal: string;
  contracts: ContractSpec[];
  protectedPaths?: string[];
  stageDir: string;
  baseDir?: string;
  baseRev?: string;
  anchorRev?: string;
  projectMaxCostUsd?: number;
  projectMaxCostPctOfBuilder?: number;
  diff?: string;
  changedPaths?: string[];
  probeSummaries?: ProbeResult[];
  tamperRadar?: TamperRadarResult;
  hasHardGateWitness?: boolean;
  roles?: SpecialistRole[];
  revisitOverrides?: Partial<RevisitPolicyOverrides>;
  requiredConsecutiveRuns?: number;
  requireBaseRevPass?: boolean;
  estimatedCallCostUsd?: number;
  maxDiffChars?: number;
}

export interface ParallelSpecialistCriticsResult {
  rounds: 1;
  specialists: ParallelSpecialistResult[];
  mergedHypotheses: CriticHypothesis[];
  deduplicatedCount: number;
  critic: CriticResult;
  outcomes: DifferentialFalsificationOutcome[];
  disputedSpec: boolean;
  routingCeiling: RoutingDecision;
  singleProviderFallback: boolean;
  costBreakerTripped: boolean;
  budgetOvershot: boolean;
}

const SEVERITY_RANK: Record<CriticHypothesis['severity'], number> = {
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

function hypothesisTextKey(h: CriticHypothesis): string {
  const normSummary = h.summary.trim().toLowerCase().replace(/\s+/g, ' ');
  return `txt:${h.category.toLowerCase()}:${(h.location ?? '').toLowerCase()}:${normSummary}`;
}

function hypothesisReproKey(h: CriticHypothesis): string | null {
  if (!h.repro_script?.code) return null;
  const codeHash = crypto
    .createHash('sha256')
    .update(h.repro_script.code.trim())
    .digest('hex')
    .slice(0, 16);
  return `repro:${(h.location ?? '').toLowerCase()}:${codeHash}`;
}

/**
 * Deduplicates and merges hypotheses across parallel specialists into a single
 * consolidated batch, preferring higher-severity entries and entries with repro scripts.
 */
export function deduplicateHypotheses(hypotheses: CriticHypothesis[]): {
  merged: CriticHypothesis[];
  deduplicatedCount: number;
} {
  const merged: CriticHypothesis[] = [];
  const keyToIndex = new Map<string, number>();

  for (const h of hypotheses) {
    const txtKey = hypothesisTextKey(h);
    const reproKey = hypothesisReproKey(h);
    const existingIdx =
      keyToIndex.get(txtKey) ??
      (reproKey !== null ? keyToIndex.get(reproKey) : undefined);

    if (existingIdx === undefined) {
      const idx = merged.length;
      merged.push(h);
      keyToIndex.set(txtKey, idx);
      if (reproKey !== null) keyToIndex.set(reproKey, idx);
      continue;
    }

    const existing = merged[existingIdx]!;
    const existingScore =
      SEVERITY_RANK[existing.severity] * 10 + (existing.repro_script ? 5 : 0);
    const nextScore = SEVERITY_RANK[h.severity] * 10 + (h.repro_script ? 5 : 0);
    if (nextScore > existingScore) {
      merged[existingIdx] = h;
    }
    keyToIndex.set(txtKey, existingIdx);
    if (reproKey !== null) keyToIndex.set(reproKey, existingIdx);
  }

  return {
    merged,
    deduplicatedCount: Math.max(0, hypotheses.length - merged.length),
  };
}

function pickProviderForRole(
  providers: CriticLLMProvider[],
  roleIndex: number,
  builderModel?: string,
): CriticLLMProvider | null {
  if (providers.length === 0) return null;
  const builderFamily = detectModelFamily(builderModel);
  const hasKnownBuilder =
    Boolean(builderModel?.trim()) && builderFamily !== 'other';
  const cross = hasKnownBuilder
    ? providers.filter((p) => {
        const fam =
          p.family !== 'other' ? p.family : detectModelFamily(p.defaultModel);
        return fam !== 'other' && fam !== builderFamily;
      })
    : [];
  const pool = cross.length > 0 ? cross : providers;
  return pool[roleIndex % pool.length]!;
}

function summarizeProviderOrigins(providers: CriticLLMProvider[]): {
  isMock: boolean;
  providerOrigin: CriticProviderOrigin;
} {
  if (providers.length === 0) {
    return { isMock: false, providerOrigin: 'production' };
  }
  const origins = providers.map(resolveProviderOrigin);
  const isMock = origins.some((o) => o.isMock);
  const providerOrigin: CriticProviderOrigin = origins.some(
    (o) => o.providerOrigin === 'mock_fixture',
  )
    ? 'mock_fixture'
    : origins.some((o) => o.providerOrigin === 'mock_sdk')
      ? 'mock_sdk'
      : 'production';
  return { isMock, providerOrigin };
}

/**
 * Runs Logic, Security, and Domain/Visual specialist critics concurrently (`Promise.all`)
 * in 1 single consolidated round with concurrency-safe `CostCircuitBreaker` reservation,
 * then deduplicates hypotheses and executes Differential Falsification.
 */
export async function runParallelSpecialistCritics(
  opts: ParallelSpecialistCriticsOptions,
): Promise<ParallelSpecialistCriticsResult> {
  const roles = opts.roles?.length ? opts.roles : [...SPECIALIST_ROLES];
  const effectiveProjectMaxCost =
    opts.projectMaxCostUsd ?? opts.config.max_cost_usd;
  const budgetCapUsd = computeCriticBudgetCap(
    opts.config.tier,
    opts.config.builder_cost_usd,
    effectiveProjectMaxCost,
    opts.projectMaxCostPctOfBuilder,
  );

  const providers = [
    ...(opts.config.providers ?? []),
    ...(opts.config.provider ? [opts.config.provider] : []),
  ];

  const plan = selectCriticExecutionPlan({
    builderModel: opts.config.builder_model,
    providers,
    hasHardGateWitness: opts.hasHardGateWitness,
  });

  if (opts.config.tier === 'fast' || !plan.provider) {
    const isDisabled = opts.config.tier === 'fast';
    return {
      rounds: 1,
      specialists: [],
      mergedHypotheses: [],
      deduplicatedCount: 0,
      critic: {
        enabled: false,
        mode: 'disabled',
        models: [],
        diversity: 'none',
        cost_usd: 0,
        budget_cap_usd: budgetCapUsd,
        findings: [],
        budget_overshot: false,
        completion_status: isDisabled ? 'disabled' : 'incomplete',
        stage1_completed: false,
        stage2_completed: false,
        llm_calls_made: 0,
        parse_errors: [],
        execution_errors: isDisabled ? [] : [plan.reason ?? 'No critic LLM provider configured'],
        specialists_succeeded: 0,
        specialists_failed: 0,
      },
      outcomes: [],
      disputedSpec: false,
      routingCeiling: isDisabled ? 'human_spot_check' : 'human_required',
      singleProviderFallback: false,
      costBreakerTripped: false,
      budgetOvershot: false,
    };
  }

  const breaker = new CostCircuitBreaker(budgetCapUsd);
  const usedProviders: CriticLLMProvider[] = [plan.provider];

  interface SpecialistRunEnvelope {
    result: ParallelSpecialistResult;
    succeeded: boolean;
    stage1Completed: boolean;
    stage2Completed: boolean;
    llmCallsMade: number;
    parseErrors: string[];
    executionErrors: string[];
    diffTruncated: boolean;
    omittedFiles: string[];
    deletedFiles: string[];
    budgetOvershot: boolean;
    completionStatus: Exclude<CriticCompletionStatus, 'disabled'>;
  }

  // Single consolidated parallel round across all specialist roles
  const specialistEnvelopes = await Promise.all(
    roles.map(async (role, idx): Promise<SpecialistRunEnvelope> => {
      const assignedProvider =
        pickProviderForRole(providers, idx, opts.config.builder_model) ?? plan.provider!;
      usedProviders.push(assignedProvider);
      const modelName = assignedProvider.defaultModel;
      const family =
        assignedProvider.family !== 'other'
          ? assignedProvider.family
          : detectModelFamily(modelName);

      try {
        const res = await runTaskFirstCritic({
          goal: opts.goal,
          contracts: opts.contracts,
          protectedPaths: opts.protectedPaths,
          stageDir: opts.stageDir,
          baseDir: opts.baseDir,
          baseRev: opts.baseRev,
          anchorRev: opts.anchorRev,
          diff: opts.diff,
          changedPaths: opts.changedPaths,
          probeSummaries: opts.probeSummaries,
          tamperRadar: opts.tamperRadar,
          provider: assignedProvider,
          budgetBreaker: breaker,
          projectMaxCostUsd: effectiveProjectMaxCost,
          projectMaxCostPctOfBuilder: opts.projectMaxCostPctOfBuilder,
          model: modelName,
          projectConfigDir: opts.config.project_config_dir,
          hostDataDir: opts.config.host_data_dir,
          specialistRole: role,
          estimatedCallCostUsd: opts.estimatedCallCostUsd,
          useUpfrontReservation: true,
          maxDiffChars: opts.maxDiffChars,
        });

        const ok =
          res.completionStatus === 'complete' &&
          res.stage1Completed &&
          res.stage2Completed &&
          res.llmCallsMade > 0;

        const errMessages = [
          ...res.parseErrors.map((e) => `[${role}] ${e}`),
          ...res.executionErrors.map((e) => `[${role}] ${e}`),
        ];

        return {
          result: {
            role,
            model: res.modelsUsed[0] ?? modelName,
            family,
            checklist: res.checklist,
            hypotheses: res.hypotheses,
            cost_usd: Number(res.costUsd.toFixed(6)),
            stage1_saw_diff: res.audit.stage1SawDiff,
            ...(!ok && errMessages.length > 0 ? { error: errMessages.join('; ') } : {}),
          },
          succeeded: ok,
          stage1Completed: res.stage1Completed,
          stage2Completed: res.stage2Completed,
          llmCallsMade: res.llmCallsMade,
          parseErrors: res.parseErrors.map((e) => `[${role}] ${e}`),
          executionErrors: res.executionErrors.map((e) => `[${role}] ${e}`),
          diffTruncated: res.diffTruncated,
          omittedFiles: res.omittedFiles,
          deletedFiles: res.deletedFiles,
          budgetOvershot: res.budgetOvershot,
          completionStatus: res.completionStatus,
        };
      } catch (err) {
        const msg = `[${role}] ${(err as Error).message}`;
        return {
          result: {
            role,
            model: modelName,
            family,
            checklist: [],
            hypotheses: [],
            cost_usd: 0,
            stage1_saw_diff: false,
            error: msg,
          },
          succeeded: false,
          stage1Completed: false,
          stage2Completed: false,
          llmCallsMade: 0,
          parseErrors: [],
          executionErrors: [msg],
          diffTruncated: false,
          omittedFiles: [],
          deletedFiles: [],
          budgetOvershot: false,
          completionStatus: 'failed',
        };
      }
    }),
  );

  const originSummary = summarizeProviderOrigins(usedProviders);
  const specialistResults = specialistEnvelopes.map((e) => e.result);
  const specialistsSucceeded = specialistEnvelopes.filter((e) => e.succeeded).length;
  const specialistsFailed = specialistEnvelopes.length - specialistsSucceeded;
  const totalLlmCalls = specialistEnvelopes.reduce((sum, e) => sum + e.llmCallsMade, 0);
  const allParseErrors = specialistEnvelopes.flatMap((e) => e.parseErrors);
  const allExecutionErrors = specialistEnvelopes.flatMap((e) => e.executionErrors);
  const diffTruncated = specialistEnvelopes.some((e) => e.diffTruncated);
  const omittedFiles = Array.from(new Set(specialistEnvelopes.flatMap((e) => e.omittedFiles)));
  const deletedFiles = Array.from(new Set(specialistEnvelopes.flatMap((e) => e.deletedFiles)));

  const stage1Completed =
    specialistsSucceeded > 0 && specialistEnvelopes.every((e) => e.stage1Completed);
  const stage2Completed =
    specialistsSucceeded > 0 && specialistEnvelopes.every((e) => e.stage2Completed);

  let completionStatus: Exclude<CriticCompletionStatus, 'disabled'>;
  if (
    specialistsFailed === 0 &&
    specialistsSucceeded > 0 &&
    totalLlmCalls > 0 &&
    allParseErrors.length === 0 &&
    allExecutionErrors.length === 0 &&
    !breaker.overshotCap
  ) {
    completionStatus = 'complete';
  } else if (
    allParseErrors.length === 0 &&
    specialistEnvelopes.every((e) => e.completionStatus === 'incomplete') &&
    (breaker.isTripped ||
      breaker.overshotCap ||
      omittedFiles.length > 0 ||
      totalLlmCalls === 0)
  ) {
    completionStatus = 'incomplete';
  } else if (
    (breaker.overshotCap || breaker.isTripped) &&
    allParseErrors.length === 0 &&
    specialistEnvelopes.every((e) => e.completionStatus !== 'failed')
  ) {
    completionStatus = 'incomplete';
  } else {
    completionStatus = specialistsSucceeded === 0 ? 'failed' : 'incomplete';
  }

  // Deduplicate & merge hypotheses from all specialists into 1 consolidated batch
  const rawHypotheses = specialistResults.flatMap((s) => s.hypotheses);
  const { merged: mergedHypotheses, deduplicatedCount } =
    deduplicateHypotheses(rawHypotheses);

  const requiredConsecutiveRuns =
    opts.requiredConsecutiveRuns ??
    opts.revisitOverrides?.required_repro_runs ??
    opts.config.max_repro_attempts ??
    2;

  const requireBaseRevPass =
    opts.requireBaseRevPass ??
    opts.revisitOverrides?.require_base_rev_differential ??
    false;

  const outcomes: DifferentialFalsificationOutcome[] = [];
  let disputedSpec = false;
  const repairErrors: string[] = [];
  let repairBudgetRejected = false;
  let repairOvershot = false;

  for (const hyp of mergedHypotheses) {
    const outcome = await runDifferentialFalsification(hyp, {
      stageDir: opts.stageDir,
      baseDir: opts.baseDir,
      contracts: opts.contracts,
      timeoutMs: opts.config.repro_timeout_ms,
      requiredConsecutiveRuns,
      requireBaseRevPass,
      allowUnsandboxed: opts.config.allow_unsandboxed,
      projectConfigDir: opts.config.project_config_dir,
      hostDataDir: opts.config.host_data_dir,
      budgetBreaker: breaker,
      repairRepro: async (failedHyp, errOut) => {
        try {
          const repaired = await requestReproRepair({
            provider: plan.provider!,
            hypothesis: failedHyp,
            errorOutput: errOut,
            budgetBreaker: breaker,
            model: plan.selectedModel ?? undefined,
            estimatedCallCostUsd: opts.estimatedCallCostUsd,
          });
          if (repaired.budgetRejected) {
            repairBudgetRejected = true;
            if (repaired.error) repairErrors.push(repaired.error);
          }
          if (repaired.budgetOvershot) {
            repairOvershot = true;
            if (repaired.error) repairErrors.push(repaired.error);
          }
          return repaired.repro_script;
        } catch (err) {
          repairErrors.push(`Repro repair provider error: ${(err as Error).message}`);
          return undefined;
        }
      },
    });
    outcomes.push(outcome);
    if (outcome.disputedSpec) {
      disputedSpec = true;
    }
  }

  const combinedExecutionErrors = [...allExecutionErrors, ...repairErrors];
  const budgetOvershot =
    breaker.overshotCap ||
    specialistEnvelopes.some((e) => e.budgetOvershot) ||
    repairOvershot;

  if ((budgetOvershot || repairBudgetRejected || repairErrors.length > 0) && completionStatus === 'complete') {
    completionStatus = 'incomplete';
  }

  const totalCostUsd = breaker.spentUsd;
  const modelsUsed = Array.from(new Set(specialistResults.map((s) => s.model)));

  let routingCeiling: RoutingDecision = plan.routingCeiling;
  if (
    completionStatus !== 'complete' ||
    specialistsFailed > 0 ||
    totalLlmCalls === 0 ||
    allParseErrors.length > 0 ||
    combinedExecutionErrors.length > 0 ||
    omittedFiles.length > 0 ||
    budgetOvershot ||
    breaker.isTripped
  ) {
    routingCeiling = 'human_required';
  } else if (diffTruncated && routingCeiling === 'auto_promote') {
    routingCeiling = 'human_spot_check';
  }

  if (
    (originSummary.isMock || originSummary.providerOrigin === 'mock_fixture') &&
    routingCeiling === 'auto_promote'
  ) {
    routingCeiling = 'human_spot_check';
  }

  return {
    rounds: 1,
    specialists: specialistResults,
    mergedHypotheses,
    deduplicatedCount,
    critic: {
      enabled: true,
      mode: 'parallel_specialists',
      models: modelsUsed,
      diversity: plan.diversity,
      cost_usd: Number(totalCostUsd.toFixed(6)),
      budget_cap_usd: Number(budgetCapUsd.toFixed(6)),
      findings: outcomes.map((o) => o.finding),
      is_mock: originSummary.isMock,
      provider_origin: originSummary.providerOrigin,
      budget_overshot: budgetOvershot,
      completion_status: completionStatus,
      stage1_completed: stage1Completed,
      stage2_completed: stage2Completed,
      llm_calls_made: totalLlmCalls,
      parse_errors: allParseErrors,
      execution_errors: combinedExecutionErrors,
      diff_truncated: diffTruncated,
      omitted_files: omittedFiles,
      deleted_files: deletedFiles,
      specialists_succeeded: specialistsSucceeded,
      specialists_failed: specialistsFailed,
    },
    outcomes,
    disputedSpec,
    routingCeiling,
    singleProviderFallback: plan.singleProviderFallback,
    costBreakerTripped:
      breaker.isTripped ||
      repairBudgetRejected ||
      (budgetCapUsd > 0 && breaker.spentUsd >= budgetCapUsd - 1e-9),
    budgetOvershot,
  };
}
