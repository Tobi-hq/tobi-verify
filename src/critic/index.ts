import type {
  ChecklistItem,
  ContractSpec,
  CriticConfig,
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
  resolveProviderOrigin,
  selectCriticExecutionPlan,
} from './provider.js';
import {
  requestReproRepair,
  runTaskFirstCritic,
  type TaskFirstCriticAudit,
} from './task-first.js';
import {
  runDifferentialFalsification,
  type DifferentialFalsificationOutcome,
} from './falsifier.js';
import { runParallelSpecialistCritics } from './specialists.js';

export * from './provider.js';
export * from './readonly-fs.js';
export * from './task-first.js';
export * from './falsifier.js';
export * from './specialists.js';

export interface RunL3CriticPipelineOptions {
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
  revisitOverrides?: Partial<RevisitPolicyOverrides>;
  requiredConsecutiveRuns?: number;
  requireBaseRevPass?: boolean;
  roles?: SpecialistRole[];
  estimatedCallCostUsd?: number;
  maxDiffChars?: number;
}

export interface RunL3CriticPipelineResult {
  critic: CriticResult;
  checklist: ChecklistItem[];
  outcomes: DifferentialFalsificationOutcome[];
  disputedSpec: boolean;
  routingCeiling: RoutingDecision;
  singleProviderFallback: boolean;
  audit: TaskFirstCriticAudit | null;
  specialists?: ParallelSpecialistResult[];
  rounds?: number;
}

/**
 * Orchestrates the full L3 Clean-Context Critic & Differential Falsification pipeline:
 * - `fast`: disabled
 * - `standard`: single-pass Task-first -> Diff + Differential Falsification
 * - `milestone`: Parallel Specialist Critics (1 consolidated round) + Differential Falsification
 */
export async function runL3CriticPipeline(
  opts: RunL3CriticPipelineOptions,
): Promise<RunL3CriticPipelineResult> {
  const effectiveProjectMaxCost =
    opts.projectMaxCostUsd ?? opts.config.max_cost_usd;
  const budgetCapUsd = computeCriticBudgetCap(
    opts.config.tier,
    opts.config.builder_cost_usd,
    effectiveProjectMaxCost,
    opts.projectMaxCostPctOfBuilder,
  );

  if (opts.config.tier === 'fast') {
    return {
      critic: {
        enabled: false,
        mode: 'disabled',
        models: [],
        diversity: 'none',
        cost_usd: 0,
        budget_cap_usd: 0,
        findings: [],
        budget_overshot: false,
        completion_status: 'disabled',
        stage1_completed: false,
        stage2_completed: false,
        llm_calls_made: 0,
        parse_errors: [],
        execution_errors: [],
      },
      checklist: [],
      outcomes: [],
      disputedSpec: false,
      routingCeiling: 'human_spot_check',
      singleProviderFallback: false,
      audit: null,
    };
  }

  if (opts.config.tier === 'milestone') {
    const par = await runParallelSpecialistCritics({
      config: opts.config,
      goal: opts.goal,
      contracts: opts.contracts,
      protectedPaths: opts.protectedPaths,
      stageDir: opts.stageDir,
      baseDir: opts.baseDir,
      baseRev: opts.baseRev,
      anchorRev: opts.anchorRev,
      projectMaxCostUsd: effectiveProjectMaxCost,
      projectMaxCostPctOfBuilder: opts.projectMaxCostPctOfBuilder,
      diff: opts.diff,
      changedPaths: opts.changedPaths,
      probeSummaries: opts.probeSummaries,
      tamperRadar: opts.tamperRadar,
      hasHardGateWitness: opts.hasHardGateWitness,
      roles: opts.roles,
      revisitOverrides: opts.revisitOverrides,
      requiredConsecutiveRuns: opts.requiredConsecutiveRuns,
      requireBaseRevPass: opts.requireBaseRevPass,
      estimatedCallCostUsd: opts.estimatedCallCostUsd,
      maxDiffChars: opts.maxDiffChars,
    });

    return {
      critic: par.critic,
      checklist: par.specialists.flatMap((s) => s.checklist),
      outcomes: par.outcomes,
      disputedSpec: par.disputedSpec,
      routingCeiling: par.routingCeiling,
      singleProviderFallback: par.singleProviderFallback,
      audit: par.critic.enabled
        ? {
            builderCotIncluded: false,
            stage1SawDiff: false,
            stage1SawChangedPaths: false,
            stage1SawProbeSummaries: false,
            stage2UsedReadOnlyInspector: true,
            unchangedCallerHits: 0,
            costBreakerTripped: par.costBreakerTripped,
          }
        : null,
      specialists: par.specialists,
      rounds: par.rounds,
    };
  }

  const providers = [
    ...(opts.config.providers ?? []),
    ...(opts.config.provider ? [opts.config.provider] : []),
  ];

  const plan = selectCriticExecutionPlan({
    builderModel: opts.config.builder_model,
    providers,
    hasHardGateWitness: opts.hasHardGateWitness,
  });

  if (!plan.provider) {
    return {
      critic: {
        enabled: false,
        mode: 'disabled',
        models: [],
        diversity: 'none',
        cost_usd: 0,
        budget_cap_usd: budgetCapUsd,
        findings: [],
        budget_overshot: false,
        completion_status: 'incomplete',
        stage1_completed: false,
        stage2_completed: false,
        llm_calls_made: 0,
        parse_errors: [],
        execution_errors: [plan.reason ?? 'No critic LLM provider configured'],
      },
      checklist: [],
      outcomes: [],
      disputedSpec: false,
      routingCeiling: 'human_required',
      singleProviderFallback: false,
      audit: null,
    };
  }

  const originMeta = resolveProviderOrigin(plan.provider);
  const breaker = new CostCircuitBreaker(budgetCapUsd);
  const taskFirstRes = await runTaskFirstCritic({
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
    provider: plan.provider,
    budgetBreaker: breaker,
    projectMaxCostUsd: effectiveProjectMaxCost,
    projectMaxCostPctOfBuilder: opts.projectMaxCostPctOfBuilder,
    model: plan.selectedModel ?? undefined,
    projectConfigDir: opts.config.project_config_dir,
    hostDataDir: opts.config.host_data_dir,
    estimatedCallCostUsd: opts.estimatedCallCostUsd,
    useUpfrontReservation: true,
    maxDiffChars: opts.maxDiffChars,
  });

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

  for (const hyp of taskFirstRes.hypotheses) {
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

  const executionErrors = [...taskFirstRes.executionErrors, ...repairErrors];
  const budgetOvershot =
    breaker.overshotCap || taskFirstRes.budgetOvershot || repairOvershot;
  const costBreakerTripped =
    breaker.isTripped ||
    taskFirstRes.audit.costBreakerTripped ||
    repairBudgetRejected;

  let completionStatus = taskFirstRes.completionStatus;
  if (
    (budgetOvershot || repairBudgetRejected || repairErrors.length > 0) &&
    completionStatus === 'complete'
  ) {
    completionStatus = 'incomplete';
  }

  taskFirstRes.audit.costBreakerTripped = costBreakerTripped;

  let routingCeiling: RoutingDecision = plan.routingCeiling;
  if (
    completionStatus !== 'complete' ||
    !taskFirstRes.stage1Completed ||
    !taskFirstRes.stage2Completed ||
    taskFirstRes.llmCallsMade === 0 ||
    taskFirstRes.parseErrors.length > 0 ||
    executionErrors.length > 0 ||
    costBreakerTripped ||
    budgetOvershot ||
    taskFirstRes.omittedFiles.length > 0
  ) {
    routingCeiling = 'human_required';
  } else if (taskFirstRes.diffTruncated && routingCeiling === 'auto_promote') {
    routingCeiling = 'human_spot_check';
  }

  if (
    (originMeta.isMock || originMeta.providerOrigin === 'mock_fixture') &&
    routingCeiling === 'auto_promote'
  ) {
    routingCeiling = 'human_spot_check';
  }

  return {
    critic: {
      enabled: true,
      mode: 'task_first_then_diff',
      models: taskFirstRes.modelsUsed,
      diversity: plan.diversity,
      cost_usd: Number(breaker.spentUsd.toFixed(6)),
      budget_cap_usd: Number(budgetCapUsd.toFixed(6)),
      findings: outcomes.map((o) => o.finding),
      is_mock: originMeta.isMock,
      provider_origin: originMeta.providerOrigin,
      budget_overshot: budgetOvershot,
      completion_status: completionStatus,
      stage1_completed: taskFirstRes.stage1Completed,
      stage2_completed: taskFirstRes.stage2Completed,
      llm_calls_made: taskFirstRes.llmCallsMade,
      parse_errors: taskFirstRes.parseErrors,
      execution_errors: executionErrors,
      diff_truncated: taskFirstRes.diffTruncated,
      omitted_files: taskFirstRes.omittedFiles,
      deleted_files: taskFirstRes.deletedFiles,
    },
    checklist: taskFirstRes.checklist,
    outcomes,
    disputedSpec,
    routingCeiling,
    singleProviderFallback: plan.singleProviderFallback,
    audit: taskFirstRes.audit,
  };
}
