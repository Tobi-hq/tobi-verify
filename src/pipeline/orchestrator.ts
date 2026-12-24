import * as crypto from 'node:crypto';
import * as path from 'node:path';
import { runAchPipeline } from '../ach/index.js';
import {
  CALIBRATION_EVENT,
  computeBundleRawScore,
  loadCalibrationState,
  predictCalibratedProbability,
  type CalibrationState,
} from '../calibration/index.js';
import {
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
  getHostDataDir,
  getProjectVerifyDir,
  initProject,
  loadConfig,
} from '../storage/index.js';
import { runTamperRadar } from '../tamper/index.js';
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

async function resolveConfig(
  projectDir: string,
  baseDir: string,
  options: OrchestratorOptions
): Promise<{ config: VerifyConfig; baseDirConfig: VerifyConfig | null; needsInit: boolean }> {
  const resolvedBaseDir = path.resolve(baseDir);
  const baseDirConfig =
    resolvedBaseDir !== path.resolve(projectDir)
      ? await tryLoadConfig(resolvedBaseDir)
      : null;

  if (options.config) {
    return { config: options.config, baseDirConfig, needsInit: false };
  }
  try {
    const config = await loadConfig(projectDir);
    return { config, baseDirConfig, needsInit: false };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (message.includes('Project not initialized')) {
      if (baseDirConfig) {
        return { config: baseDirConfig, baseDirConfig, needsInit: false };
      }
      if (options.autoInit !== false) {
        return {
          config: createDefaultConfig(projectDir, ''),
          baseDirConfig,
          needsInit: options.writeBundle !== false,
        };
      }
    }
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

function collectExplicitHoldoutIds(request: VerifyRequest): string[] {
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
    if (p.startsWith('holdout:')) {
      addId(p);
    }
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
  // Always anchor default policy/project directory to trusted base_workspace_path (never untrusted stage_workspace_path)
  const projectDir = path.resolve(
    options.projectDir ?? request.base_workspace_path
  );
  const hostDataDir = getHostDataDir(options.hostDataDir);
  const projectConfigDir = getProjectVerifyDir(projectDir);
  const { config, baseDirConfig, needsInit } = await resolveConfig(
    projectDir,
    request.base_workspace_path,
    options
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

  const baseProtectedPaths = Array.from(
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
    config,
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
  const explicitHoldoutIds = collectExplicitHoldoutIds(request);
  const storedHoldoutIdSet = new Set(
    storedHoldouts.map((h) => normalizeHoldoutId(h.id))
  );
  const missingExplicitHoldouts = explicitHoldoutIds.filter(
    (id) => !storedHoldoutIdSet.has(id)
  );
  const missingHoldoutIdSet = new Set(missingExplicitHoldouts);

  const { resolved: probesToRun, missing: missingProbes, domainTypes } =
    registry.resolveExecutableProbes(request.probes ?? [], storedHoldouts);

  const holdoutsToExecute = options.skipStoredHoldouts
    ? []
    : selectHoldoutsToExecute(storedHoldouts, explicitHoldoutIds, request.tier);
  const holdoutIdsRunningSeparately = new Set(
    holdoutsToExecute.map((h) => normalizeHoldoutId(h.id))
  );
  const nonHoldoutProbesToRun = probesToRun.filter(
    (p) =>
      !(
        p.kind === 'holdout' &&
        holdoutIdsRunningSeparately.has(normalizeHoldoutId(p.id))
      )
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
          stageDir: request.stage_workspace_path,
          baseDir: request.base_workspace_path,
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
        workspaceDir: request.stage_workspace_path,
        baseWorkspaceDir: request.base_workspace_path,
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
    const domainInputs: DomainProbeInput[] = [...(request.domain_probes ?? [])];
    const seenDomains = new Set(domainInputs.map((d) => d.domain));
    for (const domainType of domainTypes) {
      if (!seenDomains.has(domainType)) {
        seenDomains.add(domainType);
        domainInputs.push({
          domain: domainType,
          workspace_dir: request.stage_workspace_path,
          base_workspace_dir: request.base_workspace_path,
          allow_unsandboxed: request.allow_unsandboxed,
          timeout_ms: tierTimeout,
        });
      }
    }

    for (const dpInput of domainInputs) {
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
  const tierCfg = config.tiers?.[request.tier];
  const budgetCap = tierCfg?.max_cost_usd ?? 0;
  const hasHighTamper = tamperRadar.hits.some(
    (h) => !h.exempted && h.severity === 'HIGH'
  );
  const providers = [
    ...(options.criticProviders ?? []),
    ...(options.criticProvider ? [options.criticProvider] : []),
  ];

  const hasPassingHardGateWitness = probeResults.some(
    (p) =>
      p.hard_gate === true &&
      p.exit_code === 0 &&
      !p.killed_reason &&
      (p.status === undefined || p.status === 'passed')
  );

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

  const shouldRunL3 =
    !shortCircuitTamper &&
    !disputedSpec &&
    !holdoutBudgetExhausted &&
    (request.tier !== 'fast' || hasHighTamper) &&
    providers.length > 0;

  if (shouldRunL3) {
    const effectiveCriticTier =
      request.tier === 'fast' ? 'standard' : request.tier;
    criticMeta = await runL3CriticPipeline({
      config: {
        tier: effectiveCriticTier,
        builder_model: request.builder_model,
        builder_cost_usd: request.builder_cost_usd,
        providers,
        allow_unsandboxed: request.allow_unsandboxed,
        project_config_dir: projectConfigDir,
        host_data_dir: hostDataDir,
      },
      goal: request.goal,
      contracts: request.contracts,
      protectedPaths: effectiveProtectedPaths,
      stageDir: request.stage_workspace_path,
      baseDir: request.base_workspace_path,
      changedPaths: effectiveChangedPaths,
      probeSummaries: probeResults,
      tamperRadar,
      hasHardGateWitness: hasPassingHardGateWitness,
      revisitOverrides: revisitTriggers.overrides,
      requiredConsecutiveRuns: revisitTriggers.overrides.required_repro_runs,
      requireBaseRevPass: revisitTriggers.overrides.require_base_rev_differential,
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
  let achResult: AchResult | undefined;
  const shouldRunAch =
    !shortCircuitTamper &&
    !disputedSpec &&
    !holdoutBudgetExhausted &&
    options.runAch !== false &&
    (request.tier === 'milestone' || hasHighTamper || options.runAch === true);

  if (shouldRunAch) {
    achResult = await runAchPipeline({
      baseDir: request.base_workspace_path,
      stageDir: request.stage_workspace_path,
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

  const route = routeVerification({
    tier: request.tier,
    tamperRadar,
    probes: probeResults,
    critic,
    changedPaths: effectiveChangedPaths,
    lowRiskAutoAllowlist: config.low_risk_auto_allowlist ?? [],
    policyAudit,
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
  const calibratedProbability =
    calibrationState.model && calibrationState.model.unlocked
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

  if (needsInit) {
    await initProject(projectDir, {
      hostDir: options.hostDataDir,
    });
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
