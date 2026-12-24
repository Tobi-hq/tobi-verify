import type {
  EvidenceBundle,
  HoldoutBudget,
  ProbeResult,
  RoutingDecision,
  Verdict,
  WorkerSanitizedProjection,
} from '../types/index.js';

export interface SanitizeWorkerOptions {
  provenOnly?: boolean;
  holdoutBudget?: HoldoutBudget;
  contractIds?: string[];
}

function extractContractIds(
  bundle: EvidenceBundle,
  explicitContractIds?: string[],
): string[] {
  const ids = new Set<string>(explicitContractIds ?? []);
  const ctPattern = /\bct-[a-zA-Z0-9_-]+(?:@v\d+)?\b/g;

  for (const finding of bundle.critic?.findings ?? []) {
    const sources = [finding.summary, finding.worker_safe_summary];
    for (const text of sources) {
      if (!text) continue;
      const matches = text.match(ctPattern);
      if (matches) {
        for (const m of matches) {
          ids.add(m);
        }
      }
    }
  }

  return [...ids];
}

function stripProbeSecrets(probe: ProbeResult): ProbeResult {
  // Public probes keep their public telemetry; secret holdout probes are never emitted here.
  return {
    id: probe.id,
    kind: probe.kind,
    visibility: 'public',
    ...(probe.hard_gate !== undefined ? { hard_gate: probe.hard_gate } : {}),
    exit_code: probe.exit_code,
    duration_ms: probe.duration_ms,
    log_truncated: probe.log_truncated,
    ...(probe.killed_reason !== undefined ? { killed_reason: probe.killed_reason } : {}),
    ...(probe.metrics !== undefined ? { metrics: probe.metrics } : {}),
    ...(probe.log_artifact !== undefined ? { log_artifact: probe.log_artifact } : {}),
    ...(probe.log_sha256 !== undefined ? { log_sha256: probe.log_sha256 } : {}),
    ...(probe.stdout_preview !== undefined ? { stdout_preview: probe.stdout_preview } : {}),
    ...(probe.stderr_preview !== undefined ? { stderr_preview: probe.stderr_preview } : {}),
  };
}

/**
 * Produces a strictly sanitized worker retry projection (`--for-worker`) from an EvidenceBundle.
 * - Strips ALL secret holdout commands, stdin payloads, test inputs, raw logs, and secret proof artifacts.
 * - Exposes only `worker_safe_summary`, contract IDs, `holdout_budget`, and public probe summaries.
 * - Halts detailed feedback and escalates `disputed_spec` / `human_required` once `queries_used >= max_queries`.
 */
export function sanitizeBundleForWorker(
  bundle: EvidenceBundle,
  opts: SanitizeWorkerOptions = {},
): WorkerSanitizedProjection {
  const queriesUsed =
    opts.holdoutBudget?.queries_used ?? bundle.holdout_budget?.queries_used ?? 0;
  const maxQueries =
    opts.holdoutBudget?.max_queries ?? bundle.holdout_budget?.max_queries ?? 3;
  const budgetExhausted =
    queriesUsed >= maxQueries ||
    opts.holdoutBudget?.exhausted === true ||
    bundle.holdout_budget?.exhausted === true;

  const holdoutBudget: HoldoutBudget = {
    queries_used: queriesUsed,
    max_queries: maxQueries,
    exhausted: budgetExhausted,
  };

  const publicProbes = (bundle.probes ?? [])
    .filter((p) => p.visibility === 'public' && p.kind !== 'holdout')
    .map(stripProbeSecrets);

  const secretProbes = (bundle.probes ?? []).filter(
    (p) => p.visibility === 'secret' || p.kind === 'holdout',
  );

  const contractIds = extractContractIds(bundle, opts.contractIds);

  const rawFindings = opts.provenOnly
    ? (bundle.critic?.findings ?? []).filter((f) => f.grade === 'PROVEN')
    : [...(bundle.critic?.findings ?? [])];

  // When holdout query budget is exhausted, halt detailed retry feedback and escalate.
  let routing: RoutingDecision = bundle.routing;
  let verdict: Verdict = bundle.verdict;
  let escalationReason: string | undefined;

  if (budgetExhausted) {
    if (bundle.verdict === 'disputed_spec' || bundle.routing === 'disputed_spec') {
      verdict = 'disputed_spec';
      routing = 'disputed_spec';
      escalationReason =
        `Holdout query budget exhausted (${queriesUsed}/${maxQueries}); escalated as disputed_spec`;
    } else {
      routing = 'human_required';
      escalationReason =
        `Holdout query budget exhausted (${queriesUsed}/${maxQueries}); detailed feedback halted and escalated to human_required`;
    }
  }

  const sanitizedFindings = budgetExhausted
    ? []
    : rawFindings.map((f) => ({
        id: f.id,
        grade: f.grade,
        category: f.category,
        worker_safe_summary: f.worker_safe_summary,
        ...(f.location !== undefined ? { location: f.location } : {}),
        ...(f.falsification !== undefined ? { falsification: f.falsification } : {}),
      }));

  return {
    schema_version: 2,
    id: bundle.id,
    work_id: bundle.work_id,
    verdict,
    evidence_level: bundle.evidence_level,
    routing,
    tamper_radar: bundle.tamper_radar,
    public_probes: budgetExhausted ? [] : publicProbes,
    secret_holdouts_summary: {
      total: secretProbes.length,
      passed: secretProbes.filter((p) => p.exit_code === 0).length,
      failed: secretProbes.filter((p) => p.exit_code !== 0).length,
    },
    findings: sanitizedFindings,
    holdout_budget: holdoutBudget,
    created_at: bundle.created_at,
    budget_exhausted: budgetExhausted,
    feedback_halted: budgetExhausted,
    ...(escalationReason !== undefined ? { escalation_reason: escalationReason } : {}),
    contract_ids: contractIds,
  };
}
