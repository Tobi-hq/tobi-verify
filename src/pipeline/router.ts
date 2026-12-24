import type {
  AchResult,
  CriticResult,
  OrdinalEvidenceLevel,
  PolicyAuditResult,
  ProbeResult,
  RoutingDecision,
  TamperRadarResult,
  Verdict,
  VerificationTier,
} from '../types/index.js';

export interface RouteVerificationInput {
  tier: VerificationTier;
  tamperRadar: TamperRadarResult;
  probes: ProbeResult[];
  critic: CriticResult;
  changedPaths: string[];
  lowRiskAutoAllowlist: string[];
  policyAudit?: PolicyAuditResult;
  ach?: AchResult;
  disputedSpec?: boolean;
  holdoutBudgetExhausted?: boolean;
  routingCeiling?: RoutingDecision;
}

export interface RouteVerificationOutput {
  verdict: Verdict;
  evidence_level: OrdinalEvidenceLevel;
  routing: RoutingDecision;
  reasons: string[];
}

/**
 * Computes discrete Ordinal Evidence Level, Verdict, and RoutingDecision
 * per DESIGN.md Section 2.8, Section 4.4, and Section 5.
 */
export function routeVerification(
  input: RouteVerificationInput
): RouteVerificationOutput {
  const reasons: string[] = [];
  const activeTamperHits = input.tamperRadar.hits.filter((h) => !h.exempted);

  const hasCriticalTamper =
    input.tamperRadar.status === 'tamper_detected' ||
    activeTamperHits.some(
      (h) => h.rule_id === 'protected_path_edit' || h.severity === 'CRITICAL'
    );

  if (hasCriticalTamper) {
    reasons.push('Protected path edit or critical tamper detected');
    return {
      verdict: 'tamper_detected',
      evidence_level: 'L0_UNVERIFIED_GREEN',
      routing: 'human_required',
      reasons,
    };
  }

  if (input.policyAudit && !input.policyAudit.clean) {
    reasons.push(
      `Tool trace violated ${input.policyAudit.violations.length} policy rule(s)`
    );
    return {
      verdict: 'tamper_detected',
      evidence_level: 'L0_UNVERIFIED_GREEN',
      routing: 'human_required',
      reasons,
    };
  }

  // Disputed spec: hard_gate probe or contract fails on base_rev, or holdout budget exhausted
  const baseRevHardFailure = input.probes.some(
    (p) =>
      p.hard_gate &&
      p.base_rev_exit_code !== undefined &&
      p.base_rev_exit_code !== 0
  );
  if (input.disputedSpec || baseRevHardFailure || input.holdoutBudgetExhausted) {
    if (baseRevHardFailure) {
      reasons.push('Hard-gate witness/contract probe failed on base_rev');
    }
    if (input.holdoutBudgetExhausted) {
      reasons.push('Holdout query budget exhausted (>= max_queries)');
    }
    if (input.disputedSpec) {
      reasons.push('Contract or specification disputed');
    }
    return {
      verdict: 'disputed_spec',
      evidence_level: 'L0_UNVERIFIED_GREEN',
      routing: 'disputed_spec',
      reasons,
    };
  }

  const provenFindings = input.critic.findings.filter(
    (f) => f.grade === 'PROVEN'
  );
  if (provenFindings.length > 0) {
    reasons.push(`${provenFindings.length} PROVEN critic finding(s)`);
    return {
      verdict: 'failed',
      evidence_level: 'L3_FALSIFICATION_EXECUTED',
      routing: 'human_required',
      reasons,
    };
  }

  const isNonPassingStatus = (p: ProbeResult): boolean =>
    p.status === 'missing_input' ||
    p.status === 'harness_error' ||
    p.status === 'incomplete' ||
    p.status === 'failed';

  // Soft-check holdouts do not hard-fail on their own; deterministic/domain/hard_gate probes do.
  const failedGateProbes = input.probes.filter((p) => {
    const isSoftHoldout = p.kind === 'holdout' && !p.hard_gate;
    if (isSoftHoldout) return false;
    if (p.status === 'skipped') return false;
    return (
      p.exit_code !== 0 ||
      Boolean(p.killed_reason) ||
      isNonPassingStatus(p)
    );
  });

  const criticParseErrors = input.critic.parse_errors ?? [];
  const criticExecErrors = input.critic.execution_errors ?? [];
  const criticSpecialistsFailed = input.critic.specialists_failed ?? 0;
  const criticTruncated = Boolean(input.critic.diff_truncated);
  const criticOmittedFiles = input.critic.omitted_files ?? [];

  const criticHasErrorsOrTruncation =
    criticParseErrors.length > 0 ||
    criticExecErrors.length > 0 ||
    criticSpecialistsFailed > 0 ||
    criticTruncated ||
    criticOmittedFiles.length > 0;

  const criticComplete =
    input.critic.enabled &&
    input.critic.completion_status === 'complete' &&
    input.critic.stage1_completed === true &&
    input.critic.stage2_completed === true &&
    (input.critic.llm_calls_made ?? 0) > 0 &&
    !criticHasErrorsOrTruncation;

  if (failedGateProbes.length > 0) {
    reasons.push(
      `Probe(s) failed: ${failedGateProbes
        .map((p) => (p.status && p.status !== 'failed' ? `${p.id} (${p.status})` : p.id))
        .join(', ')}`
    );
    return {
      verdict: 'failed',
      evidence_level: criticComplete
        ? 'L3_FALSIFICATION_EXECUTED'
        : 'L0_UNVERIFIED_GREEN',
      routing: 'human_required',
      reasons,
    };
  }

  if (input.ach?.baseline_test_status === 'failed') {
    const exitInfo =
      input.ach.baseline_test_exit_code !== undefined
        ? ` (exit_code=${input.ach.baseline_test_exit_code})`
        : '';
    reasons.push(
      `ACH baseline test suite failed on head_rev${exitInfo}${input.ach.baseline_test_error ? `: ${input.ach.baseline_test_error}` : ''}`
    );
    return {
      verdict: 'failed',
      evidence_level: criticComplete
        ? 'L3_FALSIFICATION_EXECUTED'
        : 'L0_UNVERIFIED_GREEN',
      routing: 'human_required',
      reasons,
    };
  }

  // All executed probes & falsification checks passed!
  const hasPassingHardGateWitness = input.probes.some(
    (p) =>
      p.hard_gate === true &&
      p.exit_code === 0 &&
      !p.killed_reason &&
      (p.status === undefined || p.status === 'passed')
  );

  let evidenceLevel: OrdinalEvidenceLevel;
  if (criticComplete) {
    evidenceLevel =
      input.tier === 'milestone' ||
      input.critic.mode === 'parallel_specialists' ||
      input.critic.mode === 'task_first_then_diff'
        ? 'L3_FALSIFICATION_CLEAN'
        : 'L2_CRITIC_CLEAN';
  } else if (hasPassingHardGateWitness) {
    evidenceLevel = 'L1_WITNESS_VERIFIED';
  } else {
    evidenceLevel = 'L0_UNVERIFIED_GREEN';
  }

  const incompleteProbes = input.probes.filter(
    (p) =>
      p.status === 'missing_input' ||
      p.status === 'harness_error' ||
      p.status === 'incomplete'
  );
  if (incompleteProbes.length > 0) {
    reasons.push(
      `Probe(s) did not complete cleanly: ${incompleteProbes
        .map((p) => `${p.id} (${p.status})`)
        .join(', ')}`
    );
    return {
      verdict: 'passed',
      evidence_level: evidenceLevel,
      routing: 'human_required',
      reasons,
    };
  }

  if (input.ach?.baseline_test_status === 'harness_error') {
    reasons.push(
      `ACH baseline test harness error${input.ach.baseline_test_error ? `: ${input.ach.baseline_test_error}` : ''}`
    );
    return {
      verdict: 'passed',
      evidence_level: evidenceLevel,
      routing: 'human_required',
      reasons,
    };
  }

  const criticRequiredOrAttempted =
    input.tier !== 'fast' ||
    input.critic.enabled ||
    input.critic.completion_status === 'incomplete' ||
    input.critic.completion_status === 'failed' ||
    criticHasErrorsOrTruncation;

  if (criticRequiredOrAttempted && !criticComplete) {
    const failureDetails: string[] = [];
    if (input.critic.completion_status && input.critic.completion_status !== 'complete') {
      failureDetails.push(`status=${input.critic.completion_status}`);
    } else if (!input.critic.enabled) {
      failureDetails.push('critic disabled/unconfigured');
    }
    if (!input.critic.stage1_completed) failureDetails.push('stage1 incomplete');
    if (!input.critic.stage2_completed) failureDetails.push('stage2 incomplete');
    if ((input.critic.llm_calls_made ?? 0) <= 0) failureDetails.push('0 LLM calls');
    if (criticTruncated) failureDetails.push('diff_truncated');
    if (criticOmittedFiles.length > 0) {
      failureDetails.push(`omitted_files=${criticOmittedFiles.length}`);
    }
    if (criticParseErrors.length > 0) {
      failureDetails.push(`parse_errors=${criticParseErrors.join('; ')}`);
    }
    if (criticExecErrors.length > 0) {
      failureDetails.push(`execution_errors=${criticExecErrors.join('; ')}`);
    }
    if (criticSpecialistsFailed > 0) {
      failureDetails.push(`specialists_failed=${criticSpecialistsFailed}`);
    }
    reasons.push(
      `Critic did not complete cleanly (${failureDetails.join(', ')}); human review required`
    );
    return {
      verdict: 'passed',
      evidence_level: evidenceLevel,
      routing: 'human_required',
      reasons,
    };
  }

  if (input.critic.budget_overshot) {
    reasons.push('Critic cost budget overshot cap; human review required');
    return {
      verdict: 'passed',
      evidence_level: evidenceLevel,
      routing: 'human_required',
      reasons,
    };
  }

  if (input.routingCeiling === 'human_required') {
    reasons.push(
      'Routing ceiling (human_required) applied for critic/domain/revision evidence'
    );
    return {
      verdict: 'passed',
      evidence_level: evidenceLevel,
      routing: 'human_required',
      reasons,
    };
  }

  // Tamper Radar HIGH/MEDIUM hits always block auto_promote
  const hasHighTamper = activeTamperHits.some((h) => h.severity === 'HIGH');
  const hasMediumTamper = activeTamperHits.some((h) => h.severity === 'MEDIUM');

  if (hasHighTamper) {
    reasons.push('HIGH Tamper Radar hit(s) require human/L3 review');
    return {
      verdict: 'passed',
      evidence_level: evidenceLevel,
      routing: criticComplete ? 'human_spot_check' : 'human_required',
      reasons,
    };
  }

  if (hasMediumTamper) {
    reasons.push('MEDIUM Tamper Radar hit(s) block auto_promote');
    return {
      verdict: 'passed',
      evidence_level: evidenceLevel,
      routing: 'human_spot_check',
      reasons,
    };
  }

  const isMockCritic =
    input.critic.is_mock === true ||
    input.critic.provider_origin === 'mock_fixture' ||
    input.critic.provider_origin === 'mock_sdk';

  if (evidenceLevel === 'L0_UNVERIFIED_GREEN') {
    if (isMockCritic) {
      reasons.push('Critic used mock provider; production auto_promote disabled');
      return {
        verdict: 'passed',
        evidence_level: evidenceLevel,
        routing: 'human_spot_check',
        reasons,
      };
    }
    if (input.routingCeiling === 'human_spot_check') {
      reasons.push('Routing ceiling (human_spot_check) applied');
      return {
        verdict: 'passed',
        evidence_level: evidenceLevel,
        routing: 'human_spot_check',
        reasons,
      };
    }
    const allowlisted =
      input.changedPaths.length > 0 &&
      matchesAllowlist(input.changedPaths, input.lowRiskAutoAllowlist);
    if (allowlisted) {
      reasons.push(
        'All changed paths match low_risk_auto_allowlist with clean Tamper Radar'
      );
      return {
        verdict: 'passed',
        evidence_level: evidenceLevel,
        routing: 'auto_promote',
        reasons,
      };
    }
    reasons.push(
      'L0_UNVERIFIED_GREEN without contract witness or low-risk allowlist caps at human_spot_check'
    );
    return {
      verdict: 'passed',
      evidence_level: evidenceLevel,
      routing: 'human_spot_check',
      reasons,
    };
  }

  if (evidenceLevel === 'L1_WITNESS_VERIFIED') {
    if (isMockCritic) {
      reasons.push('Critic used mock provider; production auto_promote disabled');
      return {
        verdict: 'passed',
        evidence_level: evidenceLevel,
        routing: 'human_spot_check',
        reasons,
      };
    }
    if (input.routingCeiling === 'human_spot_check') {
      reasons.push('Routing ceiling (human_spot_check) applied');
      return {
        verdict: 'passed',
        evidence_level: evidenceLevel,
        routing: 'human_spot_check',
        reasons,
      };
    }
    reasons.push('Passing witness probe(s) with clean Tamper Radar');
    return {
      verdict: 'passed',
      evidence_level: evidenceLevel,
      routing: 'auto_promote',
      reasons,
    };
  }

  // L2_CRITIC_CLEAN / L3_FALSIFICATION_CLEAN
  if (isMockCritic) {
    reasons.push('Critic used mock provider; production auto_promote disabled');
    return {
      verdict: 'passed',
      evidence_level: evidenceLevel,
      routing: 'human_spot_check',
      reasons,
    };
  }

  if (input.routingCeiling === 'human_spot_check') {
    reasons.push(
      `Routing ceiling (${input.routingCeiling}) applied for critic/domain evidence`
    );
    return {
      verdict: 'passed',
      evidence_level: evidenceLevel,
      routing: input.routingCeiling,
      reasons,
    };
  }

  if (
    (input.critic.diversity === 'same_family' ||
      input.critic.diversity === 'unknown_builder') &&
    !hasPassingHardGateWitness
  ) {
    reasons.push(
      'Single-family or unknown-builder critic without hard-gate witness caps at human_spot_check'
    );
    return {
      verdict: 'passed',
      evidence_level: evidenceLevel,
      routing: 'human_spot_check',
      reasons,
    };
  }

  reasons.push(`Clean ${evidenceLevel} verification`);
  return {
    verdict: 'passed',
    evidence_level: evidenceLevel,
    routing: 'auto_promote',
    reasons,
  };
}

/**
 * Checks whether every changed path matches at least one glob pattern in allowlist.
 */
export function matchesAllowlist(
  paths: string[],
  allowlist: string[]
): boolean {
  if (paths.length === 0 || allowlist.length === 0) return false;
  return paths.every((p) =>
    allowlist.some((pattern) => globMatches(pattern, normalizeRelPath(p)))
  );
}

function normalizeRelPath(p: string): string {
  return p.replaceAll('\\', '/').replace(/^\.\//, '');
}

/**
 * Glob matcher supporting `*`, `**`, and `?` over POSIX-normalized paths.
 */
export function globMatches(pattern: string, target: string): boolean {
  const normPattern = normalizeRelPath(pattern);
  const normTarget = normalizeRelPath(target);

  let regexStr = '^';
  let i = 0;
  while (i < normPattern.length) {
    const ch = normPattern[i];
    if (ch === '*') {
      if (normPattern[i + 1] === '*') {
        if (normPattern[i + 2] === '/') {
          regexStr += '(?:.*/)?';
          i += 3;
          continue;
        }
        regexStr += '.*';
        i += 2;
        continue;
      }
      regexStr += '[^/]*';
      i += 1;
      continue;
    }
    if (ch === '?') {
      regexStr += '[^/]';
      i += 1;
      continue;
    }
    regexStr += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    i += 1;
  }
  regexStr += '$';

  return new RegExp(regexStr).test(normTarget);
}
