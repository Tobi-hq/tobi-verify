import type {
  HumanResolutionRecord,
  RevisitPolicyOverrides,
  RevisitTriggerState,
} from '../types/index.js';
import { deduplicateResolutionRecords } from './calibrator.js';

export const ANTI_HONK_FALSE_ALARM_THRESHOLD = 0.10;
export const FAST_ESCAPE_RATE_THRESHOLD = 0.20;

export function createDefaultRevisitTriggers(): RevisitTriggerState {
  return {
    anti_honk_active: false,
    false_alarm_rate: 0,
    resolved_proven_count: 0,
    false_alarm_count: 0,
    fast_escape_guard_active: false,
    fast_escape_rate: 0,
    fast_pass_count: 0,
    fast_escape_count: 0,
    overrides: {
      required_repro_runs: 2,
      require_base_rev_differential: false,
      expanded_rubfake_exemptions: false,
      promote_base_docstring_witness_to_fast: false,
    },
    evaluated_at: new Date().toISOString(),
  };
}

/**
 * Evaluates both Explicit Quantitative Revisit Triggers from DESIGN.md §7:
 * 1. False-Positive Veto Guard (Anti-Honk): dismissed PROVEN false alarms > 10% ->
 *    require 3/3 consecutive reproductions + mandatory base_rev differential pass + expanded RubFake.
 * 2. Fast-Tier Escape Guard: > 20% of tasks passing `fast` (`L0_UNVERIFIED_GREEN`) later fail at `milestone` ->
 *    promote base_rev docstring/contract witness probes into `fast`.
 */
export function evaluateRevisitTriggers(
  records: HumanResolutionRecord[],
): RevisitTriggerState {
  const uniqueRecords = deduplicateResolutionRecords(records);
  let resolvedProvenCount = 0;
  let falseAlarmCount = 0;
  let fastPassCount = 0;
  let fastEscapeCount = 0;

  for (const r of uniqueRecords) {
    const isProvenResolution =
      r.had_proven_finding === true ||
      (r.had_proven_finding !== false &&
        (r.outcome === 'confirmed' || r.outcome === 'false_alarm'));

    if (isProvenResolution && (r.outcome === 'confirmed' || r.outcome === 'false_alarm')) {
      resolvedProvenCount += 1;
      if (r.outcome === 'false_alarm') {
        falseAlarmCount += 1;
      }
    }

    const isFastCohort =
      r.tier === 'fast' ||
      r.evidence_level === 'L0_UNVERIFIED_GREEN' ||
      r.outcome === 'fast_escape';

    if (isFastCohort) {
      fastPassCount += 1;
      if (r.outcome === 'fast_escape') {
        fastEscapeCount += 1;
      }
    }
  }

  const falseAlarmRate =
    resolvedProvenCount > 0 ? falseAlarmCount / resolvedProvenCount : 0;
  const antiHonkActive =
    resolvedProvenCount > 0 && falseAlarmRate > ANTI_HONK_FALSE_ALARM_THRESHOLD;

  const fastEscapeRate = fastPassCount > 0 ? fastEscapeCount / fastPassCount : 0;
  const fastEscapeGuardActive =
    fastPassCount > 0 && fastEscapeRate > FAST_ESCAPE_RATE_THRESHOLD;

  const overrides: RevisitPolicyOverrides = {
    required_repro_runs: antiHonkActive ? 3 : 2,
    require_base_rev_differential: antiHonkActive,
    expanded_rubfake_exemptions: antiHonkActive,
    promote_base_docstring_witness_to_fast: fastEscapeGuardActive,
  };

  return {
    anti_honk_active: antiHonkActive,
    false_alarm_rate: Number(falseAlarmRate.toFixed(6)),
    resolved_proven_count: resolvedProvenCount,
    false_alarm_count: falseAlarmCount,
    fast_escape_guard_active: fastEscapeGuardActive,
    fast_escape_rate: Number(fastEscapeRate.toFixed(6)),
    fast_pass_count: fastPassCount,
    fast_escape_count: fastEscapeCount,
    overrides,
    evaluated_at: new Date().toISOString(),
  };
}
