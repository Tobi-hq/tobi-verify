import type { GeneratedMutant } from './mutator.js';

export interface RubFakeOptions {
  expandedExemptions?: boolean;
  customPatterns?: Array<string | RegExp>;
}

export interface RubFakeSuppressionResult {
  suppressed: boolean;
  reason?: string;
  rule?: string;
}

const LOGGING_CONTEXT_RE = /\b(?:console\.(?:log|warn|error|debug|info|trace)|logger\.|log\.|slog\.|logging\.|telemetry\.|metrics\.|trace\.|debug\()/i;
const ERROR_TEXT_CONTEXT_RE = /\b(?:new\s+\w*Error|throw\s+new|fmt\.Errorf|errors\.New|raise\s+\w*Error)\s*\(/;
const DEV_ONLY_GUARD_RE = /process\.env\.NODE_ENV\s*[!=]==\s*['"](?:development|test)['"]/;

const EXPANDED_DEFENSIVE_PATTERNS: Array<{ rule: string; regex: RegExp; reason: string }> = [
  {
    rule: 'rubfake_expanded_typeof_guard',
    regex: /\btypeof\s+\w+\s*[!=]==\s*['"](?:string|number|boolean|object|function)['"]/,
    reason: 'Expanded Anti-Honk RubFake: redundant runtime typeof guard',
  },
  {
    rule: 'rubfake_expanded_array_guard',
    regex: /\bArray\.isArray\s*\(/,
    reason: 'Expanded Anti-Honk RubFake: defensive Array.isArray guard',
  },
  {
    rule: 'rubfake_expanded_display_clamp',
    regex: /\.slice\(\s*0\s*,|Math\.max\(\s*0\s*,/,
    reason: 'Expanded Anti-Honk RubFake: defensive display/non-negative clamp',
  },
];

/**
 * Evaluate a single mutant against the deterministic RubFake false-positive suppression table.
 */
export function evaluateRubFakeMutant(
  mutant: GeneratedMutant,
  opts: RubFakeOptions = {},
): RubFakeSuppressionResult {
  const ctx = mutant.nodeContext ?? '';
  const orig = mutant.original_snippet;
  const mut = mutant.mutated_snippet;

  // 1. Logging / telemetry / debug-string-only mutations
  if (mutant.isLoggingOnly || LOGGING_CONTEXT_RE.test(ctx)) {
    return {
      suppressed: true,
      rule: 'rubfake_logging_only',
      reason: 'RubFake: mutation inside logging/telemetry/debug statement',
    };
  }

  // 2. Error-message text mutations
  if (mutant.isErrorTextOnly || (ERROR_TEXT_CONTEXT_RE.test(ctx) && /^['"`].*['"`]$/.test(orig))) {
    return {
      suppressed: true,
      rule: 'rubfake_error_message_text',
      reason: 'RubFake: mutation alters error message text only',
    };
  }

  // 3. Defensive unreachable / dev-only guards
  if (DEV_ONLY_GUARD_RE.test(ctx) || DEV_ONLY_GUARD_RE.test(orig)) {
    return {
      suppressed: true,
      rule: 'rubfake_dev_only_guard',
      reason: 'RubFake: dev/test-only environment guard',
    };
  }

  if (
    mutant.isDefensiveGuard &&
    mutant.kind === 'fallback_omission' &&
    /\?\?\s*['"]['"]|\|\|\s*['"]['"]/.test(orig)
  ) {
    return {
      suppressed: true,
      rule: 'rubfake_empty_string_fallback',
      reason: 'RubFake: defensive empty-string fallback guard',
    };
  }

  // 4. Custom config patterns
  for (const pat of opts.customPatterns ?? []) {
    const re = typeof pat === 'string' ? new RegExp(pat) : pat;
    if (re.test(orig) || re.test(mut) || re.test(ctx)) {
      return {
        suppressed: true,
        rule: 'rubfake_custom_pattern',
        reason: `RubFake: matched configured suppression pattern (${String(pat)})`,
      };
    }
  }

  // 5. Expanded Anti-Honk exemptions when false-positive veto guard is active
  if (opts.expandedExemptions) {
    if (mutant.isDefensiveGuard) {
      return {
        suppressed: true,
        rule: 'rubfake_expanded_defensive_guard',
        reason: 'Expanded Anti-Honk RubFake: defensive guard mutation suppressed',
      };
    }
    for (const exp of EXPANDED_DEFENSIVE_PATTERNS) {
      if (exp.regex.test(ctx) || exp.regex.test(orig)) {
        return {
          suppressed: true,
          rule: exp.rule,
          reason: exp.reason,
        };
      }
    }
    if (mutant.kind === 'fallback_omission') {
      return {
        suppressed: true,
        rule: 'rubfake_expanded_fallback',
        reason: 'Expanded Anti-Honk RubFake: optional fallback omission suppressed',
      };
    }
  }

  return { suppressed: false };
}

/**
 * Filter active mutants using the RubFake suppression table, marking suppressed mutants as `RUBFAKE_SUPPRESSED`.
 */
export function applyRubFakeFilter(
  mutants: GeneratedMutant[],
  opts: RubFakeOptions = {},
): {
  active: GeneratedMutant[];
  suppressed: GeneratedMutant[];
} {
  const active: GeneratedMutant[] = [];
  const suppressed: GeneratedMutant[] = [];

  for (const m of mutants) {
    const res = evaluateRubFakeMutant(m, opts);
    if (res.suppressed) {
      suppressed.push({
        ...m,
        status: 'RUBFAKE_SUPPRESSED',
        suppression_reason: res.reason,
      });
    } else {
      active.push(m);
    }
  }

  return { active, suppressed };
}
