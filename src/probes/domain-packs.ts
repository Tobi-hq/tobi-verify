import { readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import type {
  CriticFinding,
  DomainProbeInput,
  DomainProbeResult,
  DomainProbeType,
  ProbeDefinition,
  ProbeResult,
} from '../types/index.js';
import { runFinancialProbe } from './financial.js';
import { runLegalProbe } from './legal.js';
import { runResearchProbe } from './research.js';
import { runWebProbe } from './web.js';

export * from './financial.js';
export * from './legal.js';
export * from './research.js';
export * from './web.js';

const DISCOVERY_EXCLUDED_DIRS = new Set([
  'node_modules',
  '.git',
  '.tobi-verify',
]);

const DISCOVERY_EXCLUDED_FILES = new Set([
  'package.json',
  'package-lock.json',
  'tsconfig.json',
]);

/**
 * Deterministically discovers candidate files inside `workspaceDir`,
 * excluding `node_modules`, `.git`, `.tobi-verify`, symlinks, and package manifests.
 */
export function discoverDomainWorkspaceFiles(
  workspaceDir: string,
  extensions: string[],
  opts?: {
    maxDepth?: number;
    maxFiles?: number;
    preferredNames?: string[];
  },
): string[] {
  const maxDepth = opts?.maxDepth ?? 4;
  const maxFiles = opts?.maxFiles ?? 200;
  const extSet = new Set(extensions.map((e) => e.toLowerCase()));
  const preferredOrder = new Map<string, number>();
  for (let i = 0; i < (opts?.preferredNames ?? []).length; i++) {
    preferredOrder.set(opts!.preferredNames![i].toLowerCase(), i);
  }

  const found: string[] = [];
  const walk = (absDir: string, relDir: string, depth: number) => {
    if (depth > maxDepth || found.length >= maxFiles) return;
    let entries;
    try {
      entries = readdirSync(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (found.length >= maxFiles) break;
      const name = entry.name;
      if (DISCOVERY_EXCLUDED_DIRS.has(name) || name.startsWith('.')) continue;
      if (entry.isSymbolicLink()) continue;

      const relPath = relDir ? `${relDir}/${name}` : name;
      const absPath = path.join(absDir, name);

      if (entry.isDirectory()) {
        walk(absPath, relPath, depth + 1);
      } else if (entry.isFile()) {
        const lower = name.toLowerCase();
        if (DISCOVERY_EXCLUDED_FILES.has(lower) || /^tsconfig\..*\.json$/i.test(lower)) {
          continue;
        }
        const ext = path.extname(lower);
        if (extSet.has(ext)) {
          try {
            if (statSync(absPath).isFile()) {
              found.push(relPath);
            }
          } catch {
            // ignore unreadable entries
          }
        }
      }
    }
  };

  walk(path.resolve(workspaceDir), '', 0);

  found.sort((a, b) => {
    const baseA = path.posix.basename(a).toLowerCase();
    const baseB = path.posix.basename(b).toLowerCase();
    const prefA = preferredOrder.get(baseA);
    const prefB = preferredOrder.get(baseB);
    if (prefA !== undefined && prefB !== undefined && prefA !== prefB) {
      return prefA - prefB;
    }
    if (prefA !== undefined && prefB === undefined) return -1;
    if (prefA === undefined && prefB !== undefined) return 1;
    const depthA = a.split('/').length;
    const depthB = b.split('/').length;
    if (depthA !== depthB) return depthA - depthB;
    return a.localeCompare(b);
  });

  return found;
}

/**
 * Builds a structured missing_input DomainProbeResult so zero-input probes never look green.
 */
export function buildMissingInputDomainResult(
  domain: DomainProbeType,
  probeId: string,
  startMs: number,
  reason = 'No domain inputs discovered or provided',
  extraMetrics: Record<string, number | string | boolean> = {},
): DomainProbeResult {
  const title = domain.charAt(0).toUpperCase() + domain.slice(1);
  return {
    domain,
    probe_id: probeId,
    passed: false,
    status: 'missing_input',
    executed_checks: 0,
    status_reason: reason,
    proven_defects: [],
    advisory_notes: [],
    metrics: {
      ...extraMetrics,
      executed_checks: 0,
      proven_defects: 0,
      advisory_notes: 0,
    },
    duration_ms: Date.now() - startMs,
    summary: `${title} probe missing input: ${reason}.`,
  };
}

export const DOMAIN_PROBE_DEFINITIONS: Record<DomainProbeType, ProbeDefinition> = {
  research: {
    id: 'domain:research',
    kind: 'domain',
    visibility: 'public',
    description:
      'Deterministic Research & Synthesis falsification probe (retrieval-log join, registry/HTTP check, verbatim quote & numeral check)',
    command: '__domain_probe_research__',
    hard_gate: false,
    timeout_ms: 15_000,
    domains: ['research', 'synthesis'],
  },
  financial: {
    id: 'domain:financial',
    kind: 'domain',
    visibility: 'public',
    description:
      'Deterministic Financial & Tabular Data falsification probe (schema columns, accounting identities, NaN/Inf, raw re-aggregation)',
    command: '__domain_probe_financial__',
    hard_gate: false,
    timeout_ms: 15_000,
    domains: ['financial', 'tabular', 'data'],
  },
  web: {
    id: 'domain:web',
    kind: 'domain',
    visibility: 'public',
    description:
      'Deterministic Frontend / UX / Web falsification probe (pageerrors, 4xx/5xx assets, WCAG 2.2 AA, viewport overflow/collision, 2-frame temporal, localStorage reload)',
    command: '__domain_probe_web__',
    hard_gate: false,
    timeout_ms: 20_000,
    domains: ['web', 'frontend', 'ux'],
  },
  legal: {
    id: 'domain:legal',
    kind: 'domain',
    visibility: 'public',
    description:
      'Deterministic Legal & Policy falsification probe (citation registry lookup, mandatory disclosures/banned terms/effective date, defined-term closure, base_rev clause diff)',
    command: '__domain_probe_legal__',
    hard_gate: false,
    timeout_ms: 15_000,
    domains: ['legal', 'policy'],
  },
};

export const DOMAIN_PROBE_LIST: ProbeDefinition[] = Object.values(DOMAIN_PROBE_DEFINITIONS);

export function getDomainProbeDefinitions(): ProbeDefinition[] {
  return DOMAIN_PROBE_LIST.map((d) => ({ ...d }));
}

export async function runDomainProbe(input: DomainProbeInput): Promise<DomainProbeResult> {
  switch (input.domain) {
    case 'research':
      return runResearchProbe(input);
    case 'financial':
      return runFinancialProbe(input);
    case 'web':
      return runWebProbe(input);
    case 'legal':
      return runLegalProbe(input);
    default: {
      const exhaustive: never = input.domain;
      throw new Error(`Unsupported domain probe type: ${String(exhaustive)}`);
    }
  }
}

export async function runDomainProbes(inputs: DomainProbeInput[]): Promise<DomainProbeResult[]> {
  const results: DomainProbeResult[] = [];
  for (const input of inputs) {
    results.push(await runDomainProbe(input));
  }
  return results;
}

/**
 * Convert a DomainProbeResult into a standard ProbeResult for EvidenceBundle.probes[].
 */
export function domainProbeResultToProbeResult(res: DomainProbeResult): ProbeResult {
  const previewLines = [
    res.summary,
    ...(res.status_reason ? [`[STATUS:${res.status ?? 'unknown'}] ${res.status_reason}`] : []),
    ...res.proven_defects.map((d) => `[PROVEN:${d.check}] ${d.summary}`),
    ...res.advisory_notes.map((a) => `[ADVISORY:${a.check}] ${a.summary}`),
  ];

  const status = res.status ?? (res.passed ? 'passed' : 'failed');
  return {
    id: res.probe_id,
    kind: 'domain',
    visibility: 'public',
    hard_gate: false,
    status,
    ...(res.executed_checks !== undefined ? { executed_checks: res.executed_checks } : {}),
    ...(res.status_reason ? { status_reason: res.status_reason } : {}),
    exit_code: res.passed ? 0 : 1,
    duration_ms: res.duration_ms,
    log_truncated: false,
    metrics: {
      ...res.metrics,
      passed: res.passed,
      ...(res.executed_checks !== undefined ? { executed_checks: res.executed_checks } : {}),
    },
    stdout_preview: previewLines.join('\n').slice(0, 1024),
  };
}

/**
 * Convert DomainProbeFindings (PROVEN defects and collapsed ADVISORY notes) into CriticFinding[].
 */
export function domainFindingsToCriticFindings(res: DomainProbeResult): CriticFinding[] {
  const findings: CriticFinding[] = [];
  for (const d of res.proven_defects) {
    findings.push({
      id: d.id,
      grade: 'PROVEN',
      category: `domain_${d.domain}_${d.check}`,
      summary: d.summary,
      worker_safe_summary: d.worker_safe_summary,
      location: d.location,
      falsification: {
        classification: 'PROVEN_CONTRACT_VIOLATION',
        base_rev_result: 'skipped',
        head_rev_result: 'fail',
        failure_kind: 'assertion_failure',
        repeat_runs: {
          attempts: 1,
          head_failures: 1,
          base_failures: 0,
        },
      },
    });
  }
  for (const a of res.advisory_notes) {
    const isHarnessError = a.check === 'harness_error';
    findings.push({
      id: a.id,
      grade: 'ADVISORY',
      category: isHarnessError ? 'harness_error' : `domain_${a.domain}_${a.check}`,
      summary: a.summary,
      worker_safe_summary: a.worker_safe_summary,
      location: a.location,
      ...(isHarnessError
        ? {
            falsification: {
              classification: 'HARNESS_ERROR',
              base_rev_result: 'skipped',
              head_rev_result: 'error',
              failure_kind: 'harness_error',
              repeat_runs: {
                attempts: 1,
                head_failures: 0,
                base_failures: 0,
              },
            },
          }
        : {}),
    });
  }
  return findings;
}
