import { existsSync, readFileSync } from 'node:fs';
import { CleanroomRunner } from '../sandbox/index.js';
import type {
  CleanroomExecOptions,
  CleanroomExecResult,
  DomainProbeFinding,
  DomainProbeInput,
  DomainProbeResult,
} from '../types/index.js';
import {
  buildMissingInputDomainResult,
  deduplicateDomainInputPaths,
  discoverDomainWorkspaceFiles,
} from './domain-packs.js';

export interface FinancialTotalExpectation {
  column: string;
  reported_total: number;
  epsilon?: number;
}

export interface FinancialEquationCheck {
  name: string;
  left_columns: string[];
  right_columns: string[];
  epsilon?: number;
}

export interface FinancialJoinCheck {
  name?: string;
  left_count: number;
  right_count?: number;
  joined_count: number;
  allow_loss?: boolean;
}

export interface FinancialHeadlineMetric {
  name: string;
  column: string;
  op: 'sum' | 'avg' | 'count' | 'min' | 'max';
  group_by?: string;
  group_value?: string;
  reported_value: number;
  epsilon?: number;
}

export interface FinancialProbePayload {
  rows?: Array<Record<string, unknown>>;
  csv_text?: string;
  tsv_text?: string;
  dataset_path?: string;
  input_path?: string;
  expected_columns?: string[];
  referenced_columns?: string[];
  numeric_columns?: string[];
  reported_totals?: Record<string, number> | FinancialTotalExpectation[];
  accounting_equations?: FinancialEquationCheck[];
  join_checks?: FinancialJoinCheck[];
  headline_metrics?: FinancialHeadlineMetric[];
  python_script?: string;
  duckdb_sql?: string;
  cleanroom_exec?: (opts: CleanroomExecOptions) => Promise<CleanroomExecResult>;
  subjective_notes?: string[];
  epsilon?: number;
}

export function parseDelimitedTable(raw: string, delimiter: ',' | '\t'): {
  columns: string[];
  rows: Array<Record<string, string>>;
} {
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trimEnd())
    .filter((l) => l.length > 0);
  if (lines.length === 0) return { columns: [], rows: [] };

  const parseLine = (line: string): string[] => {
    const cells: string[] = [];
    let cur = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') {
          cur += '"';
          i++;
        } else {
          inQuotes = !inQuotes;
        }
      } else if (ch === delimiter && !inQuotes) {
        cells.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    cells.push(cur.trim());
    return cells;
  };

  const columns = parseLine(lines[0]);
  const rows: Array<Record<string, string>> = [];
  for (let i = 1; i < lines.length; i++) {
    const vals = parseLine(lines[i]);
    const rec: Record<string, string> = {};
    for (let c = 0; c < columns.length; c++) {
      rec[columns[c]] = vals[c] ?? '';
    }
    rows.push(rec);
  }
  return { columns, rows };
}

function parseNumberStrict(val: unknown): { ok: boolean; num: number; nonFinite: boolean } {
  if (typeof val === 'number') {
    if (!Number.isFinite(val)) return { ok: false, num: val, nonFinite: true };
    return { ok: true, num: val, nonFinite: false };
  }
  if (typeof val === 'string') {
    const s = val.trim();
    if (!s) return { ok: false, num: 0, nonFinite: false };
    if (/^[+-]?(?:nan|inf|infinity)$/i.test(s)) {
      return { ok: false, num: Number.NaN, nonFinite: true };
    }
    const cleaned = s.replace(/,/g, '');
    const n = Number(cleaned);
    if (!Number.isFinite(n)) return { ok: false, num: n, nonFinite: Number.isNaN(n) === false ? true : false };
    return { ok: true, num: n, nonFinite: false };
  }
  return { ok: false, num: 0, nonFinite: false };
}

interface TabularDataset {
  file: string;
  columns: string[];
  rows: Array<Record<string, unknown>>;
}

const FINANCIAL_PAYLOAD_KEYS = new Set([
  'rows',
  'expected_columns',
  'referenced_columns',
  'numeric_columns',
  'reported_totals',
  'accounting_equations',
  'join_checks',
  'headline_metrics',
]);

function loadFinancialPayload(input: DomainProbeInput): {
  payload: FinancialProbePayload;
  columns: string[];
  rows: Array<Record<string, unknown>>;
  extraDatasets: TabularDataset[];
} {
  const data = (input.data ?? {}) as FinancialProbePayload;
  const payload: FinancialProbePayload = {
    ...data,
    subjective_notes: [...(data.subjective_notes ?? [])],
  };

  let columns: string[] = [];
  let rows: Array<Record<string, unknown>> = [];
  const extraDatasets: TabularDataset[] = [];

  if (Array.isArray(payload.rows)) {
    rows = payload.rows;
    const colSet = new Set<string>();
    for (const r of rows) {
      for (const k of Object.keys(r)) colSet.add(k);
    }
    columns = [...colSet];
  } else if (payload.csv_text) {
    const parsed = parseDelimitedTable(payload.csv_text, ',');
    columns = parsed.columns;
    rows = parsed.rows;
  } else if (payload.tsv_text) {
    const parsed = parseDelimitedTable(payload.tsv_text, '\t');
    columns = parsed.columns;
    rows = parsed.rows;
  }

  const explicitFiles = [
    ...(payload.input_path ? [payload.input_path] : []),
    ...(payload.dataset_path ? [payload.dataset_path] : []),
    ...(input.artifact_paths ?? []),
  ];

  const hasExplicitInput =
    rows.length > 0 ||
    Boolean(payload.csv_text || payload.tsv_text || payload.python_script || payload.duckdb_sql) ||
    explicitFiles.length > 0;

  const candidateFiles = hasExplicitInput
    ? explicitFiles
    : discoverDomainWorkspaceFiles(input.workspace_dir, ['.csv', '.tsv', '.json'], {
        preferredNames: [
          'data.csv',
          'dataset.csv',
          'financial.csv',
          'ledger.csv',
          'data.tsv',
          'data.json',
        ],
      });

  // Sort CSV/TSV before JSON when auto-discovering so tabular datasets take precedence
  const orderedCandidates = hasExplicitInput
    ? candidateFiles
    : [
        ...candidateFiles.filter((f) => f.toLowerCase().endsWith('.csv') || f.toLowerCase().endsWith('.tsv')),
        ...candidateFiles.filter((f) => f.toLowerCase().endsWith('.json')),
      ];

  const dedupedCandidates = deduplicateDomainInputPaths(
    input.workspace_dir,
    orderedCandidates,
  );

  for (const entry of dedupedCandidates) {
    if (!existsSync(entry.canonicalPath)) continue;
    const raw = readFileSync(entry.canonicalPath, 'utf8');
    const lower = entry.canonicalPath.toLowerCase();
    const label = entry.relativePath || entry.canonicalPath;
    if (lower.endsWith('.csv')) {
      const parsed = parseDelimitedTable(raw, ',');
      if (rows.length === 0) {
        columns = parsed.columns;
        rows = parsed.rows;
      } else if (parsed.rows.length > 0) {
        extraDatasets.push({ file: label, columns: parsed.columns, rows: parsed.rows });
      }
    } else if (lower.endsWith('.tsv')) {
      const parsed = parseDelimitedTable(raw, '\t');
      if (rows.length === 0) {
        columns = parsed.columns;
        rows = parsed.rows;
      } else if (parsed.rows.length > 0) {
        extraDatasets.push({ file: label, columns: parsed.columns, rows: parsed.rows });
      }
    } else if (lower.endsWith('.json')) {
      try {
        const j = JSON.parse(raw) as unknown;
        if (Array.isArray(j)) {
          const objRows = j.filter((r): r is Record<string, unknown> => Boolean(r && typeof r === 'object' && !Array.isArray(r)));
          if (objRows.length > 0) {
            const colSet = new Set<string>();
            for (const r of objRows) {
              for (const k of Object.keys(r)) colSet.add(k);
            }
            if (rows.length === 0) {
              rows = objRows;
              columns = [...colSet];
            } else {
              extraDatasets.push({ file: label, columns: [...colSet], rows: objRows });
            }
          }
        } else if (j && typeof j === 'object' && !Array.isArray(j)) {
          const obj = j as FinancialProbePayload;
          const objKeys = Object.keys(obj);
          if (!hasExplicitInput && !objKeys.some((k) => FINANCIAL_PAYLOAD_KEYS.has(k))) {
            continue;
          }
          if (Array.isArray(obj.rows) && rows.length === 0) {
            rows = obj.rows;
            const colSet = new Set<string>();
            for (const r of rows) {
              for (const k of Object.keys(r)) colSet.add(k);
            }
            columns = [...colSet];
          }
          if (!payload.expected_columns && obj.expected_columns) payload.expected_columns = obj.expected_columns;
          if (!payload.referenced_columns && obj.referenced_columns) payload.referenced_columns = obj.referenced_columns;
          if (!payload.reported_totals && obj.reported_totals) payload.reported_totals = obj.reported_totals;
          if (!payload.accounting_equations && obj.accounting_equations) payload.accounting_equations = obj.accounting_equations;
          if (!payload.join_checks && obj.join_checks) payload.join_checks = obj.join_checks;
          if (!payload.headline_metrics && obj.headline_metrics) payload.headline_metrics = obj.headline_metrics;
          if (obj.subjective_notes) payload.subjective_notes!.push(...obj.subjective_notes);
        }
      } catch {
        // ignore invalid json
      }
    }
  }

  return { payload, columns, rows, extraDatasets };
}

const SCRIPT_HARNESS_ERROR_RE =
  /\b(?:SyntaxError|IndentationError|TabError|ImportError|ModuleNotFoundError|NameError|TypeError|AttributeError|FileNotFoundError|PermissionError|OSError|MemoryError|RecursionError|SystemError|Parser Error|Binder Error|Catalog Error|IO Error)\b/;

interface StructuredAssertionFailure {
  summary?: string;
  location?: string;
  failures?: Array<{ summary?: string; message?: string; location?: string }>;
  defects?: Array<{ summary?: string; message?: string; location?: string }>;
}

function extractStructuredAssertionFailure(stdout: string): StructuredAssertionFailure | null {
  const trimmed = stdout.trim();
  if (!trimmed) return null;

  const candidates = [trimmed];
  const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  for (let i = lines.length - 1; i >= 0; i--) {
    if (lines[i].startsWith('{')) {
      candidates.push(lines[i]);
    }
  }

  for (const raw of candidates) {
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue;
      const obj = parsed as Record<string, unknown>;
      const hasFailureFlag =
        obj.assertion_failure === true ||
        obj.invariant_failed === true ||
        obj.type === 'assertion_failure' ||
        obj.kind === 'assertion_failure' ||
        obj.passed === false ||
        obj.status === 'failed' ||
        (Array.isArray(obj.failures) && obj.failures.length > 0) ||
        (Array.isArray(obj.defects) && obj.defects.length > 0);
      if (hasFailureFlag) {
        return obj as StructuredAssertionFailure;
      }
    } catch {
      // try next candidate
    }
  }
  return null;
}

function recordCleanroomScriptOutcome(
  label: 'Python' | 'DuckDB',
  idPrefix: string,
  res: CleanroomExecResult,
  proven: DomainProbeFinding[],
  advisory: DomainProbeFinding[],
): string | null {
  const combined = `${res.stderr}\n${res.stdout}`.trim();

  if (res.killed_reason) {
    const reason = `${label} invariant script killed (${res.killed_reason}): ${res.stderr.trim() || res.stdout.trim() || 'execution aborted'}`;
    advisory.push({
      id: `${idPrefix}-harness-killed`,
      domain: 'financial',
      grade: 'ADVISORY',
      check: 'harness_error',
      summary: reason,
      worker_safe_summary: `${label} check harness interrupted (${res.killed_reason}); retry or inspect script.`,
      details: { exit_code: res.exit_code, killed_reason: res.killed_reason, driver: res.driver },
    });
    return reason;
  }

  const hasScriptErrorSignature = SCRIPT_HARNESS_ERROR_RE.test(combined);
  if (res.exit_code !== 0 && hasScriptErrorSignature) {
    const reason = `${label} invariant script execution error (exit ${res.exit_code}): ${res.stderr.trim() || res.stdout.trim()}`;
    advisory.push({
      id: `${idPrefix}-harness-error`,
      domain: 'financial',
      grade: 'ADVISORY',
      check: 'harness_error',
      summary: reason,
      worker_safe_summary: `${label} check script error (exit ${res.exit_code}); requires script repair or human inspection.`,
      details: { exit_code: res.exit_code, driver: res.driver },
    });
    return reason;
  }

  const structuredFailure = extractStructuredAssertionFailure(res.stdout);
  if (structuredFailure) {
    const items = structuredFailure.failures ?? structuredFailure.defects;
    if (Array.isArray(items) && items.length > 0) {
      for (let i = 0; i < items.length; i++) {
        const item = items[i];
        const msg = item.summary ?? item.message ?? `${label} invariant assertion failed`;
        proven.push({
          id: `${idPrefix}-assertion-${i + 1}`,
          domain: 'financial',
          grade: 'PROVEN',
          check: 'cleanroom_invariant_script',
          summary: msg,
          worker_safe_summary: msg,
          location: item.location,
          details: { exit_code: res.exit_code, driver: res.driver },
        });
      }
    } else {
      const msg =
        structuredFailure.summary ??
        `${label} invariant assertion failed (exit ${res.exit_code})`;
      proven.push({
        id: `${idPrefix}-assertion`,
        domain: 'financial',
        grade: 'PROVEN',
        check: 'cleanroom_invariant_script',
        summary: msg,
        worker_safe_summary: msg,
        location: structuredFailure.location,
        details: { exit_code: res.exit_code, driver: res.driver },
      });
    }
    return null;
  }

  if (res.exit_code !== 0) {
    const reason = `${label} invariant script exited ${res.exit_code} without structured assertion failure JSON: ${res.stderr.trim() || res.stdout.trim()}`;
    advisory.push({
      id: `${idPrefix}-harness-exit`,
      domain: 'financial',
      grade: 'ADVISORY',
      check: 'harness_error',
      summary: reason,
      worker_safe_summary: `${label} check exited ${res.exit_code} without structured assertion failure; requires human inspection.`,
      details: { exit_code: res.exit_code, driver: res.driver },
    });
    return reason;
  }

  return null;
}

/**
 * Deterministic Financial & Tabular Data falsification probe (DESIGN.md §4.5):
 * 1. Missing/hallucinated schema columns
 * 2. Accounting identities (`sum(rows) != reported_total`, balance equations, join row-count loss, `NaN`/`Inf`)
 * 3. Raw data re-aggregation (`delta >= epsilon`)
 * 4. Optional Cleanroom Python/DuckDB invariant execution hook
 */
export async function runFinancialProbe(input: DomainProbeInput): Promise<DomainProbeResult> {
  const start = Date.now();
  const { payload, columns, rows, extraDatasets } = loadFinancialPayload(input);
  const proven: DomainProbeFinding[] = [];
  const advisory: DomainProbeFinding[] = [];
  const defaultEps = payload.epsilon ?? 1e-6;
  const colSet = new Set(columns);
  let harnessErrorReason: string | null = null;

  // 1. Schema column checks
  for (const reqCol of payload.expected_columns ?? []) {
    if (!colSet.has(reqCol)) {
      proven.push({
        id: `fin-col-missing-${reqCol}`,
        domain: 'financial',
        grade: 'PROVEN',
        check: 'schema_column_check',
        summary: `Expected dataset column '${reqCol}' is missing from tabular schema [${columns.join(', ')}].`,
        worker_safe_summary: `Missing required schema column '${reqCol}'.`,
        location: reqCol,
      });
    }
  }

  for (const refCol of payload.referenced_columns ?? []) {
    if (!colSet.has(refCol)) {
      proven.push({
        id: `fin-col-hallucinated-${refCol}`,
        domain: 'financial',
        grade: 'PROVEN',
        check: 'schema_column_check',
        summary: `Report references hallucinated column '${refCol}' absent from dataset schema.`,
        worker_safe_summary: `Hallucinated column reference '${refCol}' not in dataset.`,
        location: refCol,
      });
    }
  }

  // 2. Non-finite (NaN / Inf) check across numeric columns & rows
  const numericColsToCheck = new Set<string>(payload.numeric_columns ?? []);
  if (Array.isArray(payload.reported_totals)) {
    for (const t of payload.reported_totals) numericColsToCheck.add(t.column);
  } else if (payload.reported_totals) {
    for (const k of Object.keys(payload.reported_totals)) numericColsToCheck.add(k);
  }
  for (const hm of payload.headline_metrics ?? []) {
    if (hm.op !== 'count') numericColsToCheck.add(hm.column);
  }

  for (let rIdx = 0; rIdx < rows.length; rIdx++) {
    const row = rows[rIdx];
    for (const [col, val] of Object.entries(row)) {
      const parsed = parseNumberStrict(val);
      if (parsed.nonFinite || (numericColsToCheck.has(col) && !parsed.ok && val !== '' && val !== null && val !== undefined)) {
        proven.push({
          id: `fin-nan-${rIdx + 1}-${col}`,
          domain: 'financial',
          grade: 'PROVEN',
          check: 'non_finite_value',
          summary: `Non-finite or invalid numeric value '${String(val)}' in column '${col}' at row ${rIdx + 1}.`,
          worker_safe_summary: `Invalid/non-finite value in column '${col}' (row ${rIdx + 1}).`,
          location: `${col}:row${rIdx + 1}`,
        });
      }
    }
  }

  for (const extra of extraDatasets) {
    for (let rIdx = 0; rIdx < extra.rows.length; rIdx++) {
      const row = extra.rows[rIdx];
      for (const [col, val] of Object.entries(row)) {
        const parsed = parseNumberStrict(val);
        if (parsed.nonFinite || (numericColsToCheck.has(col) && !parsed.ok && val !== '' && val !== null && val !== undefined)) {
          proven.push({
            id: `fin-nan-${extra.file}-${rIdx + 1}-${col}`,
            domain: 'financial',
            grade: 'PROVEN',
            check: 'non_finite_value',
            summary: `Non-finite or invalid numeric value '${String(val)}' in '${extra.file}' column '${col}' at row ${rIdx + 1}.`,
            worker_safe_summary: `Invalid/non-finite value in '${extra.file}' column '${col}' (row ${rIdx + 1}).`,
            location: `${extra.file}:${col}:row${rIdx + 1}`,
          });
        }
      }
    }
  }

  // 3. Accounting identities: reported_totals
  const totalChecks: FinancialTotalExpectation[] = Array.isArray(payload.reported_totals)
    ? payload.reported_totals
    : Object.entries(payload.reported_totals ?? {}).map(([column, reported_total]) => ({
        column,
        reported_total,
      }));

  for (const tc of totalChecks) {
    const eps = tc.epsilon ?? defaultEps;
    if (!Number.isFinite(tc.reported_total)) {
      proven.push({
        id: `fin-total-nan-${tc.column}`,
        domain: 'financial',
        grade: 'PROVEN',
        check: 'non_finite_value',
        summary: `Reported total for '${tc.column}' is non-finite (${tc.reported_total}).`,
        worker_safe_summary: `Non-finite reported total for '${tc.column}'.`,
        location: tc.column,
      });
      continue;
    }
    if (!colSet.has(tc.column)) {
      proven.push({
        id: `fin-total-col-${tc.column}`,
        domain: 'financial',
        grade: 'PROVEN',
        check: 'schema_column_check',
        summary: `Reported total references missing column '${tc.column}'.`,
        worker_safe_summary: `Reported total column '${tc.column}' missing from dataset.`,
        location: tc.column,
      });
      continue;
    }
    let sum = 0;
    for (const row of rows) {
      const p = parseNumberStrict(row[tc.column]);
      if (p.ok) sum += p.num;
    }
    const delta = Math.abs(sum - tc.reported_total);
    if (delta >= eps) {
      proven.push({
        id: `fin-sum-${tc.column}`,
        domain: 'financial',
        grade: 'PROVEN',
        check: 'accounting_identity_mismatch',
        summary: `sum(${tc.column}) = ${sum} differs from reported_total ${tc.reported_total} (delta=${delta} >= ${eps}).`,
        worker_safe_summary: `Accounting identity failed on '${tc.column}': sum=${sum} != reported ${tc.reported_total}.`,
        location: tc.column,
        details: { computed_sum: sum, reported_total: tc.reported_total, delta },
      });
    }
  }

  // 4. Accounting balance equations (e.g. Assets == Liabilities + Equity)
  for (const eq of payload.accounting_equations ?? []) {
    const eps = eq.epsilon ?? defaultEps;
    const sumCols = (cols: string[]): number => {
      let acc = 0;
      for (const c of cols) {
        for (const r of rows) {
          const p = parseNumberStrict(r[c]);
          if (p.ok) acc += p.num;
        }
      }
      return acc;
    };
    const left = sumCols(eq.left_columns);
    const right = sumCols(eq.right_columns);
    const delta = Math.abs(left - right);
    if (delta >= eps) {
      proven.push({
        id: `fin-eq-${eq.name}`,
        domain: 'financial',
        grade: 'PROVEN',
        check: 'accounting_identity_mismatch',
        summary: `Accounting equation '${eq.name}' violated: left(${eq.left_columns.join('+')})=${left} != right(${eq.right_columns.join('+')})=${right}.`,
        worker_safe_summary: `Accounting equation '${eq.name}' failed (${left} != ${right}).`,
        location: eq.name,
        details: { left, right, delta },
      });
    }
  }

  // 5. Join row-count loss checks
  for (let i = 0; i < (payload.join_checks ?? []).length; i++) {
    const jc = payload.join_checks![i];
    if (!jc.allow_loss && jc.joined_count < jc.left_count) {
      proven.push({
        id: `fin-join-${jc.name ?? i + 1}`,
        domain: 'financial',
        grade: 'PROVEN',
        check: 'join_row_count_loss',
        summary: `Join '${jc.name ?? `#${i + 1}`}' lost rows: left_count=${jc.left_count} -> joined_count=${jc.joined_count}.`,
        worker_safe_summary: `Join row-count loss detected (${jc.left_count} -> ${jc.joined_count}).`,
        location: jc.name ?? `join_${i + 1}`,
        details: { left_count: jc.left_count, joined_count: jc.joined_count },
      });
    }
  }

  // 6. Raw data re-aggregation vs headline metrics
  for (const hm of payload.headline_metrics ?? []) {
    const eps = hm.epsilon ?? defaultEps;
    if (!Number.isFinite(hm.reported_value)) {
      proven.push({
        id: `fin-metric-nan-${hm.name}`,
        domain: 'financial',
        grade: 'PROVEN',
        check: 'non_finite_value',
        summary: `Headline metric '${hm.name}' has non-finite reported value.`,
        worker_safe_summary: `Non-finite headline metric '${hm.name}'.`,
        location: hm.name,
      });
      continue;
    }
    const filtered = hm.group_by
      ? rows.filter((r) => String(r[hm.group_by!]) === String(hm.group_value ?? ''))
      : rows;

    let computed = 0;
    if (hm.op === 'count') {
      computed = filtered.length;
    } else {
      const vals: number[] = [];
      for (const r of filtered) {
        const p = parseNumberStrict(r[hm.column]);
        if (p.ok) vals.push(p.num);
      }
      if (vals.length === 0) {
        computed = 0;
      } else if (hm.op === 'sum') {
        computed = vals.reduce((a, b) => a + b, 0);
      } else if (hm.op === 'avg') {
        computed = vals.reduce((a, b) => a + b, 0) / vals.length;
      } else if (hm.op === 'min') {
        computed = Math.min(...vals);
      } else if (hm.op === 'max') {
        computed = Math.max(...vals);
      }
    }

    const delta = Math.abs(computed - hm.reported_value);
    if (delta >= eps) {
      proven.push({
        id: `fin-reagg-${hm.name}`,
        domain: 'financial',
        grade: 'PROVEN',
        check: 'raw_reaggregation_delta',
        summary: `Headline metric '${hm.name}' (${hm.op}(${hm.column})) re-aggregated to ${computed}, differing from reported ${hm.reported_value} (delta=${delta} >= ${eps}).`,
        worker_safe_summary: `Headline metric '${hm.name}' mismatch: re-aggregated ${computed} != reported ${hm.reported_value}.`,
        location: hm.name,
        details: { computed, reported_value: hm.reported_value, delta },
      });
    }
  }

  // 7. Optional Cleanroom Python / DuckDB invariant runner hook
  const execFn = payload.cleanroom_exec ?? ((o: CleanroomExecOptions) => CleanroomRunner.exec(o));

  if (payload.python_script) {
    const pyBin = existsSync('/Library/Frameworks/Python.framework/Versions/Current/bin/python3')
      ? '/Library/Frameworks/Python.framework/Versions/Current/bin/python3'
      : 'python3';
    try {
      const res = await execFn({
        workspaceDir: input.workspace_dir,
        command: pyBin,
        args: ['-'],
        stdin: payload.python_script,
        timeoutMs: input.timeout_ms ?? 10_000,
        allowUnsandboxed: input.allow_unsandboxed,
      });
      const errReason = recordCleanroomScriptOutcome(
        'Python',
        'fin-python-invariant',
        res,
        proven,
        advisory,
      );
      if (errReason) harnessErrorReason = errReason;
    } catch (err) {
      const errReason = `Cleanroom Python invariant execution error: ${(err as Error).message}`;
      harnessErrorReason = errReason;
      advisory.push({
        id: 'fin-python-invariant-harness-err',
        domain: 'financial',
        grade: 'ADVISORY',
        check: 'harness_error',
        summary: errReason,
        worker_safe_summary: `Financial check harness error: ${(err as Error).message}`,
      });
    }
  }

  if (payload.duckdb_sql) {
    try {
      const res = await execFn({
        workspaceDir: input.workspace_dir,
        command: 'duckdb',
        args: ['-json', '-c', payload.duckdb_sql],
        timeoutMs: input.timeout_ms ?? 10_000,
        allowUnsandboxed: input.allow_unsandboxed,
      });
      const errReason = recordCleanroomScriptOutcome(
        'DuckDB',
        'fin-duckdb-invariant',
        res,
        proven,
        advisory,
      );
      if (errReason && !harnessErrorReason) harnessErrorReason = errReason;
    } catch (err) {
      const errReason = `Cleanroom DuckDB invariant execution error: ${(err as Error).message}`;
      if (!harnessErrorReason) harnessErrorReason = errReason;
      advisory.push({
        id: 'fin-duckdb-invariant-harness-err',
        domain: 'financial',
        grade: 'ADVISORY',
        check: 'harness_error',
        summary: errReason,
        worker_safe_summary: `Financial DuckDB harness error: ${(err as Error).message}`,
      });
    }
  }

  // Collapsed ADVISORY layer: framing / chart preference / commentary
  for (let i = 0; i < (payload.subjective_notes ?? []).length; i++) {
    const note = payload.subjective_notes![i];
    advisory.push({
      id: `fin-adv-${i + 1}`,
      domain: 'financial',
      grade: 'ADVISORY',
      check: 'presentation_commentary',
      summary: note,
      worker_safe_summary: note,
    });
  }

  const totalRowsChecked =
    rows.length + extraDatasets.reduce((sum, d) => sum + d.rows.length, 0);
  const executedChecks =
    totalRowsChecked +
    (payload.expected_columns?.length ?? 0) +
    (payload.referenced_columns?.length ?? 0) +
    totalChecks.length +
    (payload.accounting_equations?.length ?? 0) +
    (payload.join_checks?.length ?? 0) +
    (payload.headline_metrics?.length ?? 0) +
    (payload.python_script ? 1 : 0) +
    (payload.duckdb_sql ? 1 : 0);

  if (executedChecks === 0) {
    return buildMissingInputDomainResult(
      'financial',
      'domain:financial',
      start,
      'No domain inputs discovered or provided',
      {
        rows_checked: 0,
        columns_checked: columns.length,
      },
    );
  }

  if (harnessErrorReason) {
    return {
      domain: 'financial',
      probe_id: 'domain:financial',
      passed: false,
      status: 'harness_error',
      executed_checks: executedChecks,
      status_reason: harnessErrorReason,
      proven_defects: proven,
      advisory_notes: advisory,
      metrics: {
        rows_checked: totalRowsChecked,
        columns_checked: columns.length,
        executed_checks: executedChecks,
        proven_defects: proven.length,
        advisory_notes: advisory.length,
      },
      duration_ms: Date.now() - start,
      summary: `Financial probe harness error: ${harnessErrorReason}`,
    };
  }

  const passed = proven.length === 0;
  return {
    domain: 'financial',
    probe_id: 'domain:financial',
    passed,
    status: passed ? 'passed' : 'failed',
    executed_checks: executedChecks,
    proven_defects: proven,
    advisory_notes: advisory,
    metrics: {
      rows_checked: totalRowsChecked,
      columns_checked: columns.length,
      executed_checks: executedChecks,
      proven_defects: proven.length,
      advisory_notes: advisory.length,
    },
    duration_ms: Date.now() - start,
    summary: passed
      ? `Financial probe passed (${totalRowsChecked} row(s), ${columns.length} column(s) verified).`
      : `Financial probe failed with ${proven.length} PROVEN defect(s).`,
  };
}
