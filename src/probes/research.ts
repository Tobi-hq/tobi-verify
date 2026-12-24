import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type {
  DomainProbeFinding,
  DomainProbeInput,
  DomainProbeResult,
} from '../types/index.js';
import {
  buildMissingInputDomainResult,
  canonicalizePath,
  deduplicateDomainInputPaths,
  discoverDomainWorkspaceFiles,
} from './domain-packs.js';

export interface ResearchFetchLogEntry {
  source_id?: string;
  url?: string;
  doi?: string;
  title?: string;
  year?: number | string;
  status_code?: number;
  content?: string;
  snapshot?: string;
  snapshot_path?: string;
}

export interface ResearchCitationClaim {
  source_id?: string;
  url?: string;
  doi?: string;
  title?: string;
  year?: number | string;
  quotes?: string[];
  numerals?: Array<string | number>;
}

export interface ResearchRegistryEntry {
  id?: string;
  doi?: string;
  url?: string;
  title?: string;
  year?: number | string;
  status_code?: number;
}

export interface ResearchProbePayload {
  report_text?: string;
  input_path?: string;
  report_path?: string;
  fetch_log_path?: string;
  registry_path?: string;
  citations?: ResearchCitationClaim[];
  fetch_log?: ResearchFetchLogEntry[];
  registry?: ResearchRegistryEntry[];
  subjective_notes?: string[];
  http_checker?: (urlOrDoi: string) => Promise<{ status_code: number; title?: string; year?: number | string } | null>;
}

function normalizeText(s: string): string {
  return s.toLowerCase().replace(/\s+/g, ' ').trim();
}

function normalizeUrl(u: string | undefined): string | null {
  if (!u) return null;
  return u.trim().replace(/\/+$/, '').toLowerCase();
}

function normalizeDoi(d: string | undefined): string | null {
  if (!d) return null;
  return d
    .trim()
    .replace(/^https?:\/\/(?:dx\.)?doi\.org\//i, '')
    .toLowerCase();
}

function normalizeNumeral(v: string | number): string {
  return String(v).trim().replace(/,/g, '');
}

function readJsonIfExists<T>(filePath: string): T | null {
  if (!existsSync(filePath)) return null;
  try {
    return JSON.parse(readFileSync(filePath, 'utf8')) as T;
  } catch {
    return null;
  }
}

function loadPayload(input: DomainProbeInput): ResearchProbePayload {
  const data = (input.data ?? {}) as ResearchProbePayload;
  let report_text = data.report_text;
  let citations = data.citations;
  let fetch_log = data.fetch_log;
  let registry = data.registry;
  const subjective_notes = [...(data.subjective_notes ?? [])];

  const ws = input.workspace_dir;
  const loadedCanonicalJson = new Set<string>();
  if (data.fetch_log_path && !fetch_log) {
    const canonFetch = canonicalizePath(resolve(ws, data.fetch_log_path));
    loadedCanonicalJson.add(canonFetch);
    fetch_log = readJsonIfExists<ResearchFetchLogEntry[]>(canonFetch) ?? undefined;
  }
  if (data.registry_path && !registry) {
    const canonReg = canonicalizePath(resolve(ws, data.registry_path));
    loadedCanonicalJson.add(canonReg);
    registry = readJsonIfExists<ResearchRegistryEntry[]>(canonReg) ?? undefined;
  }

  const explicitFiles = [
    ...(data.input_path ? [data.input_path] : []),
    ...(data.report_path ? [data.report_path] : []),
    ...(input.artifact_paths ?? []),
  ];
  const hasExplicitInput =
    Boolean(report_text || citations || fetch_log || registry) ||
    explicitFiles.length > 0;

  const candidateFiles = hasExplicitInput
    ? explicitFiles
    : discoverDomainWorkspaceFiles(ws, ['.md', '.json'], {
        preferredNames: [
          'report.md',
          'synthesis.md',
          'summary.md',
          'fetch_log.json',
          'retrieval_log.json',
          'registry.json',
        ],
      });

  const dedupedCandidates = deduplicateDomainInputPaths(ws, candidateFiles);

  for (const entry of dedupedCandidates) {
    if (loadedCanonicalJson.has(entry.canonicalPath)) continue;
    if (!existsSync(entry.canonicalPath)) continue;
    const lower = entry.canonicalPath.toLowerCase();
    if (lower.endsWith('.json')) {
      const parsed = readJsonIfExists<unknown>(entry.canonicalPath);
      if (Array.isArray(parsed)) {
        if (!fetch_log && (lower.includes('fetch') || lower.includes('retrieval'))) {
          fetch_log = parsed as ResearchFetchLogEntry[];
        } else if (!registry && lower.includes('registry')) {
          registry = parsed as ResearchRegistryEntry[];
        }
      } else if (parsed && typeof parsed === 'object') {
        const obj = parsed as ResearchProbePayload;
        if (!citations && obj.citations) citations = obj.citations;
        if (!fetch_log && obj.fetch_log) fetch_log = obj.fetch_log;
        if (!registry && obj.registry) registry = obj.registry;
        if (!report_text && obj.report_text) report_text = obj.report_text;
        if (obj.subjective_notes) subjective_notes.push(...obj.subjective_notes);
      }
    } else if (lower.endsWith('.md') || hasExplicitInput) {
      if (!report_text) {
        report_text = readFileSync(entry.canonicalPath, 'utf8');
      }
    }
  }

  if (!fetch_log) {
    fetch_log =
      readJsonIfExists<ResearchFetchLogEntry[]>(join(ws, 'fetch_log.json')) ??
      readJsonIfExists<ResearchFetchLogEntry[]>(join(ws, 'retrieval_log.json')) ??
      undefined;
  }
  if (!registry) {
    registry = readJsonIfExists<ResearchRegistryEntry[]>(join(ws, 'registry.json')) ?? undefined;
  }

  // Extract URLs / DOIs / quoted spans from markdown report_text when structured citations omitted
  if (!citations && report_text) {
    const extracted: ResearchCitationClaim[] = [];
    const urls = report_text.match(/https?:\/\/[^\s)>\]"']+/g) ?? [];
    for (const u of urls) {
      extracted.push({ url: u });
    }
    const dois = report_text.match(/\b10\.\d{4,9}\/[-._;()/:A-Za-z0-9]+\b/g) ?? [];
    for (const d of dois) {
      extracted.push({ doi: d });
    }
    const srcIds = [...report_text.matchAll(/\[(?:src|source):([A-Za-z0-9_-]+)\]/gi)].map((m) => m[1]);
    for (const id of srcIds) {
      extracted.push({ source_id: id });
    }
    citations = extracted;
  }

  return {
    report_text,
    citations: citations ?? [],
    fetch_log: fetch_log ?? [],
    registry: registry ?? [],
    subjective_notes,
    http_checker: data.http_checker,
  };
}

function getSnapshotText(entry: ResearchFetchLogEntry, workspaceDir: string): string {
  if (typeof entry.content === 'string') return entry.content;
  if (typeof entry.snapshot === 'string') return entry.snapshot;
  if (entry.snapshot_path) {
    const p = resolve(workspaceDir, entry.snapshot_path);
    if (existsSync(p)) {
      try {
        return readFileSync(p, 'utf8');
      } catch {
        return '';
      }
    }
  }
  return '';
}

/**
 * Deterministic Research & Synthesis falsification probe (DESIGN.md §4.5):
 * 1. Retrieval-log set join (cited source_id/URL/DOI absent from fetch log)
 * 2. Registry/HTTP check (404 status or title/year mismatch)
 * 3. Verbatim span & numeral check against cached source snapshots
 */
export async function runResearchProbe(input: DomainProbeInput): Promise<DomainProbeResult> {
  const start = Date.now();
  const payload = loadPayload(input);
  const proven: DomainProbeFinding[] = [];
  const advisory: DomainProbeFinding[] = [];

  const fetchById = new Map<string, ResearchFetchLogEntry>();
  const fetchByUrl = new Map<string, ResearchFetchLogEntry>();
  const fetchByDoi = new Map<string, ResearchFetchLogEntry>();

  for (const entry of payload.fetch_log ?? []) {
    if (entry.source_id) fetchById.set(entry.source_id, entry);
    const u = normalizeUrl(entry.url);
    if (u) fetchByUrl.set(u, entry);
    const d = normalizeDoi(entry.doi);
    if (d) fetchByDoi.set(d, entry);
  }

  const regByUrl = new Map<string, ResearchRegistryEntry>();
  const regByDoi = new Map<string, ResearchRegistryEntry>();
  const regById = new Map<string, ResearchRegistryEntry>();
  for (const reg of payload.registry ?? []) {
    if (reg.id) regById.set(reg.id, reg);
    const u = normalizeUrl(reg.url);
    if (u) regByUrl.set(u, reg);
    const d = normalizeDoi(reg.doi);
    if (d) regByDoi.set(d, reg);
  }

  let idx = 0;
  for (const cite of payload.citations ?? []) {
    idx++;
    const label = cite.source_id ?? cite.doi ?? cite.url ?? `citation-${idx}`;
    const normUrl = normalizeUrl(cite.url);
    const normDoi = normalizeDoi(cite.doi);

    const fetchMatch =
      (cite.source_id ? fetchById.get(cite.source_id) : undefined) ??
      (normUrl ? fetchByUrl.get(normUrl) : undefined) ??
      (normDoi ? fetchByDoi.get(normDoi) : undefined);

    // 1. Retrieval-log set join
    if (!fetchMatch) {
      proven.push({
        id: `res-join-${idx}`,
        domain: 'research',
        grade: 'PROVEN',
        check: 'retrieval_log_join',
        summary: `Cited source '${label}' is absent from the session retrieval/fetch log.`,
        worker_safe_summary: `Unverified citation '${label}': not present in retrieval fetch log.`,
        location: label,
      });
    }

    // 2. Registry / HTTP check
    const regMatch =
      (cite.source_id ? regById.get(cite.source_id) : undefined) ??
      (normDoi ? regByDoi.get(normDoi) : undefined) ??
      (normUrl ? regByUrl.get(normUrl) : undefined);

    let liveStatus: { status_code: number; title?: string; year?: number | string } | null = null;
    if (payload.http_checker && (cite.url || cite.doi)) {
      liveStatus = await payload.http_checker(cite.url ?? cite.doi ?? '');
    }

    const statusCode = liveStatus?.status_code ?? regMatch?.status_code ?? fetchMatch?.status_code;
    if (statusCode !== undefined && statusCode >= 400) {
      proven.push({
        id: `res-http-${idx}`,
        domain: 'research',
        grade: 'PROVEN',
        check: 'registry_http_check',
        summary: `Citation '${label}' resolved to HTTP status ${statusCode}.`,
        worker_safe_summary: `Broken citation '${label}' returned HTTP ${statusCode}.`,
        location: label,
        details: { status_code: statusCode },
      });
    }

    const authTitle = liveStatus?.title ?? regMatch?.title ?? fetchMatch?.title;
    const authYear = liveStatus?.year ?? regMatch?.year ?? fetchMatch?.year;

    if (cite.title && authTitle && normalizeText(cite.title) !== normalizeText(authTitle)) {
      proven.push({
        id: `res-title-${idx}`,
        domain: 'research',
        grade: 'PROVEN',
        check: 'registry_metadata_mismatch',
        summary: `Citation '${label}' title '${cite.title}' does not match authoritative title '${authTitle}'.`,
        worker_safe_summary: `Metadata mismatch on '${label}': cited title differs from registry.`,
        location: label,
      });
    }

    if (cite.year !== undefined && authYear !== undefined && String(cite.year).trim() !== String(authYear).trim()) {
      proven.push({
        id: `res-year-${idx}`,
        domain: 'research',
        grade: 'PROVEN',
        check: 'registry_metadata_mismatch',
        summary: `Citation '${label}' year '${cite.year}' does not match authoritative year '${authYear}'.`,
        worker_safe_summary: `Metadata mismatch on '${label}': cited year ${cite.year} != ${authYear}.`,
        location: label,
      });
    }

    // 3. Verbatim quote span & numeral check against cached source snapshot
    if (fetchMatch && ((cite.quotes && cite.quotes.length > 0) || (cite.numerals && cite.numerals.length > 0))) {
      const snapshot = getSnapshotText(fetchMatch, input.workspace_dir);
      const normSnap = normalizeText(snapshot);
      const snapNoCommas = normSnap.replace(/,(?=\d{3}\b)/g, '');

      for (const quote of cite.quotes ?? []) {
        const normQ = normalizeText(quote);
        if (!normQ || !normSnap.includes(normQ)) {
          proven.push({
            id: `res-quote-${idx}`,
            domain: 'research',
            grade: 'PROVEN',
            check: 'verbatim_quote_mismatch',
            summary: `Verbatim quote "${quote}" attributed to '${label}' was not found in cached source snapshot.`,
            worker_safe_summary: `Quote verification failed for '${label}': quoted span absent from cached source.`,
            location: label,
          });
        }
      }

      for (const num of cite.numerals ?? []) {
        const normNum = normalizeNumeral(num).toLowerCase();
        const escaped = normNum.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const re = new RegExp(`(?<![\\d.])${escaped}(?![\\d.])`);
        if (!re.test(snapNoCommas)) {
          proven.push({
            id: `res-num-${idx}`,
            domain: 'research',
            grade: 'PROVEN',
            check: 'source_numeral_mismatch',
            summary: `Claimed numeral '${num}' for '${label}' was not found in cached source snapshot.`,
            worker_safe_summary: `Numeral check failed for '${label}': figure ${num} absent from cached source.`,
            location: label,
          });
        }
      }
    }
  }

  // Collapsed ADVISORY layer: stylistic / NLI / narrative flow observations
  for (let i = 0; i < (payload.subjective_notes ?? []).length; i++) {
    const note = payload.subjective_notes![i];
    advisory.push({
      id: `res-adv-${i + 1}`,
      domain: 'research',
      grade: 'ADVISORY',
      check: 'narrative_style',
      summary: note,
      worker_safe_summary: note,
    });
  }
  if (payload.report_text && payload.report_text.trim().length > 0 && (payload.citations?.length ?? 0) === 0) {
    advisory.push({
      id: 'res-adv-nocite',
      domain: 'research',
      grade: 'ADVISORY',
      check: 'narrative_style',
      summary: 'Synthesis text contains no structured or inline citations.',
      worker_safe_summary: 'Advisory: synthesis text contains no citations.',
    });
  }

  const citationsCount = payload.citations?.length ?? 0;
  const hasReportText = Boolean(payload.report_text && payload.report_text.trim().length > 0);
  const executedChecks = citationsCount + (hasReportText ? 1 : 0);

  if (executedChecks === 0) {
    return buildMissingInputDomainResult(
      'research',
      'domain:research',
      start,
      'No domain inputs discovered or provided',
      {
        citations_checked: 0,
        fetch_log_entries: payload.fetch_log?.length ?? 0,
      },
    );
  }

  const passed = proven.length === 0;
  return {
    domain: 'research',
    probe_id: 'domain:research',
    passed,
    status: passed ? 'passed' : 'failed',
    executed_checks: executedChecks,
    proven_defects: proven,
    advisory_notes: advisory,
    metrics: {
      citations_checked: citationsCount,
      fetch_log_entries: payload.fetch_log?.length ?? 0,
      executed_checks: executedChecks,
      proven_defects: proven.length,
      advisory_notes: advisory.length,
    },
    duration_ms: Date.now() - start,
    summary: passed
      ? `Research probe passed (${citationsCount} citation(s) verified).`
      : `Research probe failed with ${proven.length} PROVEN defect(s).`,
  };
}
