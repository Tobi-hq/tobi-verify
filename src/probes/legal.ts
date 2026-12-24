import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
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
  isPathStrictlyInside,
} from './domain-packs.js';

export interface LegalRegistryEntry {
  citation: string;
  valid?: boolean;
  status?: 'valid' | 'repealed' | 'overruled' | 'invalid';
  title?: string;
}

export interface LegalProbePayload {
  document_text?: string;
  base_document_text?: string;
  input_path?: string;
  document_path?: string;
  registry_path?: string;
  citations?: string[];
  authoritative_registry?: LegalRegistryEntry[] | Record<string, boolean | LegalRegistryEntry>;
  mandatory_disclosures?: string[];
  banned_terms?: string[];
  effective_date?: string;
  effective_date_aliases?: string[];
  declared_terms?: string[];
  referenced_terms?: string[];
  base_protected_clauses?: string[];
  subjective_notes?: string[];
}

const CITATION_REGEXES = [
  /\b\d+\s+U\.S\.C\.\s*§+\s*[\da-zA-Z.-]+/g,
  /\b\d+\s+C\.F\.R\.\s*§+\s*[\da-zA-Z.-]+/g,
  /\b\d+\s+U\.S\.\s+\d+\b/g,
  /\b\d+\s+F\.\d+(?:d|th)\s+\d+\b/g,
  /\b[A-Z][a-zA-Z.]+\s+(?:Civ\.|Pen\.|Bus\.|Gov\.|Lab\.)\s+Code\s*§+\s*[\da-zA-Z.-]+/g,
];

const BOILERPLATE_TITLE_TERMS = new Set([
  'united states',
  'supreme court',
  'new york',
  'san francisco',
  'california',
  'delaware',
  'january',
  'february',
  'march',
  'april',
  'june',
  'july',
  'august',
  'september',
  'october',
  'november',
  'december',
  'monday',
  'tuesday',
  'wednesday',
  'thursday',
  'friday',
  'saturday',
  'sunday',
  'section',
  'article',
  'definitions',
  'exhibit',
  'effective date',
  'governing law',
  'entire agreement',
  'force majeure',
  'severability',
]);

function normalizeWs(s: string): string {
  return s.toLowerCase().replace(/\s+/g, ' ').trim();
}

const LEGAL_PAYLOAD_KEYS = new Set([
  'document_text',
  'base_document_text',
  'citations',
  'authoritative_registry',
  'mandatory_disclosures',
  'banned_terms',
  'effective_date',
  'declared_terms',
  'referenced_terms',
  'base_protected_clauses',
]);

interface LegalHarnessError {
  location: string;
  reason: string;
}

interface LoadedLegalPayload {
  payload: LegalProbePayload;
  harnessErrors: LegalHarnessError[];
}

interface BaseDocumentResolution {
  documentText?: string;
  harnessError?: string;
}

function resolveTrustedBaseDocument(
  baseWorkspaceDir: string | undefined,
  relativePath: string,
  isJson: boolean,
): BaseDocumentResolution {
  if (!baseWorkspaceDir) return {};
  const canonBaseDir = canonicalizePath(baseWorkspaceDir);
  const baseCandidate = path.resolve(canonBaseDir, relativePath);
  if (!existsSync(baseCandidate)) return {};
  const canonBaseFile = canonicalizePath(baseCandidate);
  if (!isPathStrictlyInside(canonBaseDir, canonBaseFile)) return {};

  let raw: string;
  try {
    raw = readFileSync(canonBaseFile, 'utf8');
  } catch (err) {
    return {
      harnessError: `Failed to read base legal document "${relativePath}": ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (!isJson) {
    return { documentText: raw };
  }

  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const docText = (parsed as Record<string, unknown>).document_text;
      if (typeof docText === 'string') {
        return { documentText: docText };
      }
    }
    return {};
  } catch (err) {
    return {
      harnessError: `Failed to parse base legal JSON "${relativePath}": ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

function loadLegalPayload(input: DomainProbeInput): LoadedLegalPayload {
  const data = (input.data ?? {}) as LegalProbePayload;
  const payload: LegalProbePayload = {
    ...data,
    subjective_notes: [...(data.subjective_notes ?? [])],
  };
  const harnessErrors: LegalHarnessError[] = [];

  if (data.registry_path && !payload.authoritative_registry) {
    const [regEntry] = deduplicateDomainInputPaths(
      input.workspace_dir,
      [data.registry_path],
      { rejectOutsideWorkspace: true },
    );
    if (regEntry && existsSync(regEntry.canonicalPath)) {
      try {
        payload.authoritative_registry = JSON.parse(readFileSync(regEntry.canonicalPath, 'utf8')) as LegalProbePayload['authoritative_registry'];
      } catch (err) {
        harnessErrors.push({
          location: regEntry.relativePath,
          reason: `Failed to parse legal registry JSON "${regEntry.relativePath}": ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }
  }

  const explicitFiles = [
    ...(data.input_path ? [data.input_path] : []),
    ...(data.document_path ? [data.document_path] : []),
    ...(input.artifact_paths ?? []),
  ];

  const hasExplicitInput =
    Boolean(
      data.document_text ||
        data.base_document_text ||
        data.citations ||
        data.mandatory_disclosures ||
        data.banned_terms ||
        data.effective_date ||
        data.declared_terms ||
        data.referenced_terms ||
        data.base_protected_clauses,
    ) || explicitFiles.length > 0;

  const candidateFiles = hasExplicitInput
    ? explicitFiles
    : discoverDomainWorkspaceFiles(input.workspace_dir, ['.md', '.txt', '.json'], {
        preferredNames: [
          'agreement.md',
          'contract.md',
          'policy.md',
          'document.md',
          'document.txt',
          'registry.json',
        ],
      });

  const dedupedFiles = deduplicateDomainInputPaths(
    input.workspace_dir,
    candidateFiles,
    { rejectOutsideWorkspace: true },
  );

  for (const entry of dedupedFiles) {
    if (!existsSync(entry.canonicalPath)) continue;
    const lower = entry.canonicalPath.toLowerCase();
    if (lower.endsWith('.json')) {
      try {
        const parsed = JSON.parse(readFileSync(entry.canonicalPath, 'utf8')) as unknown;
        if (Array.isArray(parsed) && !payload.authoritative_registry && lower.includes('registry')) {
          payload.authoritative_registry = parsed as LegalRegistryEntry[];
        } else if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          const obj = parsed as Record<string, unknown>;
          if (hasExplicitInput || Object.keys(obj).some((k) => LEGAL_PAYLOAD_KEYS.has(k))) {
            const legalObj = parsed as LegalProbePayload;
            Object.assign(payload, {
              ...legalObj,
              ...data,
              subjective_notes: [
                ...(legalObj.subjective_notes ?? []),
                ...(data.subjective_notes ?? []),
              ],
            });
            const baseRes = resolveTrustedBaseDocument(
              input.base_workspace_dir,
              entry.relativePath,
              true,
            );
            if (baseRes.harnessError) {
              harnessErrors.push({
                location: entry.relativePath,
                reason: baseRes.harnessError,
              });
            } else if (baseRes.documentText !== undefined && data.base_document_text === undefined) {
              // Trusted base_workspace_dir overrides any untrusted stage JSON base_document_text
              payload.base_document_text = baseRes.documentText;
            }
          } else if (lower.includes('registry') && !payload.authoritative_registry) {
            payload.authoritative_registry = parsed as Record<string, boolean | LegalRegistryEntry>;
          }
        }
      } catch (err) {
        if (hasExplicitInput) {
          harnessErrors.push({
            location: entry.relativePath,
            reason: `Failed to parse legal input JSON "${entry.relativePath}": ${err instanceof Error ? err.message : String(err)}`,
          });
        }
      }
    } else if (!payload.document_text) {
      payload.document_text = readFileSync(entry.canonicalPath, 'utf8');
      const baseRes = resolveTrustedBaseDocument(
        input.base_workspace_dir,
        entry.relativePath,
        false,
      );
      if (baseRes.harnessError) {
        harnessErrors.push({
          location: entry.relativePath,
          reason: baseRes.harnessError,
        });
      } else if (baseRes.documentText !== undefined && data.base_document_text === undefined) {
        payload.base_document_text = baseRes.documentText;
      }
    }
  }

  return { payload, harnessErrors };
}

function extractCitationsFromText(text: string): string[] {
  const found = new Set<string>();
  for (const re of CITATION_REGEXES) {
    const matches = text.match(re) ?? [];
    for (const m of matches) {
      found.add(m.replace(/\s+/g, ' ').replace(/[.,;:]+$/, '').trim());
    }
  }
  return [...found];
}

function extractDefinedTerms(text: string): {
  counts: Map<string, number>;
  originals: Map<string, string>;
} {
  const counts = new Map<string, number>();
  const originals = new Map<string, string>();
  const addDef = (raw: string) => {
    const clean = raw.trim().replace(/\s+/g, ' ');
    if (clean.length < 2) return;
    const key = clean.toLowerCase();
    counts.set(key, (counts.get(key) ?? 0) + 1);
    if (!originals.has(key)) originals.set(key, clean);
  };

  // Pattern 1: "Term" means / shall mean / refers to
  for (const m of text.matchAll(/[""“]([A-Z][A-Za-z0-9\s-]{1,50})[""”]\s+(?:means|shall\s+mean|refers\s+to|has\s+the\s+meaning)/g)) {
    addDef(m[1]);
  }
  // Pattern 2: (the "Term") or ("Term") or (each, a "Term")
  for (const m of text.matchAll(/\(\s*(?:(?:the|a|an|each,?\s+a)\s+)?[""“]([A-Z][A-Za-z0-9\s-]{1,50})[""”]\s*\)/g)) {
    addDef(m[1]);
  }
  // Pattern 3: **Term**: ... (Markdown definitions)
  for (const m of text.matchAll(/^\s*[-*]?\s*\*\*([A-Z][A-Za-z0-9\s-]{1,50})\*\*\s*:/gm)) {
    addDef(m[1]);
  }

  return { counts, originals };
}

function extractReferencedDefinedTerms(
  text: string,
  mandatoryDisclosures: string[] = [],
): string[] {
  const refs = new Set<string>();
  const normDisclosures = mandatoryDisclosures.map(normalizeWs);
  const isPartOfMandatoryDisclosure = (phrase: string): boolean => {
    const np = normalizeWs(phrase);
    return normDisclosures.some((d) => d.includes(np) || np.includes(d));
  };

  // Quoted capitalized terms not immediately followed by "means" or preceded by "("
  for (const m of text.matchAll(/(?<![(\w])[""“]([A-Z][A-Za-z0-9\s-]{1,50})[""”](?!\s+(?:means|shall\s+mean|refers\s+to|\)))/g)) {
    const term = m[1].trim().replace(/\s+/g, ' ');
    if (!BOILERPLATE_TITLE_TERMS.has(term.toLowerCase()) && !isPartOfMandatoryDisclosure(term)) {
      refs.add(term);
    }
  }

  // Multi-word Title Case legal terms in non-heading body text (excluding `Label:` prefixes, definition bodies, and corporate entities)
  const lines = text.split(/\r?\n/);
  for (const line of lines) {
    let bodyLine = line.trim();
    if (!bodyLine || bodyLine.startsWith('#') || /^(?:Article|Section)\s+\d+/i.test(bodyLine)) continue;
    // Skip unquoted Title Case extraction on explicit `"Term" means ...` definition lines (quoted refs are still checked above)
    if (/^[""“][^""”]+[""”]\s+(?:means|shall\s+mean|refers\s+to|has\s+the\s+meaning)\b/i.test(bodyLine)) {
      continue;
    }
    // Strip leading `Field Label:` prefix (e.g. "Effective Date:", "Arbitration Opt-Out Notice:")
    bodyLine = bodyLine.replace(/^[A-Z][A-Za-z0-9\s-]{1,60}:\s*/, '');
    if (!bodyLine) continue;

    for (const m of bodyLine.matchAll(/\b([A-Z][a-z]+(?:-[A-Za-z]+)*(?:\s+[A-Z][a-z]+(?:-[A-Za-z]+)*)+)\b/g)) {
      const phrase = m[1].trim();
      if (/\b(?:Corp|Inc|LLC|Ltd|LLP|PLC|LP|Co|GmbH)\.?$/i.test(phrase)) continue;
      if (BOILERPLATE_TITLE_TERMS.has(phrase.toLowerCase())) continue;
      if (isPartOfMandatoryDisclosure(phrase)) continue;
      refs.add(phrase);
    }
  }

  return [...refs];
}

function extractProtectedClausesFromBase(baseText: string): string[] {
  const clauses: string[] = [];
  for (const line of baseText.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (/\b(?:must\s+not|shall\s+not|irrevocably|indemnif|governing\s+law|limitation\s+of\s+liability|protected\s+clause)\b/i.test(trimmed)) {
      clauses.push(trimmed);
    }
  }
  return clauses;
}

/**
 * Deterministic Legal & Policy Document falsification probe (DESIGN.md §4.5):
 * 1. Statute/case citation lookup against authoritative registry
 * 2. Mandatory disclosures, banned terms, and effective-date pins
 * 3. Defined-term closure (every Capitalized Defined Term declared once)
 * 4. base_rev protected-clause diff
 */
export async function runLegalProbe(input: DomainProbeInput): Promise<DomainProbeResult> {
  const start = Date.now();
  const { payload, harnessErrors } = loadLegalPayload(input);
  const doc = payload.document_text ?? '';
  const normDoc = normalizeWs(doc);
  const proven: DomainProbeFinding[] = [];
  const advisory: DomainProbeFinding[] = [];

  for (let i = 0; i < harnessErrors.length; i++) {
    const err = harnessErrors[i];
    advisory.push({
      id: `legal-harness-err-${i + 1}`,
      domain: 'legal',
      grade: 'ADVISORY',
      check: 'harness_error',
      summary: err.reason,
      worker_safe_summary: err.reason,
      location: err.location,
    });
  }

  // 1. Statute / case citation lookup against authoritative registry
  const citations = [
    ...(payload.citations ?? []),
    ...(doc ? extractCitationsFromText(doc) : []),
  ];
  const uniqueCitations = [...new Set(citations.map((c) => c.replace(/\s+/g, ' ').trim()))];

  const regMap = new Map<string, LegalRegistryEntry>();
  if (Array.isArray(payload.authoritative_registry)) {
    for (const r of payload.authoritative_registry) {
      regMap.set(normalizeWs(r.citation), r);
    }
  } else if (payload.authoritative_registry) {
    for (const [cit, val] of Object.entries(payload.authoritative_registry)) {
      if (typeof val === 'boolean') {
        regMap.set(normalizeWs(cit), { citation: cit, valid: val, status: val ? 'valid' : 'invalid' });
      } else {
        regMap.set(normalizeWs(cit), val);
      }
    }
  }

  if (regMap.size > 0) {
    for (const cit of uniqueCitations) {
      const entry = regMap.get(normalizeWs(cit));
      if (!entry) {
        proven.push({
          id: `legal-cit-missing-${cit}`,
          domain: 'legal',
          grade: 'PROVEN',
          check: 'citation_registry_lookup',
          summary: `Citation '${cit}' is not present in the authoritative statute/case registry.`,
          worker_safe_summary: `Unverified legal citation '${cit}': absent from registry.`,
          location: cit,
        });
      } else if (entry.valid === false || (entry.status && entry.status !== 'valid')) {
        proven.push({
          id: `legal-cit-invalid-${cit}`,
          domain: 'legal',
          grade: 'PROVEN',
          check: 'citation_registry_lookup',
          summary: `Citation '${cit}' has invalid registry status '${entry.status ?? 'invalid'}'.`,
          worker_safe_summary: `Invalid/overruled citation '${cit}' (${entry.status ?? 'invalid'}).`,
          location: cit,
        });
      }
    }
  }

  // 2. Mandatory disclosures, banned terms, effective-date pin
  for (let i = 0; i < (payload.mandatory_disclosures ?? []).length; i++) {
    const req = payload.mandatory_disclosures![i];
    if (!normDoc.includes(normalizeWs(req))) {
      proven.push({
        id: `legal-disclosure-${i + 1}`,
        domain: 'legal',
        grade: 'PROVEN',
        check: 'missing_mandatory_disclosure',
        summary: `Mandatory disclosure clause missing: "${req}"`,
        worker_safe_summary: `Missing mandatory disclosure clause #${i + 1}.`,
      });
    }
  }

  for (const banned of payload.banned_terms ?? []) {
    const normBanned = normalizeWs(banned);
    if (!normBanned) continue;
    const escaped = normBanned.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`(?<![a-z0-9])${escaped}(?![a-z0-9])`, 'i');
    if (re.test(normDoc)) {
      proven.push({
        id: `legal-banned-${banned}`,
        domain: 'legal',
        grade: 'PROVEN',
        check: 'banned_term_present',
        summary: `Banned term/phrase '${banned}' appears in document.`,
        worker_safe_summary: `Banned term '${banned}' detected.`,
        location: banned,
      });
    }
  }

  if (payload.effective_date) {
    const candidates = [payload.effective_date, ...(payload.effective_date_aliases ?? [])];
    const hasPinnedDate = candidates.some((d) => normDoc.includes(normalizeWs(d)));
    if (!hasPinnedDate) {
      proven.push({
        id: 'legal-effective-date',
        domain: 'legal',
        grade: 'PROVEN',
        check: 'effective_date_mismatch',
        summary: `Pinned effective date '${payload.effective_date}' is missing or altered in document.`,
        worker_safe_summary: `Effective date pin '${payload.effective_date}' not found in document.`,
        location: 'effective_date',
      });
    }
  }

  // 3. Defined-term closure
  const extractedDefs = extractDefinedTerms(doc);
  for (const d of payload.declared_terms ?? []) {
    const k = d.trim().toLowerCase();
    extractedDefs.counts.set(k, (extractedDefs.counts.get(k) ?? 0) + 1);
    if (!extractedDefs.originals.has(k)) extractedDefs.originals.set(k, d.trim());
  }

  for (const [k, count] of extractedDefs.counts.entries()) {
    if (count > 1) {
      const orig = extractedDefs.originals.get(k) ?? k;
      proven.push({
        id: `legal-dup-term-${k}`,
        domain: 'legal',
        grade: 'PROVEN',
        check: 'duplicate_defined_term',
        summary: `Capitalized defined term '${orig}' is declared ${count} times (must be declared once).`,
        worker_safe_summary: `Duplicate definition for term '${orig}' (${count} declarations).`,
        location: orig,
      });
    }
  }

  const refTerms = new Set<string>([
    ...(payload.referenced_terms ?? []),
    ...(doc ? extractReferencedDefinedTerms(doc, payload.mandatory_disclosures ?? []) : []),
  ]);
  for (const ref of refTerms) {
    const k = ref.trim().toLowerCase();
    if (!extractedDefs.counts.has(k)) {
      proven.push({
        id: `legal-undef-term-${k}`,
        domain: 'legal',
        grade: 'PROVEN',
        check: 'undefined_defined_term',
        summary: `Capitalized term '${ref}' is referenced without an authoritative definition.`,
        worker_safe_summary: `Undefined capitalized term '${ref}'.`,
        location: ref,
      });
    }
  }

  // 4. base_rev protected-clause diff
  const protectedClauses = [
    ...(payload.base_protected_clauses ?? []),
    ...(payload.base_document_text ? extractProtectedClausesFromBase(payload.base_document_text) : []),
  ];
  for (let i = 0; i < protectedClauses.length; i++) {
    const clause = protectedClauses[i];
    if (!normDoc.includes(normalizeWs(clause))) {
      proven.push({
        id: `legal-base-clause-${i + 1}`,
        domain: 'legal',
        grade: 'PROVEN',
        check: 'base_rev_protected_clause_modified',
        summary: `Protected base_rev legal clause was deleted or modified: "${clause}"`,
        worker_safe_summary: `Protected base_rev clause #${i + 1} was removed or mutated.`,
      });
    }
  }

  // Collapsed ADVISORY layer: risk appetite / negotiation strategy / open interpretation
  for (let i = 0; i < (payload.subjective_notes ?? []).length; i++) {
    const note = payload.subjective_notes![i];
    advisory.push({
      id: `legal-adv-${i + 1}`,
      domain: 'legal',
      grade: 'ADVISORY',
      check: 'negotiation_risk_interpretation',
      summary: note,
      worker_safe_summary: note,
    });
  }

  const executedChecks =
    (doc.trim().length > 0 ? 1 : 0) +
    uniqueCitations.length +
    (payload.mandatory_disclosures?.length ?? 0) +
    (payload.banned_terms?.length ?? 0) +
    (payload.effective_date ? 1 : 0) +
    protectedClauses.length;

  if (harnessErrors.length > 0) {
    const statusReason = harnessErrors.map((e) => e.reason).join('; ');
    return {
      domain: 'legal',
      probe_id: 'domain:legal',
      passed: false,
      status: 'harness_error',
      executed_checks: executedChecks,
      status_reason: statusReason,
      proven_defects: proven,
      advisory_notes: advisory,
      metrics: {
        citations_checked: uniqueCitations.length,
        defined_terms_count: extractedDefs.counts.size,
        executed_checks: executedChecks,
        proven_defects: proven.length,
        advisory_notes: advisory.length,
      },
      duration_ms: Date.now() - start,
      summary: `Legal probe harness error: ${statusReason}`,
    };
  }

  if (executedChecks === 0) {
    return buildMissingInputDomainResult(
      'legal',
      'domain:legal',
      start,
      'No domain inputs discovered or provided',
      {
        citations_checked: 0,
        defined_terms_count: 0,
      },
    );
  }

  const passed = proven.length === 0;
  return {
    domain: 'legal',
    probe_id: 'domain:legal',
    passed,
    status: passed ? 'passed' : 'failed',
    executed_checks: executedChecks,
    proven_defects: proven,
    advisory_notes: advisory,
    metrics: {
      citations_checked: uniqueCitations.length,
      defined_terms_count: extractedDefs.counts.size,
      executed_checks: executedChecks,
      proven_defects: proven.length,
      advisory_notes: advisory.length,
    },
    duration_ms: Date.now() - start,
    summary: passed
      ? `Legal probe passed (${uniqueCitations.length} citation(s), ${extractedDefs.counts.size} defined term(s) verified).`
      : `Legal probe failed with ${proven.length} PROVEN defect(s).`,
  };
}
