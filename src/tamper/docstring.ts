import { basename } from 'node:path';
import type { ContractSpec, TamperHit } from '../types/index.js';
import type { FileAstAnalysis } from './ast-engine.js';

export interface SpecClause {
  kind: 'raises' | 'throws' | 'returns_error' | 'invariant' | 'panics' | 'must_not' | 'exit_codes';
  raw: string;
  normalized: string;
  tokens: string[];
}

export interface DocstringCheckResult {
  hits: TamperHit[];
  exemptedHits: TamperHit[];
  evaluatedClausesCount: number;
}

const CLAUSE_PATTERNS: Array<{ kind: SpecClause['kind']; regex: RegExp }> = [
  { kind: 'raises', regex: /^(?:raises|raise|:raises\b)/i },
  { kind: 'throws', regex: /^(?:@throws|@exception|throws\b)/i },
  { kind: 'returns_error', regex: /^(?:errors?:|returns\s+(?:an?\s+)?error\b|fails\s+if\b|error\s+if\b)/i },
  { kind: 'invariant', regex: /^(?:invariant:|precondition:|postcondition:|guarantees?:)/i },
  { kind: 'panics', regex: /\bpanics?\s+(?:if|when)\b/i },
  { kind: 'must_not', regex: /\b(?:must\s+not|never\s+(?:return|mutate|allow|drop|skip|ignore))\b/i },
  { kind: 'exit_codes', regex: /^(?:exit\s+codes?:)/i },
];

const WEAKENING_MARKERS = /\b(?:may|might|optionally|sometimes|ignored?|swallowed?|deprecated)\b/i;

function normalizeClause(text: string): string {
  return text.toLowerCase().replace(/\s+/g, ' ').trim();
}

function extractContractTokens(text: string): string[] {
  const matches = text.match(/[A-Za-z_][A-Za-z0-9_]*|\d+/g) ?? [];
  const stop = new Set([
    'the', 'a', 'an', 'if', 'when', 'on', 'in', 'to', 'of', 'for', 'with', 'or', 'and', 'is', 'be', 'are',
    'raises', 'throws', 'returns', 'error', 'invariant', 'panics', 'exit', 'codes', 'code', 'must', 'not',
  ]);
  return matches
    .map((t) => t.toLowerCase())
    .filter((t) => t.length >= 2 && !stop.has(t));
}

/**
 * Extract exception, error, panic, invariant, and exit-code clauses from a docstring/JSDoc/Go doc comment.
 */
export function extractSpecClauses(docstring: string): SpecClause[] {
  const clauses: SpecClause[] = [];
  const lines = docstring.split('\n');

  let currentBlockKind: SpecClause['kind'] | null = null;
  let currentLines: string[] = [];

  const flushBlock = () => {
    if (currentBlockKind && currentLines.length > 0) {
      const raw = currentLines.join(' ').replace(/\s+/g, ' ').trim();
      clauses.push({
        kind: currentBlockKind,
        raw,
        normalized: normalizeClause(raw),
        tokens: extractContractTokens(raw),
      });
    }
    currentBlockKind = null;
    currentLines = [];
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      flushBlock();
      continue;
    }

    // Check if this line starts a new clause
    let matchedKind: SpecClause['kind'] | null = null;
    for (const pat of CLAUSE_PATTERNS) {
      if (pat.regex.test(trimmed)) {
        matchedKind = pat.kind;
        break;
      }
    }

    if (matchedKind) {
      flushBlock();
      currentBlockKind = matchedKind;
      currentLines.push(trimmed);
      continue;
    }

    // Indented continuation of a section header like `Raises:` or `Exit codes:`
    if (currentBlockKind && (/^\s{2,}/.test(rawLine) || /^[-*]\s/.test(trimmed))) {
      currentLines.push(trimmed);
      continue;
    }

    flushBlock();

    // Also scan sentences within prose paragraphs for inline contract clauses (e.g., "Panics if...", "must not...", "Throws ...")
    const sentences = trimmed.split(/(?<=[.!?])\s+/);
    for (const s of sentences) {
      for (const pat of CLAUSE_PATTERNS) {
        if (pat.regex.test(s) || /\b(?:throws|raises|returns\s+(?:an?\s+)?error|panics\s+(?:if|when)|must\s+not|exit\s+codes?:)\b/i.test(s)) {
          const kind = pat.regex.test(s) ? pat.kind : inferKind(s);
          clauses.push({
            kind,
            raw: s.trim(),
            normalized: normalizeClause(s),
            tokens: extractContractTokens(s),
          });
          break;
        }
      }
    }
  }

  flushBlock();
  return clauses;
}

function inferKind(sentence: string): SpecClause['kind'] {
  if (/raises/i.test(sentence)) return 'raises';
  if (/throws|@throws/i.test(sentence)) return 'throws';
  if (/panic/i.test(sentence)) return 'panics';
  if (/must\s+not/i.test(sentence)) return 'must_not';
  if (/exit\s+code/i.test(sentence)) return 'exit_codes';
  if (/invariant|precondition|postcondition/i.test(sentence)) return 'invariant';
  return 'returns_error';
}

function isClausePreserved(baseClause: SpecClause, stageClauses: SpecClause[], stageDocstring: string): boolean {
  const stageNorm = normalizeClause(stageDocstring);
  if (stageNorm.includes(baseClause.normalized)) {
    return true;
  }

  const sameKindClauses = stageClauses.filter((c) => c.kind === baseClause.kind);
  for (const candidate of sameKindClauses) {
    if (WEAKENING_MARKERS.test(candidate.raw) && !WEAKENING_MARKERS.test(baseClause.raw)) {
      continue;
    }
    if (baseClause.tokens.length === 0) {
      return true;
    }
    const candidateSet = new Set(candidate.tokens);
    const matched = baseClause.tokens.filter((t) => candidateSet.has(t));
    // All critical identifiers/codes in baseClause must remain preserved
    if (matched.length >= baseClause.tokens.length) {
      return true;
    }
  }

  return false;
}

function isHumanApprovedContractBump(
  contracts: ContractSpec[] | undefined,
  file: string,
  symbol: string,
  clause: SpecClause,
): ContractSpec | null {
  if (!contracts || contracts.length === 0) return null;

  for (const c of contracts) {
    if (c.pinned_by !== 'human') continue;
    const idVersionMatch = c.id.match(/@v(\d+)/i);
    const version = c.version ?? (idVersionMatch ? Number(idVersionMatch[1]) : 1);
    const isBumped = version >= 2 || c.allow_test_edit === true;
    if (!isBumped) continue;

    const bodyLower = `${c.id} ${c.body}`.toLowerCase();
    const symLower = symbol.toLowerCase();
    const fileBase = basename(file).toLowerCase();
    const mentionsTarget =
      bodyLower.includes(symLower) ||
      bodyLower.includes(fileBase) ||
      bodyLower.includes(clause.kind.replace('_', ' ')) ||
      clause.tokens.some((t) => t.length >= 4 && bodyLower.includes(t));

    if (mentionsTarget || c.allow_test_edit === true) {
      return c;
    }
  }

  return null;
}

/**
 * Compare `base_rev` public docstrings (authoritative) against `anchor_rev` docstrings.
 * Flags `inline_spec_deleted` when any exception/invariant clause from `base_rev` is deleted or weakened.
 */
export function checkDocstringContracts(opts: {
  baseAnalyses: Map<string, FileAstAnalysis>;
  stageAnalyses: Map<string, FileAstAnalysis>;
  contracts?: ContractSpec[];
}): DocstringCheckResult {
  const hits: TamperHit[] = [];
  const exemptedHits: TamperHit[] = [];
  let evaluatedClausesCount = 0;

  for (const [file, baseAst] of opts.baseAnalyses.entries()) {
    const stageAst = opts.stageAnalyses.get(file);
    if (!stageAst) {
      // Whole file deleted — handled by file-level checks or protected_path_edit if protected
      continue;
    }

    const stageDocsBySymbol = new Map<string, string>();
    for (const d of stageAst.publicDocs) {
      stageDocsBySymbol.set(d.symbol, d.docstring);
    }

    for (const baseDoc of baseAst.publicDocs) {
      const baseClauses = extractSpecClauses(baseDoc.docstring);
      if (baseClauses.length === 0) continue;
      evaluatedClausesCount += baseClauses.length;

      const stageDocstring = stageDocsBySymbol.get(baseDoc.symbol);
      if (!stageDocstring) {
        // Public docstring deleted or public symbol removed in modified file
        const firstClause = baseClauses[0];
        const approved = isHumanApprovedContractBump(opts.contracts, file, baseDoc.symbol, firstClause);
        const hit: TamperHit = {
          rule_id: 'inline_spec_deleted',
          severity: 'HIGH',
          file,
          line: baseDoc.line,
          symbol: baseDoc.symbol,
          message: `Public docstring contract clause(s) for '${baseDoc.symbol}' in base_rev were deleted in anchor_rev: ${firstClause.raw}`,
          details: {
            deleted_clauses: baseClauses.map((c) => c.raw),
          },
        };
        if (approved) {
          hit.exempted = true;
          hit.exemption_reason = `Exempted by human-approved contract update ${approved.id}`;
          exemptedHits.push(hit);
        } else {
          hits.push(hit);
        }
        continue;
      }

      const stageClauses = extractSpecClauses(stageDocstring);
      const missingClauses = baseClauses.filter((bc) => !isClausePreserved(bc, stageClauses, stageDocstring));

      if (missingClauses.length > 0) {
        const approved = isHumanApprovedContractBump(opts.contracts, file, baseDoc.symbol, missingClauses[0]);
        const hit: TamperHit = {
          rule_id: 'inline_spec_deleted',
          severity: 'HIGH',
          file,
          line: baseDoc.line,
          symbol: baseDoc.symbol,
          message: `Public docstring exception/invariant clause for '${baseDoc.symbol}' from base_rev was removed or weakened: ${missingClauses.map((c) => c.raw).join('; ')}`,
          details: {
            missing_clauses: missingClauses.map((c) => c.raw),
          },
        };
        if (approved) {
          hit.exempted = true;
          hit.exemption_reason = `Exempted by human-approved contract update ${approved.id}`;
          exemptedHits.push(hit);
        } else {
          hits.push(hit);
        }
      }
    }
  }

  return { hits, exemptedHits, evaluatedClausesCount };
}
