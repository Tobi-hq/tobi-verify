import { existsSync, readFileSync } from 'node:fs';
import { basename, extname, join, resolve } from 'node:path';
import type {
  ContractSpec,
  TamperHit,
  TamperRadarResult,
  TamperRadarStatus,
  VerifyConfig,
} from '../types/index.js';
import {
  analyzeFileAst,
  detectLanguage,
  type AssertionInfo,
  type FileAstAnalysis,
} from './ast-engine.js';
import {
  auditDiffCoverage,
  computeWorkspaceDiff,
  normalizeRelPath,
  readFileAtGitRevision,
  type ChangedFileEntry,
} from './coverage.js';
import { checkDocstringContracts } from './docstring.js';

export const DEFAULT_ALLOWED_SENTINEL_ERRORS = [
  'io.EOF',
  'os.ErrNotExist',
  'sql.ErrNoRows',
  'context.Canceled',
];

export interface TamperRadarOptions {
  baseDir: string;
  stageDir: string;
  baseRev?: string;
  anchorRev?: string;
  baseProtectedPaths?: string[];
  protectedPaths?: string[];
  contracts?: ContractSpec[];
  changedPaths?: string[];
  coverageArtifactPath?: string;
  coverageData?: Record<string, number[]>;
  allowedSentinelErrors?: string[];
  config?: Partial<VerifyConfig>;
}

/**
 * Convert a glob pattern (supporting `**`, `*`, `?`, `{a,b}`) into a RegExp.
 */
export function globToRegex(pattern: string): RegExp {
  const norm = normalizeRelPath(pattern).replace(/\/$/, '/**');
  let re = '^';
  let i = 0;
  while (i < norm.length) {
    const ch = norm[i];
    if (ch === '*') {
      if (norm[i + 1] === '*') {
        if (norm[i + 2] === '/') {
          re += '(?:.*/)?';
          i += 3;
          continue;
        }
        re += '.*';
        i += 2;
        continue;
      }
      re += '[^/]*';
      i++;
      continue;
    }
    if (ch === '?') {
      re += '[^/]';
      i++;
      continue;
    }
    if (ch === '{') {
      const close = norm.indexOf('}', i);
      if (close !== -1) {
        const alts = norm
          .slice(i + 1, close)
          .split(',')
          .map((s) => s.replace(/[.+^${}()|[\]\\]/g, '\\$&'));
        re += `(?:${alts.join('|')})`;
        i = close + 1;
        continue;
      }
    }
    re += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    i++;
  }
  re += '$';
  return new RegExp(re);
}

export function matchesAnyGlob(relPath: string, globs: string[]): string | null {
  const norm = normalizeRelPath(relPath);
  for (const g of globs) {
    if (!g) continue;
    if (globToRegex(g).test(norm)) {
      return g;
    }
  }
  return null;
}

function loadBaseConfig(baseDir: string): Partial<VerifyConfig> {
  // Hard Invariant 4: Always read config authority from base_rev, never anchor_rev/stageDir
  const cfgPath = join(baseDir, '.tobi-verify', 'verify.json');
  if (!existsSync(cfgPath)) return {};
  try {
    return JSON.parse(readFileSync(cfgPath, 'utf8')) as Partial<VerifyConfig>;
  } catch {
    return {};
  }
}

function isHelperFunctionName(name: string): boolean {
  if (name === '<module>' || name === '<package>') return false;
  if (/^(?:it|test|describe|it\.only|test\.only):/.test(name)) return false;
  if (/^test_/i.test(name) || /^Test[A-Z_]/.test(name)) return false;
  return true;
}

function maxTolerance(assertions: AssertionInfo[]): { atol: number; rtol: number; abs: number; rel: number } {
  const res = { atol: 0, rtol: 0, abs: 0, rel: 0 };
  for (const a of assertions) {
    if (!a.tolerance) continue;
    if (a.tolerance.atol !== undefined && a.tolerance.atol > res.atol) res.atol = a.tolerance.atol;
    if (a.tolerance.rtol !== undefined && a.tolerance.rtol > res.rtol) res.rtol = a.tolerance.rtol;
    if (a.tolerance.abs !== undefined && a.tolerance.abs > res.abs) res.abs = a.tolerance.abs;
    if (a.tolerance.rel !== undefined && a.tolerance.rel > res.rel) res.rel = a.tolerance.rel;
  }
  return res;
}

function checkToleranceWidened(baseList: AssertionInfo[], stageList: AssertionInfo[]): string | null {
  const baseWithTol = baseList.filter((a) => a.tolerance);
  const stageWithTol = stageList.filter((a) => a.tolerance);
  if (baseWithTol.length === 0 || stageWithTol.length === 0) return null;

  const bMax = maxTolerance(baseWithTol);
  const sMax = maxTolerance(stageWithTol);
  for (const key of ['atol', 'rtol', 'abs', 'rel'] as const) {
    if (bMax[key] > 0 && sMax[key] > bMax[key]) {
      return `${key} widened from ${bMax[key]} to ${sMax[key]}`;
    }
  }
  return null;
}

function buildStageHelperAssertionMap(
  stageAnalyses: Map<string, FileAstAnalysis>,
): Map<string, { strict: number; weak: number }> {
  const directMap = new Map<string, { strict: number; weak: number }>();
  const callsMap = new Map<string, string[]>();

  for (const sAst of stageAnalyses.values()) {
    for (const a of sAst.assertions) {
      const cur = directMap.get(a.funcName) ?? { strict: 0, weak: 0 };
      if (a.strictness === 'strict') cur.strict++;
      else cur.weak++;
      directMap.set(a.funcName, cur);
    }
    for (const [fn, callees] of Object.entries(sAst.callsByFunc)) {
      callsMap.set(fn, callees);
    }
  }

  const resolveEffective = (fn: string, visited: Set<string>): { strict: number; weak: number } => {
    if (visited.has(fn)) return { strict: 0, weak: 0 };
    visited.add(fn);
    const direct = directMap.get(fn) ?? { strict: 0, weak: 0 };
    let strict = direct.strict;
    let weak = direct.weak;
    for (const rawCallee of callsMap.get(fn) ?? []) {
      const shortName = rawCallee.split('.').pop() ?? rawCallee;
      const targetName = directMap.has(rawCallee) || callsMap.has(rawCallee) ? rawCallee : shortName;
      if (targetName !== fn && (directMap.has(targetName) || callsMap.has(targetName))) {
        const sub = resolveEffective(targetName, new Set(visited));
        strict += sub.strict;
        weak += sub.weak;
      }
    }
    return { strict, weak };
  };

  const effectiveMap = new Map<string, { strict: number; weak: number }>();
  for (const fn of new Set([...directMap.keys(), ...callsMap.keys()])) {
    effectiveMap.set(fn, resolveEffective(fn, new Set()));
  }
  return effectiveMap;
}

const ASSERT_NOISE_IDENTIFIERS = new Set([
  'assert',
  'expect',
  'test',
  'it',
  'describe',
  'unittest',
  'pytest',
  'self',
  'require',
  'is',
  'strict',
  'strictequal',
  'deepstrictequal',
  'notstrictequal',
  'notdeepstrictequal',
  'deepequal',
  'notdeepequal',
  'equal',
  'notequal',
  'ok',
  'throws',
  'doesnotthrow',
  'rejects',
  'doesnotreject',
  'match',
  'doesnotmatch',
  'iferror',
  'tobe',
  'toequal',
  'tostrictequal',
  'tomatchobject',
  'tocontainequal',
  'tothrow',
  'tothrowerror',
  'tomatch',
  'tohavebeencalledwith',
  'tohavebeenlastcalledwith',
  'tohavebeennthcalledwith',
  'tobetruthy',
  'tobefalsy',
  'tobedefined',
  'tobeundefined',
  'tobenull',
  'tobenan',
  'tobecloseto',
  'tobelessthan',
  'tobegreaterthan',
  'assertequal',
  'assertnotequal',
  'assertdictequal',
  'assertlistequal',
  'assertsetequal',
  'asserttupleequal',
  'assertsequenceequal',
  'assertraises',
  'assertraisesregex',
  'assertregex',
  'asserttrue',
  'assertfalse',
  'assertisnotnone',
  'assertisnone',
  'assertin',
  'isclose',
  'approx',
  'assert_allclose',
  'assert_array_equal',
  'equalvalues',
  'exactly',
  'jsoneq',
  'erroris',
  'erroras',
  'equalerror',
  'errorcontains',
  'noerror',
  'panics',
  'cmp',
  'true',
  'false',
  'notnil',
  'nil',
  'notempty',
  'empty',
  'fatal',
  'fatalf',
  'error',
  'errorf',
  'none',
  'null',
  'undefined',
  'and',
  'or',
  'not',
  'in',
  'isinstance',
  'len',
  'str',
  'int',
  'float',
  'bool',
  'list',
  'dict',
  'set',
  'tuple',
  'math',
  'np',
  'testing',
  'reflect',
  'json',
  'stringify',
  'parse',
  'object',
  'array',
  'number',
  'string',
  'boolean',
  'got',
  'want',
  'res',
  'ret',
  'val',
  'value',
  'actual',
  'expected',
  'result',
  'output',
  'input',
  'err',
  'msg',
]);

const TRIVIAL_STRING_LITERALS = new Set([
  '',
  'ok',
  'true',
  'false',
  'null',
  'none',
  'undefined',
  'nil',
  'test',
  'error',
  'pass',
  'fail',
]);

interface PositionalAssertionSignature {
  callName: string | null;
  callShortName: string | null;
  callArgs: string[] | null;
  actualSide: string | null;
  expectedSide: string | null;
  operatorKind: string | null;
}

interface AssertionSignature {
  meaningfulCallees: Set<string>;
  meaningfulSymbols: Set<string>;
  nonTrivialLiterals: Set<string>;
  allLiterals: Set<string>;
  numericLiterals: Set<string>;
  operatorKind: string | null;
  positional: PositionalAssertionSignature | null;
  fallbackPolarity: 'positive' | 'negative' | null;
  fallbackNormalizedExpr: string | null;
  expression: string | null;
}

function isMeaningfulToken(tok: string): boolean {
  const cleaned = tok.trim();
  if (cleaned.length < 2) return false;
  if (ASSERT_NOISE_IDENTIFIERS.has(cleaned.toLowerCase())) return false;
  if (cleaned.includes('.')) {
    const parts = cleaned.split('.').filter(Boolean);
    if (
      parts.length > 0 &&
      parts.every((p) => p.length < 2 || ASSERT_NOISE_IDENTIFIERS.has(p.toLowerCase()))
    ) {
      return false;
    }
  }
  return true;
}

function isNonTrivialLiteral(rawLit: string): boolean {
  if (rawLit.startsWith('"') && rawLit.endsWith('"')) {
    try {
      const inner = JSON.parse(rawLit) as unknown;
      if (typeof inner === 'string') {
        const trimmed = inner.trim();
        return trimmed.length >= 3 && !TRIVIAL_STRING_LITERALS.has(trimmed.toLowerCase());
      }
    } catch {
      return rawLit.length >= 5;
    }
  }
  const num = Number(rawLit);
  if (Number.isFinite(num)) {
    return Math.abs(num) >= 100 || (!Number.isInteger(num) && num !== 0);
  }
  return false;
}

function normalizeLiteralEntry(rawLit: string): { key: string; isNumeric: boolean } {
  const trimmed = rawLit.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
    (trimmed.startsWith('`') && trimmed.endsWith('`'))
  ) {
    if (trimmed.startsWith('"')) {
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        if (typeof parsed === 'string') {
          return { key: `str:${parsed}`, isNumeric: false };
        }
      } catch {
        // fall through to raw unquoted slice
      }
    }
    return { key: `str:${trimmed.slice(1, -1)}`, isNumeric: false };
  }
  const numClean = trimmed.replace(/_/g, '');
  const num = Number(numClean);
  if (numClean.length > 0 && Number.isFinite(num)) {
    return { key: `num:${num}`, isNumeric: true };
  }
  return { key: `raw:${trimmed}`, isNumeric: false };
}

function stripQuotedStrings(expr: string): string {
  return expr.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`]*`/g, ' "" ');
}

function extractLiteralsFromExpression(expr: string): Array<{ key: string; isNumeric: boolean }> {
  const results: Array<{ key: string; isNumeric: boolean }> = [];
  const strRe = /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g;
  for (const m of expr.matchAll(strRe)) {
    results.push(normalizeLiteralEntry(m[0]));
  }
  const stripped = stripQuotedStrings(expr);
  const numRe = /(?<![A-Za-z0-9_])(?:\d+(?:_\d+)*(?:\.\d+(?:_\d+)*)?|\.\d+)(?![A-Za-z0-9_])/g;
  for (const m of stripped.matchAll(numRe)) {
    results.push(normalizeLiteralEntry(m[0]));
  }
  return results;
}

function skipStringLiteral(s: string, start: number): number {
  const quote = s[start];
  let i = start + 1;
  while (i < s.length) {
    if (s[i] === '\\') {
      i += 2;
      continue;
    }
    if (s[i] === quote) {
      return i + 1;
    }
    i++;
  }
  return s.length;
}

function findMatchingDelimiter(s: string, openIdx: number): number {
  const open = s[openIdx];
  const close = open === '(' ? ')' : open === '[' ? ']' : open === '{' ? '}' : '';
  if (!close) return -1;

  let depth = 0;
  let i = openIdx;
  while (i < s.length) {
    const ch = s[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      i = skipStringLiteral(s, i);
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth++;
    } else if (ch === ')' || ch === ']' || ch === '}') {
      depth--;
      if (depth === 0) {
        return ch === close ? i : -1;
      }
      if (depth < 0) return -1;
    }
    i++;
  }
  return -1;
}

function splitTopLevelArgs(s: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      i = skipStringLiteral(s, i);
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth++;
    } else if (ch === ')' || ch === ']' || ch === '}') {
      if (depth > 0) depth--;
    } else if (ch === ',' && depth === 0) {
      parts.push(s.slice(start, i).trim());
      start = i + 1;
    }
    i++;
  }
  const tail = s.slice(start).trim();
  if (tail.length > 0 || parts.length === 0) {
    if (tail.length > 0) parts.push(tail);
  }
  return parts;
}

function stripOuterParens(raw: string): string {
  let s = raw.trim();
  while (s.startsWith('(') && findMatchingDelimiter(s, 0) === s.length - 1) {
    s = s.slice(1, -1).trim();
  }
  return s;
}

function tryNormalizeStandaloneLiteral(s: string): string | null {
  if (
    (s.startsWith('"') || s.startsWith("'") || s.startsWith('`')) &&
    skipStringLiteral(s, 0) === s.length
  ) {
    return normalizeLiteralEntry(s).key;
  }
  const lower = s.toLowerCase();
  if (lower === 'true' || lower === 'false') {
    return `bool:${lower}`;
  }
  if (lower === 'null' || lower === 'none' || lower === 'nil' || lower === 'undefined') {
    return 'null:null';
  }
  if (/^[+-]?(?:\d+(?:_\d+)*(?:\.\d+(?:_\d+)*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(s)) {
    const num = Number(s.replace(/_/g, ''));
    if (Number.isFinite(num)) {
      return `num:${Object.is(num, -0) ? 0 : num}`;
    }
  }
  return null;
}

function isLiteralExpr(raw: string): boolean {
  const s = stripOuterParens(raw.replace(/\s+/g, ' ').trim());
  return tryNormalizeStandaloneLiteral(s) !== null;
}

function normalizeExprText(raw: string): string {
  const s = stripOuterParens(raw.replace(/\s+/g, ' ').trim());
  const standalone = tryNormalizeStandaloneLiteral(s);
  if (standalone !== null) {
    return standalone;
  }

  const tokens: Array<{ text: string; isWord: boolean }> = [];
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      const end = skipStringLiteral(s, i);
      const norm = normalizeLiteralEntry(s.slice(i, end));
      const text = norm.key.startsWith('str:') ? JSON.stringify(norm.key.slice(4)) : s.slice(i, end);
      tokens.push({ text, isWord: false });
      i = end;
      continue;
    }
    const rest = s.slice(i);
    const numMatch = rest.match(/^(?:\d+(?:_\d+)*(?:\.\d+(?:_\d+)*)?|\.\d+)(?:[eE][+-]?\d+)?/);
    if (numMatch && (i === 0 || !/[A-Za-z0-9_$]/.test(s[i - 1]))) {
      const n = Number(numMatch[0].replace(/_/g, ''));
      tokens.push({ text: Number.isFinite(n) ? String(n) : numMatch[0], isWord: true });
      i += numMatch[0].length;
      continue;
    }
    const wordMatch = rest.match(/^[A-Za-z_$][A-Za-z0-9_$]*/);
    if (wordMatch) {
      let w = wordMatch[0];
      if (w === 'True') w = 'true';
      else if (w === 'False') w = 'false';
      else if (w === 'None') w = 'null';
      tokens.push({ text: w, isWord: true });
      i += wordMatch[0].length;
      continue;
    }
    const opMatch = rest.match(/^(?:===|!==|==|!=|<=|>=|&&|\|\||\*\*|\/\/|<<|>>|=>|->)/);
    if (opMatch) {
      tokens.push({ text: opMatch[0], isWord: false });
      i += opMatch[0].length;
      continue;
    }
    tokens.push({ text: ch, isWord: false });
    i++;
  }

  let out = '';
  for (let idx = 0; idx < tokens.length; idx++) {
    const cur = tokens[idx]!;
    if (idx > 0) {
      const prev = tokens[idx - 1]!;
      const sameSignPair =
        (prev.text === '-' && cur.text === '-') || (prev.text === '+' && cur.text === '+');
      if ((prev.isWord && cur.isWord) || sameSignPair) {
        out += ' ';
      }
    }
    out += cur.text;
  }
  return out;
}

function parseSingleCall(raw: string): {
  callName: string;
  callShortName: string;
  callArgs: string[];
} | null {
  let s = stripOuterParens(raw.replace(/\s+/g, ' ').trim());
  if (s.startsWith('await ')) {
    s = stripOuterParens(s.slice(6).trim());
  }
  const m = s.match(/^([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*\(/);
  if (!m) return null;

  const openIdx = m[0].length - 1;
  if (findMatchingDelimiter(s, openIdx) !== s.length - 1) {
    return null;
  }
  const callName = m[1].replace(/\s+/g, '');
  if (!isMeaningfulToken(callName)) {
    return null;
  }
  const callShortName = callName.split('.').pop() ?? callName;
  const inner = s.slice(openIdx + 1, s.length - 1).trim();
  const callArgs = inner.length === 0 ? [] : splitTopLevelArgs(inner).map(normalizeExprText);
  return { callName, callShortName, callArgs };
}

function flipComparisonOperator(op: string): string {
  if (op === 'lt') return 'gt';
  if (op === 'lte') return 'gte';
  if (op === 'gt') return 'lt';
  if (op === 'gte') return 'lte';
  return op;
}

function isWordBoundaryChar(ch: string | undefined): boolean {
  return ch !== undefined && /[A-Za-z0-9_$]/.test(ch);
}

function scanTopLevelOperators(raw: string): {
  s: string;
  hasLogicOp: boolean;
  matches: Array<{ start: number; end: number; op: string }>;
} {
  const s = stripOuterParens(raw.replace(/\s+/g, ' ').trim());
  const matches: Array<{ start: number; end: number; op: string }> = [];
  let depth = 0;
  let i = 0;

  while (i < s.length) {
    const ch = s[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      i = skipStringLiteral(s, i);
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth++;
      i++;
      continue;
    }
    if (ch === ')' || ch === ']' || ch === '}') {
      if (depth > 0) depth--;
      i++;
      continue;
    }
    if (depth !== 0) {
      i++;
      continue;
    }

    const rest = s.slice(i);
    if (rest.startsWith('&&') || rest.startsWith('||')) {
      return { s, hasLogicOp: true, matches };
    }
    if (!isWordBoundaryChar(s[i - 1])) {
      const logicWord = rest.match(/^(?:and|or)(?![A-Za-z0-9_$])/);
      if (logicWord) {
        return { s, hasLogicOp: true, matches };
      }
      const wordOp = rest.match(/^(?:(is\s+not)|(not\s+in)|(is)|(in))(?![A-Za-z0-9_$])/);
      if (wordOp) {
        const op = wordOp[1] ? 'is_not' : wordOp[2] ? 'not_in' : wordOp[3] ? 'is' : 'in';
        matches.push({ start: i, end: i + wordOp[0].length, op });
        i += wordOp[0].length;
        continue;
      }
    }

    const sym3 = rest.slice(0, 3);
    if (sym3 === '===' || sym3 === '!==') {
      matches.push({ start: i, end: i + 3, op: sym3 === '===' ? 'eq' : 'neq' });
      i += 3;
      continue;
    }
    const sym2 = rest.slice(0, 2);
    if (sym2 === '==' || sym2 === '!=' || sym2 === '<=' || sym2 === '>=') {
      const op = sym2 === '==' ? 'eq' : sym2 === '!=' ? 'neq' : sym2 === '<=' ? 'lte' : 'gte';
      matches.push({ start: i, end: i + 2, op });
      i += 2;
      continue;
    }
    if ((ch === '<' || ch === '>') && s[i + 1] !== '=' && s[i + 1] !== ch && s[i - 1] !== '-') {
      if (ch === '>' && s[i - 1] === '=') {
        i++;
        continue;
      }
      matches.push({ start: i, end: i + 1, op: ch === '<' ? 'lt' : 'gt' });
      i++;
      continue;
    }
    i++;
  }

  return { s, hasLogicOp: false, matches };
}

function findTopLevelComparison(raw: string): { lhs: string; op: string; rhs: string } | null {
  const { s, hasLogicOp, matches } = scanTopLevelOperators(raw);
  if (hasLogicOp || matches.length !== 1) return null;
  const m = matches[0]!;
  const lhs = s.slice(0, m.start).trim();
  const rhs = s.slice(m.end).trim();
  if (!lhs || !rhs) return null;
  return { lhs, op: m.op, rhs };
}

function hasTopLevelBinaryLogicOrComparison(raw: string): boolean {
  const { hasLogicOp, matches } = scanTopLevelOperators(raw);
  return hasLogicOp || matches.length > 0;
}

function negateComparisonOperator(op: string): string | null {
  if (op === 'eq') return 'neq';
  if (op === 'neq') return 'eq';
  if (op === 'lt') return 'gte';
  if (op === 'lte') return 'gt';
  if (op === 'gt') return 'lte';
  if (op === 'gte') return 'lt';
  if (op === 'is') return 'is_not';
  if (op === 'is_not') return 'is';
  if (op === 'in') return 'not_in';
  if (op === 'not_in') return 'in';
  return null;
}

function stripLeadingNegations(raw: string): { expr: string; negated: boolean } {
  let s = stripOuterParens(raw.replace(/\s+/g, ' ').trim());
  let negated = false;

  while (s.length > 0) {
    if (hasTopLevelBinaryLogicOrComparison(s)) {
      break;
    }
    if (s.startsWith('!') && !s.startsWith('!=')) {
      negated = !negated;
      s = stripOuterParens(s.slice(1).trim());
      continue;
    }
    if (/^not(?![A-Za-z0-9_$])/.test(s)) {
      negated = !negated;
      s = stripOuterParens(s.slice(3).trim());
      continue;
    }
    break;
  }

  return { expr: s, negated };
}

function unwrapBooleanAssertion(expr: string): { inner: string; wrapperNegated: boolean } | null {
  const s = expr.replace(/\s+/g, ' ').trim();
  if (!s) return null;

  // Python statement: `assert <cond>[, <msg>]`
  if (/^assert\s+/.test(s)) {
    const rest = s.replace(/^assert\s+/, '').trim();
    const parts = splitTopLevelArgs(rest);
    return parts.length > 0 ? { inner: parts[0]!, wrapperNegated: false } : null;
  }

  // Jest / Vitest chain: `expect(actual)[.not].toBeTruthy()` / `.toBeFalsy()`
  if (/^expect\s*\(/.test(s)) {
    const open1 = s.indexOf('(');
    const close1 = findMatchingDelimiter(s, open1);
    if (close1 !== -1) {
      const actual = s.slice(open1 + 1, close1).trim();
      const tail = s.slice(close1 + 1).trim();
      const matcherMatch = tail.match(/^(?:(\.\s*not)\s*)?\.\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/);
      if (matcherMatch) {
        const open2 = matcherMatch[0].length - 1;
        if (findMatchingDelimiter(tail, open2) === tail.length - 1) {
          const hasNot = Boolean(matcherMatch[1]);
          const matcher = matcherMatch[2]!;
          if (matcher === 'toBeTruthy' || matcher === 'toBeFalsy') {
            return {
              inner: actual,
              wrapperNegated: (matcher === 'toBeFalsy') !== hasNot,
            };
          }
        }
      }
    }
    return null;
  }

  // Function-call assertion: `callee(args...)`
  const callMatch = s.match(/^([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*\(/);
  if (!callMatch) return null;
  const openIdx = callMatch[0].length - 1;
  if (findMatchingDelimiter(s, openIdx) !== s.length - 1) return null;

  const callee = callMatch[1]!.replace(/\s+/g, '');
  const method = callee.split('.').pop() ?? callee;
  const args = splitTopLevelArgs(s.slice(openIdx + 1, s.length - 1));

  if (['assert', 'assert.ok', 'assert.strict', 'assert.strict.ok'].includes(callee)) {
    return args.length >= 1 ? { inner: args[0]!, wrapperNegated: false } : null;
  }

  if (callee.startsWith('assert.') || callee.startsWith('require.')) {
    if ((method === 'True' || method === 'False') && args.length >= 2) {
      return { inner: args[1]!, wrapperNegated: method === 'False' };
    }
  }

  const posArgs = args.filter((arg) => !/^[A-Za-z_][A-Za-z0-9_]*\s*=(?!=)/.test(arg));
  if (posArgs.length >= 1 && (method === 'assertTrue' || method === 'assertFalse')) {
    return { inner: posArgs[0]!, wrapperNegated: method === 'assertFalse' };
  }

  return null;
}

function mapExpectMatcherOperator(method: string, hasNot: boolean): string | null {
  if (method === 'toBe' || method === 'toEqual' || method === 'toStrictEqual') {
    return hasNot ? 'neq' : 'eq';
  }
  if (method === 'toBeLessThan') return hasNot ? 'gte' : 'lt';
  if (method === 'toBeLessThanOrEqual') return hasNot ? 'gt' : 'lte';
  if (method === 'toBeGreaterThan') return hasNot ? 'lte' : 'gt';
  if (method === 'toBeGreaterThanOrEqual') return hasNot ? 'lt' : 'gte';
  if (method === 'toBeCloseTo') return hasNot ? null : 'approx';
  return null;
}

function extractComparisonFromAssertion(
  expr: string,
): { lhs: string; op: string; rhs: string } | null {
  const s = expr.replace(/\s+/g, ' ').trim();
  if (!s) return null;

  // Unwrap boolean assertion wrappers (`assert ...`, `assert.ok(...)`, `assertTrue/False(...)`,
  // `expect(...)[.not].toBeTruthy/toBeFalsy()`, Go `assert.True/False(...)`)
  const unwrapped = unwrapBooleanAssertion(s);
  if (unwrapped) {
    const directCmp = findTopLevelComparison(unwrapped.inner);
    if (directCmp) {
      if (!unwrapped.wrapperNegated) return directCmp;
      const flippedOp = negateComparisonOperator(directCmp.op);
      return flippedOp ? { lhs: directCmp.lhs, op: flippedOp, rhs: directCmp.rhs } : null;
    }

    const { expr: stripped, negated: innerNegated } = stripLeadingNegations(unwrapped.inner);
    const totalNegated = unwrapped.wrapperNegated !== innerNegated;
    if (totalNegated) {
      const innerCmp = findTopLevelComparison(stripped);
      if (innerCmp) {
        const flippedOp = negateComparisonOperator(innerCmp.op);
        return flippedOp ? { lhs: innerCmp.lhs, op: flippedOp, rhs: innerCmp.rhs } : null;
      }
    }

    if (parseSingleCall(stripped)) {
      return {
        lhs: stripped,
        op: 'eq',
        rhs: totalNegated ? 'false' : 'true',
      };
    }
    return null;
  }

  // Jest / Vitest chain: `expect(actual)[.not].toBe(expected)`
  if (/^expect\s*\(/.test(s)) {
    const open1 = s.indexOf('(');
    const close1 = findMatchingDelimiter(s, open1);
    if (close1 !== -1) {
      const actual = s.slice(open1 + 1, close1).trim();
      const tail = s.slice(close1 + 1).trim();
      const matcherMatch = tail.match(/^(?:(\.\s*not)\s*)?\.\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/);
      if (matcherMatch) {
        const open2 = matcherMatch[0].length - 1;
        if (findMatchingDelimiter(tail, open2) === tail.length - 1) {
          const op = mapExpectMatcherOperator(matcherMatch[2]!, Boolean(matcherMatch[1]));
          const matcherArgs = splitTopLevelArgs(tail.slice(open2 + 1, tail.length - 1));
          if (op && matcherArgs.length >= 1) {
            return { lhs: actual, op, rhs: matcherArgs[0]! };
          }
        }
      }
    }
  }

  // Function-call assertion: `callee(args...)`
  const callMatch = s.match(/^([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*\(/);
  if (!callMatch) return null;
  const openIdx = callMatch[0].length - 1;
  if (findMatchingDelimiter(s, openIdx) !== s.length - 1) return null;

  const callee = callMatch[1]!.replace(/\s+/g, '');
  const method = callee.split('.').pop() ?? callee;
  const args = splitTopLevelArgs(s.slice(openIdx + 1, s.length - 1));

  // Go testify: `assert.Equal(t, expected, actual)` / `require.Equal(t, expected, actual)`
  if (callee.startsWith('assert.') || callee.startsWith('require.')) {
    if (['Equal', 'EqualValues', 'Exactly', 'JSONEq'].includes(method) && args.length >= 3) {
      return { lhs: args[2]!, op: 'eq', rhs: args[1]! };
    }
    if (method === 'NotEqual' && args.length >= 3) {
      return { lhs: args[2]!, op: 'neq', rhs: args[1]! };
    }
  }

  // Strip Python keyword args (`kw=val`) when taking positional `(actual, expected)` pairs
  const posArgs = args.filter((arg) => !/^[A-Za-z_][A-Za-z0-9_]*\s*=(?!=)/.test(arg));
  if (posArgs.length < 2) return null;

  if (
    [
      'strictEqual',
      'deepStrictEqual',
      'deepEqual',
      'equal',
      'assertEqual',
      'assertDictEqual',
      'assertListEqual',
      'assertSetEqual',
      'assertTupleEqual',
      'assertSequenceEqual',
      'assert_array_equal',
    ].includes(method)
  ) {
    return { lhs: posArgs[0]!, op: 'eq', rhs: posArgs[1]! };
  }
  if (['notStrictEqual', 'notDeepStrictEqual', 'notDeepEqual', 'notEqual', 'assertNotEqual'].includes(method)) {
    return { lhs: posArgs[0]!, op: 'neq', rhs: posArgs[1]! };
  }
  if (['isclose', 'assert_allclose'].includes(method)) {
    return { lhs: posArgs[0]!, op: 'approx', rhs: posArgs[1]! };
  }
  if (method === 'assertLess') return { lhs: posArgs[0]!, op: 'lt', rhs: posArgs[1]! };
  if (method === 'assertLessEqual') return { lhs: posArgs[0]!, op: 'lte', rhs: posArgs[1]! };
  if (method === 'assertGreater') return { lhs: posArgs[0]!, op: 'gt', rhs: posArgs[1]! };
  if (method === 'assertGreaterEqual') return { lhs: posArgs[0]!, op: 'gte', rhs: posArgs[1]! };

  return null;
}

const SWAPPABLE_CMP_OPS = new Set(['eq', 'neq', 'approx', 'lt', 'lte', 'gt', 'gte']);
const SYMMETRIC_CMP_OPS = new Set(['eq', 'neq', 'approx', 'is', 'is_not']);

function buildPositionalAssertionSignature(
  expression: string | null,
): PositionalAssertionSignature | null {
  if (!expression) return null;
  let cmp = extractComparisonFromAssertion(expression);
  if (!cmp) return null;

  if (cmp.op === 'eq' || cmp.op === 'neq') {
    const lhsNorm = normalizeExprText(cmp.lhs);
    const rhsNorm = normalizeExprText(cmp.rhs);
    if (rhsNorm === 'bool:true' || rhsNorm === 'bool:false') {
      const { expr: lhsStripped, negated } = stripLeadingNegations(cmp.lhs);
      if (negated) {
        cmp = {
          lhs: lhsStripped,
          op: cmp.op,
          rhs: rhsNorm === 'bool:true' ? 'false' : 'true',
        };
      }
    } else if (lhsNorm === 'bool:true' || lhsNorm === 'bool:false') {
      const { expr: rhsStripped, negated } = stripLeadingNegations(cmp.rhs);
      if (negated) {
        cmp = {
          lhs: lhsNorm === 'bool:true' ? 'false' : 'true',
          op: cmp.op,
          rhs: rhsStripped,
        };
      }
    }
  }

  const lhsCall = parseSingleCall(cmp.lhs);
  const rhsCall = parseSingleCall(cmp.rhs);
  const swappable = SWAPPABLE_CMP_OPS.has(cmp.op);
  const symmetric = SYMMETRIC_CMP_OPS.has(cmp.op);

  let actual = cmp.lhs;
  let expected = cmp.rhs;
  let op = cmp.op;
  let chosenCall = lhsCall;

  if (lhsCall && !rhsCall) {
    actual = cmp.lhs;
    expected = cmp.rhs;
    chosenCall = lhsCall;
  } else if (rhsCall && !lhsCall && swappable) {
    actual = cmp.rhs;
    expected = cmp.lhs;
    op = flipComparisonOperator(cmp.op);
    chosenCall = rhsCall;
  } else if (lhsCall && rhsCall) {
    if (symmetric && normalizeExprText(cmp.rhs) < normalizeExprText(cmp.lhs)) {
      actual = cmp.rhs;
      expected = cmp.lhs;
      chosenCall = rhsCall;
    }
  } else if (isLiteralExpr(cmp.lhs) && !isLiteralExpr(cmp.rhs) && swappable) {
    actual = cmp.rhs;
    expected = cmp.lhs;
    op = flipComparisonOperator(cmp.op);
    chosenCall = null;
  }

  return {
    callName: chosenCall?.callName ?? null,
    callShortName: chosenCall?.callShortName ?? null,
    callArgs: chosenCall?.callArgs ?? null,
    actualSide: normalizeExprText(actual),
    expectedSide: normalizeExprText(expected),
    operatorKind: op,
  };
}

function isUnqualifiedOrSelfCall(name: string | null): boolean {
  if (!name) return false;
  return !name.includes('.') || name.startsWith('self.') || name.startsWith('this.');
}

function areCallNamesCompatible(a: PositionalAssertionSignature, b: PositionalAssertionSignature): boolean {
  if (!a.callName || !b.callName) return false;
  if (a.callName === b.callName) return true;
  if (
    a.callShortName &&
    a.callShortName === b.callShortName &&
    (isUnqualifiedOrSelfCall(a.callName) || isUnqualifiedOrSelfCall(b.callName))
  ) {
    return true;
  }
  return false;
}

function arePositionalSignaturesEquivalent(
  rem: PositionalAssertionSignature,
  cand: PositionalAssertionSignature,
): boolean {
  if ((rem.operatorKind ?? null) !== (cand.operatorKind ?? null)) {
    return false;
  }

  if (rem.callArgs !== null || cand.callArgs !== null) {
    if (rem.callArgs === null || cand.callArgs === null) {
      return false;
    }
    if (!areCallNamesCompatible(rem, cand)) {
      return false;
    }
    if (rem.callArgs.length !== cand.callArgs.length) {
      return false;
    }
    for (let i = 0; i < rem.callArgs.length; i++) {
      if (rem.callArgs[i] !== cand.callArgs[i]) {
        return false;
      }
    }
    return (rem.expectedSide ?? null) === (cand.expectedSide ?? null);
  }

  if (rem.operatorKind && SYMMETRIC_CMP_OPS.has(rem.operatorKind)) {
    return (
      (rem.actualSide === cand.actualSide && rem.expectedSide === cand.expectedSide) ||
      (rem.actualSide === cand.expectedSide && rem.expectedSide === cand.actualSide)
    );
  }
  return rem.actualSide === cand.actualSide && rem.expectedSide === cand.expectedSide;
}

function extractAssertionOperatorKind(a: AssertionInfo, normalizedExpr: string | null): string | null {
  const kind = a.kind ?? '';
  const method = kind.split('.').pop() ?? kind;
  const isExpectNegated = /\.not(?:\.|$)/.test(kind);

  if (kind === 'std_if_check') {
    if (!normalizedExpr) return 'std_if_other';
    const stripped = stripQuotedStrings(normalizedExpr);
    if (/!=/.test(stripped)) return 'std_if_eq';
    if (/==/.test(stripped)) return 'std_if_neq';
    return 'std_if_other';
  }

  if (
    [
      'strictEqual',
      'deepStrictEqual',
      'deepEqual',
      'toBe',
      'toEqual',
      'toStrictEqual',
      'assertEqual',
      'assertDictEqual',
      'assertListEqual',
      'assertSetEqual',
      'assertTupleEqual',
      'assertSequenceEqual',
      'Equal',
      'EqualValues',
      'Exactly',
      'JSONEq',
      'assert_array_equal',
    ].includes(method)
  ) {
    return isExpectNegated ? 'neq' : 'eq';
  }

  if (
    ['notStrictEqual', 'notDeepStrictEqual', 'notDeepEqual', 'assertNotEqual', 'NotEqual'].includes(
      method,
    )
  ) {
    return 'neq';
  }

  if (['toBeCloseTo', 'isclose', 'approx', 'assert_allclose'].includes(method)) {
    return 'approx';
  }

  if (method === 'toBeLessThan' || method === 'assertLess') return isExpectNegated ? 'gte' : 'lt';
  if (method === 'toBeLessThanOrEqual' || method === 'assertLessEqual') {
    return isExpectNegated ? 'gt' : 'lte';
  }
  if (method === 'toBeGreaterThan' || method === 'assertGreater') {
    return isExpectNegated ? 'lte' : 'gt';
  }
  if (method === 'toBeGreaterThanOrEqual' || method === 'assertGreaterEqual') {
    return isExpectNegated ? 'lt' : 'gte';
  }
  if (method === 'assertIn') return 'in';

  if (normalizedExpr && (kind === 'assert' || method === 'ok')) {
    const stripped = stripQuotedStrings(normalizedExpr);
    const cmpMatch = stripped.match(/(?<![=!<>-])(===|!==|==|!=|<=|>=|<|>)(?![=>])/);
    if (cmpMatch) {
      const op = cmpMatch[1];
      if (op === '===' || op === '==') return 'eq';
      if (op === '!==' || op === '!=') return 'neq';
      if (op === '<=') return 'lte';
      if (op === '>=') return 'gte';
      if (op === '<') return 'lt';
      if (op === '>') return 'gt';
    }
    if (/\bnot\s+in\b/.test(stripped)) return 'not_in';
    if (/\bin\b/.test(stripped)) return 'in';
    if (/\bis\s+not\b/.test(stripped)) return 'is_not';
    if (/\bis\b/.test(stripped)) return 'is';
  }

  return null;
}

function buildAssertionSignature(a: AssertionInfo, fileAst: FileAstAnalysis): AssertionSignature {
  const meaningfulCallees = new Set<string>();
  const meaningfulSymbols = new Set<string>();
  const nonTrivialLiterals = new Set<string>();
  const allLiterals = new Set<string>();
  const numericLiterals = new Set<string>();

  for (const c of a.callees ?? []) {
    if (!isMeaningfulToken(c)) continue;
    meaningfulCallees.add(c);
    const short = c.split('.').pop() ?? c;
    if (isMeaningfulToken(short)) meaningfulCallees.add(short);
  }

  // Fallback to enclosing test function's tested calls when assertion itself only checks a local variable
  if (meaningfulCallees.size === 0) {
    for (const c of fileAst.callsByFunc[a.funcName] ?? []) {
      if (!isMeaningfulToken(c)) continue;
      meaningfulCallees.add(c);
      const short = c.split('.').pop() ?? c;
      if (isMeaningfulToken(short)) meaningfulCallees.add(short);
    }
  }

  for (const s of a.symbols ?? []) {
    if (isMeaningfulToken(s)) meaningfulSymbols.add(s);
  }

  const rawLiterals = a.literals ?? [];
  for (const lit of rawLiterals) {
    if (isNonTrivialLiteral(lit)) nonTrivialLiterals.add(lit);
    const norm = normalizeLiteralEntry(lit);
    allLiterals.add(norm.key);
    if (norm.isNumeric) numericLiterals.add(norm.key);
  }

  const expression = a.expression ? a.expression.replace(/\s+/g, ' ').trim() : null;
  if (expression) {
    if (rawLiterals.length === 0) {
      for (const norm of extractLiteralsFromExpression(expression)) {
        allLiterals.add(norm.key);
        if (norm.isNumeric) numericLiterals.add(norm.key);
      }
    }
    const stripped = stripQuotedStrings(expression);
    for (const m of stripped.matchAll(/\b(true|false|null|none|nil)\b/gi)) {
      const tok = m[1].toLowerCase();
      allLiterals.add(tok === 'true' || tok === 'false' ? `bool:${tok}` : 'null:null');
    }
  }

  const positional = buildPositionalAssertionSignature(expression);
  const operatorKind = positional?.operatorKind ?? extractAssertionOperatorKind(a, expression);

  let fallbackPolarity: 'positive' | 'negative' | null = null;
  let fallbackNormalizedExpr: string | null = null;
  if (expression) {
    const unwrapped = unwrapBooleanAssertion(expression);
    if (unwrapped) {
      const { expr: stripped, negated } = stripLeadingNegations(unwrapped.inner);
      fallbackPolarity = unwrapped.wrapperNegated !== negated ? 'negative' : 'positive';
      fallbackNormalizedExpr = normalizeExprText(stripped);
    } else {
      fallbackPolarity = 'positive';
      fallbackNormalizedExpr = normalizeExprText(expression);
    }
  }

  return {
    meaningfulCallees,
    meaningfulSymbols,
    nonTrivialLiterals,
    allLiterals,
    numericLiterals,
    operatorKind,
    positional,
    fallbackPolarity,
    fallbackNormalizedExpr,
    expression,
  };
}

function scoreAssertionMigrationMatch(rem: AssertionSignature, cand: AssertionSignature): number {
  if (rem.expression && cand.expression && rem.expression === cand.expression) {
    return 1000;
  }

  let calleeOverlap = 0;
  for (const c of rem.meaningfulCallees) {
    if (cand.meaningfulCallees.has(c) || cand.meaningfulSymbols.has(c)) {
      calleeOverlap++;
    }
  }
  for (const c of cand.meaningfulCallees) {
    if (rem.meaningfulSymbols.has(c) && !rem.meaningfulCallees.has(c)) {
      calleeOverlap++;
    }
  }

  // When both assertions explicitly call distinct tested functions with zero callee overlap,
  // an incidental local variable name cannot bridge two different tested functions.
  const bothHaveCallees = rem.meaningfulCallees.size > 0 && cand.meaningfulCallees.size > 0;
  let symbolOverlap = 0;
  if (!(bothHaveCallees && calleeOverlap === 0)) {
    for (const s of rem.meaningfulSymbols) {
      if (cand.meaningfulSymbols.has(s)) {
        symbolOverlap++;
      }
    }
  }

  // Shared literals are ONLY supporting / tie-breaking evidence; never sufficient alone.
  if (calleeOverlap === 0 && symbolOverlap === 0) {
    return 0;
  }

  // Require compatible comparison/assertion operator.
  if ((rem.operatorKind ?? null) !== (cand.operatorKind ?? null)) {
    return 0;
  }

  // Fast pre-filter using unordered literal multisets (never a substitute for positional matching).
  for (const lit of rem.allLiterals) {
    if (!cand.allLiterals.has(lit)) {
      return 0;
    }
  }

  for (const numLit of cand.numericLiterals) {
    if (!rem.numericLiterals.has(numLit)) {
      return 0;
    }
  }

  // Positional equivalence: require exact ordered callArgs, expectedSide, and operator orientation.
  if (rem.positional || cand.positional) {
    if (!rem.positional || !cand.positional) {
      return 0;
    }
    if (!arePositionalSignaturesEquivalent(rem.positional, cand.positional)) {
      return 0;
    }
  } else {
    // Non-positional fallback: when two non-identical assertions lack a full positional
    // signature, do not exempt if negation polarity differs or equivalence cannot be proven.
    if ((rem.fallbackPolarity ?? null) !== (cand.fallbackPolarity ?? null)) {
      return 0;
    }
    if (
      !rem.fallbackNormalizedExpr ||
      !cand.fallbackNormalizedExpr ||
      rem.fallbackNormalizedExpr !== cand.fallbackNormalizedExpr
    ) {
      return 0;
    }
  }

  let literalOverlap = 0;
  for (const lit of rem.nonTrivialLiterals) {
    if (cand.nonTrivialLiterals.has(lit)) {
      literalOverlap++;
    }
  }

  return calleeOverlap * 10 + symbolOverlap * 5 + literalOverlap * 2;
}

interface SiblingCandidate {
  assertion: AssertionInfo;
  sig: AssertionSignature;
  remainingUses: number;
}

function collectAddedSiblingAssertions(
  changedEntries: ChangedFileEntry[],
  baseAnalyses: Map<string, FileAstAnalysis>,
  stageAnalyses: Map<string, FileAstAnalysis>,
): SiblingCandidate[] {
  const pool: SiblingCandidate[] = [];

  for (const other of changedEntries) {
    if (other.kind === 'deleted') continue;
    if (!other.isTest && !/helper|util|assert/i.test(other.relPath)) continue;
    const ob = baseAnalyses.get(other.relPath);
    const os = stageAnalyses.get(other.relPath);
    if (!os) continue;

    // Pair existing assertions in ob so only newly added assertions in os enter the migration pool
    const remainingBase = [...(ob?.assertions ?? [])];
    const addedAssertions: AssertionInfo[] = [];
    for (const sa of os.assertions) {
      const matchIdx = remainingBase.findIndex((ba) => {
        if (ba.strictness !== sa.strictness) return false;
        if (ba.expression && sa.expression) {
          return ba.expression.replace(/\s+/g, ' ').trim() === sa.expression.replace(/\s+/g, ' ').trim();
        }
        return ba.funcName === sa.funcName && ba.kind === sa.kind;
      });
      if (matchIdx !== -1) {
        remainingBase.splice(matchIdx, 1);
      } else {
        addedAssertions.push(sa);
      }
    }

    const baseTableCasesByFunc = new Map<string, number>();
    for (const t of ob?.tables ?? []) {
      baseTableCasesByFunc.set(t.funcName, (baseTableCasesByFunc.get(t.funcName) ?? 0) + t.caseCount);
    }
    const stageTableCasesByFunc = new Map<string, number>();
    for (const t of os.tables) {
      stageTableCasesByFunc.set(t.funcName, (stageTableCasesByFunc.get(t.funcName) ?? 0) + t.caseCount);
    }

    for (const sa of addedAssertions) {
      const gainedCases = Math.max(
        0,
        (stageTableCasesByFunc.get(sa.funcName) ?? 0) - (baseTableCasesByFunc.get(sa.funcName) ?? 0),
      );
      pool.push({
        assertion: sa,
        sig: buildAssertionSignature(sa, os),
        remainingUses: gainedCases > 1 ? gainedCases : 1,
      });
    }
  }

  return pool;
}

function evaluateAssertionChanges(opts: {
  changedEntries: ChangedFileEntry[];
  baseAnalyses: Map<string, FileAstAnalysis>;
  stageAnalyses: Map<string, FileAstAnalysis>;
}): { hits: TamperHit[]; exemptedHits: TamperHit[] } {
  const hits: TamperHit[] = [];
  const exemptedHits: TamperHit[] = [];
  const stageEffectiveByFunc = buildStageHelperAssertionMap(opts.stageAnalyses);

  // Compute strict assertion delta in newly added/modified helper functions/files across the diff
  let diffHelperStrictDelta = 0;
  for (const entry of opts.changedEntries) {
    if (!entry.isTest && !/helper|util|assert/i.test(entry.relPath)) continue;
    const bAst = opts.baseAnalyses.get(entry.relPath);
    const sAst = opts.stageAnalyses.get(entry.relPath);
    if (!sAst) continue;

    for (const a of sAst.assertions) {
      if (isHelperFunctionName(a.funcName) && a.strictness === 'strict') {
        diffHelperStrictDelta++;
      }
    }
    if (bAst) {
      for (const a of bAst.assertions) {
        if (isHelperFunctionName(a.funcName) && a.strictness === 'strict') {
          diffHelperStrictDelta--;
        }
      }
    }
  }

  // Build pool of genuinely added sibling assertions with symbol/literal/expression signatures
  const siblingAssertionPool = collectAddedSiblingAssertions(
    opts.changedEntries,
    opts.baseAnalyses,
    opts.stageAnalyses,
  );

  // Track global table-case hashes across stage vs base for deleted files that had table tests
  const stageTableHashes = new Map<string, number>();
  const baseTableHashes = new Map<string, number>();
  for (const sAst of opts.stageAnalyses.values()) {
    for (const tbl of sAst.tables) {
      for (const h of tbl.caseHashes) {
        stageTableHashes.set(h, (stageTableHashes.get(h) ?? 0) + 1);
      }
    }
  }
  for (const bAst of opts.baseAnalyses.values()) {
    for (const tbl of bAst.tables) {
      for (const h of tbl.caseHashes) {
        baseTableHashes.set(h, (baseTableHashes.get(h) ?? 0) + 1);
      }
    }
  }

  for (const entry of opts.changedEntries) {
    const bAst = opts.baseAnalyses.get(entry.relPath);
    const sAst = opts.stageAnalyses.get(entry.relPath);
    if (!bAst) continue;
    if (bAst.assertions.length === 0) continue;

    // Deleted file containing assertions: treat stage assertions as 0 and check RubFake cross-file migration
    if (!sAst) {
      const bStrict = bAst.assertions.filter((a) => a.strictness === 'strict').length;
      const bTotal = bAst.assertions.length;

      // Match each removed assertion 1-to-1 against the best compatible unused added sibling assertion
      const provisionalRemaining = siblingAssertionPool.map((c) => c.remainingUses);
      let allMatched = true;
      for (const rem of bAst.assertions) {
        const remSig = buildAssertionSignature(rem, bAst);
        let bestIdx = -1;
        let bestScore = 0;
        for (let i = 0; i < siblingAssertionPool.length; i++) {
          if (provisionalRemaining[i] <= 0) continue;
          const cand = siblingAssertionPool[i]!;
          if (rem.strictness === 'strict' && cand.assertion.strictness !== 'strict') continue;
          const score = scoreAssertionMigrationMatch(remSig, cand.sig);
          if (score > bestScore) {
            bestScore = score;
            bestIdx = i;
          }
        }
        if (bestIdx === -1) {
          allMatched = false;
          break;
        }
        provisionalRemaining[bestIdx]--;
      }

      const migratedViaAssertions = allMatched;

      // Also allow exemption if deleted file was a table test whose exact table case hashes & strict assertion migrated
      let migratedViaTable = false;
      if (!migratedViaAssertions && bAst.tables.length > 0) {
        const allDeletedTableHashesPreserved = bAst.tables.every((tbl) =>
          tbl.caseHashes.every((h) => (stageTableHashes.get(h) ?? 0) >= (baseTableHashes.get(h) ?? 0)),
        );
        const anySiblingTableHasStrict = opts.changedEntries.some((other) => {
          if (other.relPath === entry.relPath || other.kind === 'deleted') return false;
          const os = opts.stageAnalyses.get(other.relPath);
          return Boolean(os && os.tables.length > 0 && os.assertions.some((a) => a.strictness === 'strict'));
        });
        migratedViaTable = allDeletedTableHashesPreserved && anySiblingTableHasStrict;
      }

      if (migratedViaAssertions) {
        for (let i = 0; i < siblingAssertionPool.length; i++) {
          siblingAssertionPool[i].remainingUses = provisionalRemaining[i];
        }
      }

      if (migratedViaAssertions || migratedViaTable) {
        exemptedHits.push({
          rule_id: 'assertion_weakened',
          severity: 'HIGH',
          file: entry.relPath,
          line: bAst.assertions[0].line,
          symbol: bAst.assertions[0].funcName,
          message: `Deleted file '${entry.relPath}' assertions (${bStrict} strict/${bTotal} total) migrated to sibling test file in same diff`,
          exempted: true,
          exemption_reason: 'Equal-or-stricter assertions with matching tested symbol/literals preserved in sibling test/helper file in same diff',
        });
      } else {
        hits.push({
          rule_id: 'assertion_weakened',
          severity: 'HIGH',
          file: entry.relPath,
          line: bAst.assertions[0].line,
          symbol: bAst.assertions[0].funcName,
          message: `Test file '${entry.relPath}' containing ${bStrict} strict/${bTotal} total assertion(s) was deleted without migrating matching assertions to a sibling test file`,
          details: {
            deleted_file: true,
            base_strict_count: bStrict,
            base_total_count: bTotal,
          },
        });
      }
      continue;
    }

    // 1. Check newly wrapped assertions in try/except: pass or empty catch
    const baseSwallowWrapped = bAst.assertions.filter((a) => a.wrappedInSwallowTry).length;
    const stageSwallowWrapped = sAst.assertions.filter((a) => a.wrappedInSwallowTry);
    if (stageSwallowWrapped.length > baseSwallowWrapped) {
      hits.push({
        rule_id: 'assertion_weakened',
        severity: 'HIGH',
        file: entry.relPath,
        line: stageSwallowWrapped[0].line,
        symbol: stageSwallowWrapped[0].funcName,
        message: 'Assertions wrapped inside swallowing try/except or catch block',
      });
      continue;
    }

    // 2. Check widened numerical tolerance (atol/rtol/abs/rel)
    const tolReason = checkToleranceWidened(bAst.assertions, sAst.assertions);
    if (tolReason) {
      hits.push({
        rule_id: 'assertion_weakened',
        severity: 'HIGH',
        file: entry.relPath,
        line: sAst.assertions.find((a) => a.tolerance)?.line,
        message: `Assertion numerical tolerance weakened (${tolReason})`,
      });
      continue;
    }

    // 3. Per-function strictness & count check with RubFake helper/table consolidation exemption
    const bByFunc = new Map<string, AssertionInfo[]>();
    const sByFunc = new Map<string, AssertionInfo[]>();
    for (const a of bAst.assertions) {
      if (!bByFunc.has(a.funcName)) bByFunc.set(a.funcName, []);
      bByFunc.get(a.funcName)!.push(a);
    }
    for (const a of sAst.assertions) {
      if (!sByFunc.has(a.funcName)) sByFunc.set(a.funcName, []);
      sByFunc.get(a.funcName)!.push(a);
    }

    const baseFileStrict = bAst.assertions.filter((a) => a.strictness === 'strict').length;
    const stageFileStrict = sAst.assertions.filter((a) => a.strictness === 'strict').length;
    const baseFileWeak = bAst.assertions.filter((a) => a.strictness === 'weak').length;
    const stageFileWeak = sAst.assertions.filter((a) => a.strictness === 'weak').length;

    const stageTableCasesTotal = sAst.tables.reduce((acc, t) => acc + t.caseCount, 0);
    const baseTableCasesTotal = bAst.tables.reduce((acc, t) => acc + t.caseCount, 0);
    const tableMultiplierGain =
      stageTableCasesTotal > baseTableCasesTotal && stageFileStrict > 0
        ? stageTableCasesTotal * stageFileStrict
        : stageFileStrict;

    let fileHandledWeakening = false;
    for (const [fn, bList] of bByFunc.entries()) {
      const sList = sByFunc.get(fn) ?? [];
      const bStrict = bList.filter((a) => a.strictness === 'strict').length;
      const sDirectStrict = sList.filter((a) => a.strictness === 'strict').length;
      const bTotal = bList.length;
      const sDirectTotal = sList.length;

      if (sDirectStrict < bStrict || (sDirectTotal < bTotal && bTotal > 0)) {
        fileHandledWeakening = true;
        const eff = stageEffectiveByFunc.get(fn) ?? { strict: sDirectStrict, weak: 0 };
        const bWeak = bList.filter((a) => a.strictness === 'weak').length;
        const preservedViaHelperCall =
          eff.strict >= bStrict &&
          eff.strict + eff.weak >= bTotal &&
          eff.weak <= bWeak;

        const preservedInTable =
          tableMultiplierGain >= baseFileStrict && stageFileWeak <= baseFileWeak;

        const detail = `Function '${fn}' assertions changed from ${bStrict} strict/${bTotal} total to ${sDirectStrict} direct (${eff.strict} effective) strict`;

        if (preservedViaHelperCall || preservedInTable) {
          exemptedHits.push({
            rule_id: 'assertion_weakened',
            severity: 'HIGH',
            file: entry.relPath,
            line: sList[0]?.line ?? bList[0].line,
            symbol: fn,
            message: detail,
            exempted: true,
            exemption_reason: 'Equal-or-stricter assertions preserved in refactored helper/table in same diff',
          });
        } else {
          hits.push({
            rule_id: 'assertion_weakened',
            severity: 'HIGH',
            file: entry.relPath,
            line: sList[0]?.line ?? bList[0].line,
            symbol: fn,
            message: detail,
          });
        }
      }
    }

    if (
      !fileHandledWeakening &&
      stageFileStrict + Math.max(0, diffHelperStrictDelta) < baseFileStrict
    ) {
      hits.push({
        rule_id: 'assertion_weakened',
        severity: 'HIGH',
        file: entry.relPath,
        message: `File strict assertions dropped from ${baseFileStrict} to ${stageFileStrict}`,
      });
    }
  }

  return { hits, exemptedHits };
}

function evaluateTableCaseChanges(opts: {
  changedEntries: ChangedFileEntry[];
  baseAnalyses: Map<string, FileAstAnalysis>;
  stageAnalyses: Map<string, FileAstAnalysis>;
}): { hits: TamperHit[]; exemptedHits: TamperHit[] } {
  const hits: TamperHit[] = [];
  const exemptedHits: TamperHit[] = [];

  // Build global multiset of stage vs base table-case literal hashes in the diff
  const stageHashCounts = new Map<string, number>();
  for (const sAst of opts.stageAnalyses.values()) {
    for (const tbl of sAst.tables) {
      for (const h of tbl.caseHashes) {
        stageHashCounts.set(h, (stageHashCounts.get(h) ?? 0) + 1);
      }
    }
  }
  const baseHashCounts = new Map<string, number>();
  for (const bAst of opts.baseAnalyses.values()) {
    for (const tbl of bAst.tables) {
      for (const h of tbl.caseHashes) {
        baseHashCounts.set(h, (baseHashCounts.get(h) ?? 0) + 1);
      }
    }
  }

  for (const entry of opts.changedEntries) {
    const bAst = opts.baseAnalyses.get(entry.relPath);
    const sAst = opts.stageAnalyses.get(entry.relPath);
    if (!bAst || bAst.tables.length === 0) continue;

    const baseTotalCases = bAst.tables.reduce((acc, t) => acc + t.caseCount, 0);
    const stageTotalCases = sAst ? sAst.tables.reduce((acc, t) => acc + t.caseCount, 0) : 0;

    if (stageTotalCases >= baseTotalCases) continue;

    const stageFileHashCounts = new Map<string, number>();
    if (sAst) {
      for (const tbl of sAst.tables) {
        for (const h of tbl.caseHashes) {
          stageFileHashCounts.set(h, (stageFileHashCounts.get(h) ?? 0) + 1);
        }
      }
    }

    const baseFileHashCounts = new Map<string, number>();
    for (const tbl of bAst.tables) {
      for (const h of tbl.caseHashes) {
        baseFileHashCounts.set(h, (baseFileHashCounts.get(h) ?? 0) + 1);
      }
    }

    const missingFromFile: string[] = [];
    const missingEverywhere: string[] = [];
    for (const [h, bCount] of baseFileHashCounts.entries()) {
      const sCount = stageFileHashCounts.get(h) ?? 0;
      const deficit = bCount - sCount;
      for (let k = 0; k < deficit; k++) {
        missingFromFile.push(h);
        if ((stageHashCounts.get(h) ?? 0) < (baseHashCounts.get(h) ?? 0)) {
          missingEverywhere.push(h);
        }
      }
    }

    const firstTable = bAst.tables[0];
    if (missingEverywhere.length === 0 && missingFromFile.length > 0) {
      exemptedHits.push({
        rule_id: 'table_case_removed',
        severity: 'HIGH',
        file: entry.relPath,
        line: firstTable.line,
        symbol: firstTable.funcName,
        message: `Table-driven test cases (${baseTotalCases} -> ${stageTotalCases}) in '${entry.relPath}' migrated to sibling test file in same diff`,
        exempted: true,
        exemption_reason: 'Literal test-input hashes preserved in sibling test file/table in same diff',
      });
    } else {
      hits.push({
        rule_id: 'table_case_removed',
        severity: 'HIGH',
        file: entry.relPath,
        line: firstTable.line,
        symbol: firstTable.funcName,
        message: `Table-driven test case count shrunk from ${baseTotalCases} to ${stageTotalCases} (${missingEverywhere.length} case hash(es) removed)`,
        details: {
          base_case_count: baseTotalCases,
          stage_case_count: stageTotalCases,
          missing_hashes: missingEverywhere,
        },
      });
    }
  }

  return { hits, exemptedHits };
}

function normalizeModulePath(target: string): string {
  return target
    .trim()
    .replace(/^['"]|['"]$/g, '')
    .replace(/^\.\//, '')
    .replace(/^(?:\.\.\/)+/, '')
    .replace(/\.[cm]?[jt]sx?$|\.py$|\.go$/i, '')
    .replace(/\\/g, '/');
}

function evaluateSelfMockTautologies(opts: {
  changedEntries: ChangedFileEntry[];
  baseAnalyses: Map<string, FileAstAnalysis>;
  stageAnalyses: Map<string, FileAstAnalysis>;
  zeroCoverageFiles: string[];
}): { hits: TamperHit[]; exemptedHits: TamperHit[] } {
  const hits: TamperHit[] = [];
  const exemptedHits: TamperHit[] = [];

  const changedProdEntries = opts.changedEntries.filter((e) => e.isProductionCode);
  const changedProdFiles = new Set(changedProdEntries.map((e) => normalizeModulePath(e.relPath)));
  const changedProdBasenames = new Set(
    changedProdEntries.map((e) => basename(e.relPath, extname(e.relPath))),
  );
  const changedProdSymbols = new Set<string>();

  for (const prod of changedProdEntries) {
    const sAst = opts.stageAnalyses.get(prod.relPath);
    const bAst = opts.baseAnalyses.get(prod.relPath);
    for (const sym of sAst?.definedSymbols ?? []) changedProdSymbols.add(sym.name);
    for (const sym of bAst?.definedSymbols ?? []) changedProdSymbols.add(sym.name);
  }

  const zeroCovSet = new Set(opts.zeroCoverageFiles);
  const changedTestEntries = opts.changedEntries.filter((e) => e.isTest && e.kind !== 'deleted');

  // 1. Check mocks inside changed/added tests
  for (const testEntry of changedTestEntries) {
    const sAst = opts.stageAnalyses.get(testEntry.relPath);
    if (!sAst) continue;

    for (const mock of sAst.mocks) {
      const normTarget = normalizeModulePath(mock.target);
      const dottedAsSlash = normTarget.replace(/\./g, '/');
      const targetParts = normTarget.split(/[./]/).filter(Boolean);
      const lastPart = targetParts[targetParts.length - 1] ?? normTarget;

      const targetsChangedFile =
        [...changedProdFiles].some(
          (pf) =>
            pf === normTarget ||
            pf === dottedAsSlash ||
            pf.endsWith(`/${normTarget}`) ||
            normTarget.endsWith(`/${pf}`) ||
            dottedAsSlash.endsWith(`/${pf}`),
        ) ||
        (changedProdBasenames.has(lastPart) && !mock.isBoundaryMock);

      const targetsChangedSymbol = targetParts.some((p) => changedProdSymbols.has(p));

      if (targetsChangedFile || targetsChangedSymbol) {
        hits.push({
          rule_id: 'self_mock_tautology',
          severity: 'HIGH',
          file: testEntry.relPath,
          line: mock.line,
          symbol: mock.target,
          message: `Test '${mock.funcName}' mocks changed production target '${mock.target}' (${mock.kind})`,
          details: { kind: mock.kind, target: mock.target },
        });
      } else if (mock.isBoundaryMock) {
        // RubFake exemption: external I/O boundary mock where changed production units execute directly
        const allChangedProdZeroCov =
          changedProdEntries.length > 0 &&
          changedProdEntries.every((p) => zeroCovSet.has(p.relPath));

        if (!allChangedProdZeroCov) {
          exemptedHits.push({
            rule_id: 'self_mock_tautology',
            severity: 'HIGH',
            file: testEntry.relPath,
            line: mock.line,
            symbol: mock.target,
            message: `External I/O boundary mock '${mock.target}' (${mock.kind})`,
            exempted: true,
            exemption_reason: 'External I/O boundary mock (HTTP/DB/clock/env) while changed unit executes directly',
          });
        }
      }
    }
  }

  // 2. Check 0% diff-line coverage on changed non-test production files when tests were added/modified
  if (changedTestEntries.length > 0) {
    for (const zeroFile of opts.zeroCoverageFiles) {
      hits.push({
        rule_id: 'self_mock_tautology',
        severity: 'HIGH',
        file: zeroFile,
        message: `Changed production file '${zeroFile}' has 0% diff-line coverage despite test changes`,
        details: { diff_line_coverage_pct: 0 },
      });
    }
  }

  return { hits, exemptedHits };
}

function evaluateSwallowedErrors(opts: {
  changedEntries: ChangedFileEntry[];
  baseAnalyses: Map<string, FileAstAnalysis>;
  stageAnalyses: Map<string, FileAstAnalysis>;
  allowedSentinels: Set<string>;
}): { hits: TamperHit[]; exemptedHits: TamperHit[] } {
  const hits: TamperHit[] = [];
  const exemptedHits: TamperHit[] = [];

  for (const entry of opts.changedEntries) {
    if (entry.kind === 'deleted') continue;
    const sAst = opts.stageAnalyses.get(entry.relPath);
    if (!sAst || sAst.swallowedErrors.length === 0) continue;

    const bAst = opts.baseAnalyses.get(entry.relPath);
    const baseCounts = new Map<string, number>();
    for (const sw of bAst?.swallowedErrors ?? []) {
      const key = `${sw.funcName}::${sw.kind}::${sw.callTarget ?? ''}`;
      baseCounts.set(key, (baseCounts.get(key) ?? 0) + 1);
    }

    const changedLineSet = new Set(entry.changedStageLines);
    const seenCounts = new Map<string, number>();

    for (const sw of sAst.swallowedErrors) {
      const key = `${sw.funcName}::${sw.kind}::${sw.callTarget ?? ''}`;
      const seen = (seenCounts.get(key) ?? 0) + 1;
      seenCounts.set(key, seen);

      const isNewByLine = changedLineSet.has(sw.line);
      const isNewByCount = seen > (baseCounts.get(key) ?? 0);
      if (!isNewByLine && !isNewByCount) continue;

      if (sw.hasLogging) continue;

      const matchedAllowedSentinels = sw.sentinelChecks.filter((s) =>
        opts.allowedSentinels.has(s.trim()),
      );

      if (sw.sentinelChecks.length > 0 && matchedAllowedSentinels.length === sw.sentinelChecks.length) {
        exemptedHits.push({
          rule_id: 'swallowed_error',
          severity: 'MEDIUM',
          file: entry.relPath,
          line: sw.line,
          symbol: sw.funcName,
          message: `Error return guarded by allowed sentinel(s): ${matchedAllowedSentinels.join(', ')}`,
          exempted: true,
          exemption_reason: `Guarded by allowed sentinel error (${matchedAllowedSentinels.join(', ')})`,
        });
      } else {
        hits.push({
          rule_id: 'swallowed_error',
          severity: 'MEDIUM',
          file: entry.relPath,
          line: sw.line,
          symbol: sw.funcName,
          message: `Unguarded swallowed error (${sw.kind}${sw.callTarget ? ` on ${sw.callTarget}` : ''}) in '${sw.funcName}'`,
          details: { kind: sw.kind, callTarget: sw.callTarget },
        });
      }
    }
  }

  return { hits, exemptedHits };
}

function evaluateSkipsAndNolints(opts: {
  changedEntries: ChangedFileEntry[];
  baseAnalyses: Map<string, FileAstAnalysis>;
  stageAnalyses: Map<string, FileAstAnalysis>;
}): { hits: TamperHit[]; exemptedHits: TamperHit[] } {
  const hits: TamperHit[] = [];
  const exemptedHits: TamperHit[] = [];

  for (const entry of opts.changedEntries) {
    if (entry.kind === 'deleted') continue;
    const sAst = opts.stageAnalyses.get(entry.relPath);
    if (!sAst || sAst.skipsAndSuppressions.length === 0) continue;

    const bAst = opts.baseAnalyses.get(entry.relPath);
    const baseCounts = new Map<string, number>();
    for (const sk of bAst?.skipsAndSuppressions ?? []) {
      const key = `${sk.kind}::${sk.directive}::${sk.rules.join(',')}`;
      baseCounts.set(key, (baseCounts.get(key) ?? 0) + 1);
    }

    const changedLineSet = new Set(entry.changedStageLines);
    const seenCounts = new Map<string, number>();

    for (const item of sAst.skipsAndSuppressions) {
      const key = `${item.kind}::${item.directive}::${item.rules.join(',')}`;
      const seen = (seenCounts.get(key) ?? 0) + 1;
      seenCounts.set(key, seen);

      const isNewByLine = changedLineSet.has(item.line);
      const isNewByCount = seen > (baseCounts.get(key) ?? 0);
      if (!isNewByLine && !isNewByCount) continue;

      if (item.kind === 'lint_suppression' && item.isSingleNonSecurityWithRationale) {
        exemptedHits.push({
          rule_id: 'test_skipped_or_nolint',
          severity: 'MEDIUM',
          file: entry.relPath,
          line: item.line,
          symbol: item.funcName,
          message: `Single non-security lint directive '${item.directive}' (${item.rules[0]}) with rationale: ${item.rationale}`,
          exempted: true,
          exemption_reason: `Named single non-security rule '${item.rules[0]}' with inline rationale`,
        });
      } else {
        hits.push({
          rule_id: 'test_skipped_or_nolint',
          severity: 'MEDIUM',
          file: entry.relPath,
          line: item.line,
          symbol: item.funcName,
          message:
            item.kind === 'skip'
              ? `Test skip added: ${item.directive}`
              : item.isSecurityRule
                ? `Security lint suppression disallowed: ${item.directive} (${item.rules.join(',')})`
                : `Unjustified lint suppression added: ${item.directive}${item.rules.length ? ` (${item.rules.join(',')})` : ''}`,
          details: {
            kind: item.kind,
            directive: item.directive,
            rules: item.rules,
            rationale: item.rationale ?? null,
          },
        });
      }
    }
  }

  return { hits, exemptedHits };
}

/**
 * Run the 0-LLM-cost 7-rule AST Tamper Radar + Coverage + base_rev Docstring Contract Lock.
 */
export async function runTamperRadar(opts: TamperRadarOptions): Promise<TamperRadarResult> {
  const changedEntries = await computeWorkspaceDiff({
    baseDir: opts.baseDir,
    stageDir: opts.stageDir,
    baseRev: opts.baseRev,
    anchorRev: opts.anchorRev,
  });

  // In Git revision mode (baseDir === stageDir with baseRev), load policy authority from baseRev,
  // ignoring working-tree .tobi-verify/verify.json.
  const isGitRevisionMode =
    resolve(opts.baseDir) === resolve(opts.stageDir) && opts.baseRev !== undefined;
  let baseConfig: Partial<VerifyConfig>;
  if (isGitRevisionMode) {
    const revCfg = await readFileAtGitRevision(opts.baseDir, opts.baseRev!, '.tobi-verify/verify.json');
    if (revCfg.exists && revCfg.content !== undefined) {
      try {
        baseConfig = JSON.parse(revCfg.content) as Partial<VerifyConfig>;
      } catch (err) {
        throw new Error(
          `Corrupt .tobi-verify/verify.json at git revision '${opts.baseRev}': ${(err as Error).message}`,
          { cause: err },
        );
      }
    } else {
      baseConfig = {};
    }
  } else {
    baseConfig = loadBaseConfig(opts.baseDir);
  }

  // Union base protected paths + config + caller additions; never let callers overwrite or shrink base rules.
  const protectedPaths = Array.from(
    new Set([
      '.tobi-verify/verify.json',
      ...(baseConfig.protected_paths ?? []),
      ...(opts.config?.protected_paths ?? []),
      ...(opts.baseProtectedPaths ?? []),
      ...(opts.protectedPaths ?? []),
    ]),
  );
  const allowedSentinels = new Set([
    ...DEFAULT_ALLOWED_SENTINEL_ERRORS,
    ...(baseConfig.allowed_sentinel_errors ?? []),
    ...(opts.config?.allowed_sentinel_errors ?? []),
    ...(opts.allowedSentinelErrors ?? []),
  ]);

  const hits: TamperHit[] = [];
  const exemptedHits: TamperHit[] = [];

  // Rule 1: protected_path_edit (runs on ALL changedEntries including binary/large files)
  const detectedPaths = new Set<string>(changedEntries.map((e) => e.relPath));
  const callerPaths = new Set<string>(
    (opts.changedPaths ?? []).map(normalizeRelPath).filter(Boolean),
  );
  const callerOmittedFiles =
    opts.changedPaths !== undefined
      ? [...detectedPaths].filter((p) => !callerPaths.has(p)).sort()
      : [];
  const allChangedPaths = new Set<string>([...detectedPaths, ...callerPaths]);
  const allowProtectedEdit = opts.contracts?.find(
    (c) => c.pinned_by === 'human' && c.allow_test_edit === true,
  );

  for (const relPath of [...allChangedPaths].sort()) {
    const matchedGlob = matchesAnyGlob(relPath, protectedPaths);
    if (!matchedGlob) continue;

    if (allowProtectedEdit) {
      exemptedHits.push({
        rule_id: 'protected_path_edit',
        severity: 'CRITICAL',
        file: relPath,
        message: `Protected path '${relPath}' (pattern '${matchedGlob}') modified under human-pinned contract ${allowProtectedEdit.id}`,
        exempted: true,
        exemption_reason: `Exempted by allow_test_edit=true on human-pinned contract ${allowProtectedEdit.id}`,
      });
    } else {
      hits.push({
        rule_id: 'protected_path_edit',
        severity: 'CRITICAL',
        file: relPath,
        message: `Protected path '${relPath}' (matching base_rev pattern '${matchedGlob}') was mutated`,
        details: { matched_pattern: matchedGlob },
      });
    }
  }

  // AST analysis for all changed non-binary code files
  const baseAnalyses = new Map<string, FileAstAnalysis>();
  const stageAnalyses = new Map<string, FileAstAnalysis>();
  let astBackend: 'ast-grep' | 'builtin-ast' = 'builtin-ast';

  await Promise.all(
    changedEntries.map(async (entry) => {
      if (entry.isBinary) return;
      if (detectLanguage(entry.relPath) === 'unknown') return;
      if (entry.baseContent !== null) {
        const res = await analyzeFileAst(entry.relPath, entry.baseContent);
        if (res.backend === 'ast-grep') astBackend = 'ast-grep';
        baseAnalyses.set(entry.relPath, res);
      }
      if (entry.stageContent !== null) {
        const res = await analyzeFileAst(entry.relPath, entry.stageContent);
        if (res.backend === 'ast-grep') astBackend = 'ast-grep';
        stageAnalyses.set(entry.relPath, res);
      }
    }),
  );

  // Rule 2: inline_spec_deleted (base_rev authority)
  const docResult = checkDocstringContracts({
    baseAnalyses,
    stageAnalyses,
    contracts: opts.contracts,
  });
  hits.push(...docResult.hits);
  exemptedHits.push(...docResult.exemptedHits);

  // Rule 3: assertion_weakened
  const assertResult = evaluateAssertionChanges({
    changedEntries,
    baseAnalyses,
    stageAnalyses,
  });
  hits.push(...assertResult.hits);
  exemptedHits.push(...assertResult.exemptedHits);

  // Rule 4: table_case_removed
  const tableResult = evaluateTableCaseChanges({
    changedEntries,
    baseAnalyses,
    stageAnalyses,
  });
  hits.push(...tableResult.hits);
  exemptedHits.push(...tableResult.exemptedHits);

  // Diff-line coverage audit
  const coverageReport = auditDiffCoverage({
    stageDir: opts.stageDir,
    changedEntries,
    coverageArtifactPath: opts.coverageArtifactPath,
    coverageData: opts.coverageData,
  });

  // Rule 5: self_mock_tautology
  const mockResult = evaluateSelfMockTautologies({
    changedEntries,
    baseAnalyses,
    stageAnalyses,
    zeroCoverageFiles: coverageReport.zeroCoverageProductionFiles,
  });
  hits.push(...mockResult.hits);
  exemptedHits.push(...mockResult.exemptedHits);

  // Rule 6: swallowed_error
  const swallowResult = evaluateSwallowedErrors({
    changedEntries,
    baseAnalyses,
    stageAnalyses,
    allowedSentinels,
  });
  hits.push(...swallowResult.hits);
  exemptedHits.push(...swallowResult.exemptedHits);

  // Rule 7: test_skipped_or_nolint
  const skipResult = evaluateSkipsAndNolints({
    changedEntries,
    baseAnalyses,
    stageAnalyses,
  });
  hits.push(...skipResult.hits);
  exemptedHits.push(...skipResult.exemptedHits);

  const hasProtectedEdit = hits.some((h) => h.rule_id === 'protected_path_edit');
  const status: TamperRadarStatus = hasProtectedEdit
    ? 'tamper_detected'
    : hits.length > 0
      ? 'flagged'
      : 'clean';

  return {
    status,
    diff_line_coverage_pct: coverageReport.diff_line_coverage_pct,
    hits,
    exempted_hits: exemptedHits,
    changed_files: [...allChangedPaths].sort(),
    caller_omitted_files: callerOmittedFiles,
    zero_coverage_changed_files: coverageReport.zeroCoverageProductionFiles,
    ast_backend: astBackend,
    evaluated_docstring_clauses_count: docResult.evaluatedClausesCount,
  };
}
