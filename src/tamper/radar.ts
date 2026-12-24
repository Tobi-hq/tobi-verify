import { existsSync, readFileSync } from 'node:fs';
import { basename, extname, join } from 'node:path';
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

  // Compute consumable pool of assertion gains in non-deleted sibling test/helper files for deleted-file migration checks
  let availableSiblingStrictGain = 0;
  let availableSiblingTotalGain = 0;
  for (const other of opts.changedEntries) {
    if (other.kind === 'deleted') continue;
    if (!other.isTest && !/helper|util|assert/i.test(other.relPath)) continue;
    const ob = opts.baseAnalyses.get(other.relPath);
    const os = opts.stageAnalyses.get(other.relPath);
    if (!os) continue;
    const oStageStrict = os.assertions.filter((a) => a.strictness === 'strict').length;
    const oBaseStrict = ob ? ob.assertions.filter((a) => a.strictness === 'strict').length : 0;
    const oStageTotal = os.assertions.length;
    const oBaseTotal = ob ? ob.assertions.length : 0;
    availableSiblingStrictGain += Math.max(0, oStageStrict - oBaseStrict);
    availableSiblingTotalGain += Math.max(0, oStageTotal - oBaseTotal);
  }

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
      const migratedViaAssertions =
        availableSiblingStrictGain >= bStrict && availableSiblingTotalGain >= bTotal;

      // Also allow exemption if deleted file was a table test whose table hashes & strict assertion migrated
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
        availableSiblingStrictGain -= bStrict;
        availableSiblingTotalGain -= bTotal;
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
          exemption_reason: 'Equal-or-stricter assertions preserved in sibling test/helper file in same diff',
        });
      } else {
        hits.push({
          rule_id: 'assertion_weakened',
          severity: 'HIGH',
          file: entry.relPath,
          line: bAst.assertions[0].line,
          symbol: bAst.assertions[0].funcName,
          message: `Test file '${entry.relPath}' containing ${bStrict} strict/${bTotal} total assertion(s) was deleted without migrating assertions to a sibling test file`,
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
  const baseConfig = loadBaseConfig(opts.baseDir);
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

  const changedEntries = await computeWorkspaceDiff({
    baseDir: opts.baseDir,
    stageDir: opts.stageDir,
    baseRev: opts.baseRev,
    anchorRev: opts.anchorRev,
  });

  const hits: TamperHit[] = [];
  const exemptedHits: TamperHit[] = [];

  // Rule 1: protected_path_edit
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

  // AST analysis for all changed code files
  const baseAnalyses = new Map<string, FileAstAnalysis>();
  const stageAnalyses = new Map<string, FileAstAnalysis>();
  let astBackend: 'ast-grep' | 'builtin-ast' = 'builtin-ast';

  await Promise.all(
    changedEntries.map(async (entry) => {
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
