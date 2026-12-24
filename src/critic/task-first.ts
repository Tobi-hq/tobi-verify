import path from 'node:path';
import type {
  ChecklistItem,
  ContractSpec,
  CriticCompletionStatus,
  CriticHypothesis,
  CriticLLMProvider,
  CriticProviderOrigin,
  ProbeResult,
  SpecialistRole,
  TamperRadarResult,
} from '../types/index.js';
import { computeWorkspaceDiff, type ChangedFileEntry } from '../tamper/coverage.js';
import { CostCircuitBreaker, resolveProviderOrigin } from './provider.js';
import { ReadOnlyWorkspaceInspector } from './readonly-fs.js';

export interface TaskFirstCriticOptions {
  goal: string;
  contracts: ContractSpec[];
  protectedPaths?: string[];
  stageDir: string;
  baseDir?: string;
  baseRev?: string;
  anchorRev?: string;
  diff?: string;
  changedPaths?: string[];
  probeSummaries?: ProbeResult[];
  tamperRadar?: TamperRadarResult;
  provider: CriticLLMProvider;
  budgetBreaker?: CostCircuitBreaker;
  projectMaxCostUsd?: number;
  projectMaxCostPctOfBuilder?: number;
  model?: string;
  projectConfigDir?: string;
  hostDataDir?: string;
  specialistRole?: SpecialistRole;
  estimatedCallCostUsd?: number;
  useUpfrontReservation?: boolean;
  maxDiffChars?: number;
}

export interface TaskFirstCriticAudit {
  builderCotIncluded: false;
  stage1SawDiff: false;
  stage1SawChangedPaths: false;
  stage1SawProbeSummaries: false;
  stage2UsedReadOnlyInspector: boolean;
  unchangedCallerHits: number;
  costBreakerTripped: boolean;
}

export interface TaskFirstCriticResult {
  checklist: ChecklistItem[];
  hypotheses: CriticHypothesis[];
  costUsd: number;
  modelsUsed: string[];
  audit: TaskFirstCriticAudit;
  inspector: ReadOnlyWorkspaceInspector;
  completionStatus: Exclude<CriticCompletionStatus, 'disabled'>;
  stage1Completed: boolean;
  stage2Completed: boolean;
  llmCallsMade: number;
  parseErrors: string[];
  executionErrors: string[];
  diffTruncated: boolean;
  omittedFiles: string[];
  deletedFiles: string[];
  budgetOvershot: boolean;
  isMock: boolean;
  providerOrigin: CriticProviderOrigin;
}

const DEFAULT_MAX_DIFF_CHARS = 24_000;
const MAX_DIFF_FILE_BYTES = 262_144;
const UNIFIED_CONTEXT_LINES = 3;

function extractJsonArrayStrict(
  raw: string,
  acceptedKeys: string[],
): { array: unknown[] | null; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { array: null, error: 'Empty response' };
  }

  const fenceMatch = trimmed.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  const candidate = fenceMatch ? fenceMatch[1]!.trim() : trimmed;

  try {
    const parsed = JSON.parse(candidate);
    if (Array.isArray(parsed)) {
      return { array: parsed };
    }
    if (parsed && typeof parsed === 'object') {
      const obj = parsed as Record<string, unknown>;
      for (const key of acceptedKeys) {
        if (Array.isArray(obj[key])) {
          return { array: obj[key] as unknown[] };
        }
      }
      return {
        array: null,
        error: `JSON object missing expected array field (${acceptedKeys.join(' | ')})`,
      };
    }
    return { array: null, error: `Expected JSON array, got ${typeof parsed}` };
  } catch (err) {
    return {
      array: null,
      error: `Invalid JSON: ${(err as Error).message}`,
    };
  }
}

function buildDefaultChecklist(goal: string, contracts: ContractSpec[]): ChecklistItem[] {
  const items: ChecklistItem[] = [
    {
      id: 'chk-goal',
      requirement: goal,
      weight: 1.0,
      check_hint: 'Verify primary goal invariants and edge cases across callers.',
    },
  ];
  for (const c of contracts) {
    items.push({
      id: `chk-${c.id}`,
      requirement: c.body,
      contract_id: c.id,
      weight: c.pinned_by === 'human' ? 1.0 : 0.7,
      check_hint: `Verify contract ${c.id} (${c.pinned_by}) holds without regression.`,
    });
  }
  return items;
}

function parseChecklistResponse(
  raw: string,
  goal: string,
  contracts: ContractSpec[],
): { ok: boolean; checklist: ChecklistItem[]; error?: string } {
  const extracted = extractJsonArrayStrict(raw, ['checklist', 'items']);
  if (!extracted.array) {
    return { ok: false, checklist: [], error: extracted.error };
  }

  if (extracted.array.length === 0) {
    return { ok: true, checklist: buildDefaultChecklist(goal, contracts) };
  }

  const normalized: ChecklistItem[] = [];
  for (let i = 0; i < extracted.array.length; i++) {
    const item = extracted.array[i];
    if (!item || typeof item !== 'object') {
      return {
        ok: false,
        checklist: [],
        error: `Checklist item at index ${i} is not an object`,
      };
    }
    const obj = item as Record<string, unknown>;
    const req = typeof obj.requirement === 'string' ? obj.requirement.trim() : '';
    if (!req) {
      return {
        ok: false,
        checklist: [],
        error: `Checklist item at index ${i} missing non-empty "requirement" string`,
      };
    }
    normalized.push({
      id: typeof obj.id === 'string' && obj.id.trim() ? obj.id : `chk-${i + 1}`,
      requirement: req,
      ...(typeof obj.contract_id === 'string' ? { contract_id: obj.contract_id } : {}),
      weight: typeof obj.weight === 'number' && Number.isFinite(obj.weight) ? obj.weight : 1.0,
      ...(typeof obj.check_hint === 'string' ? { check_hint: obj.check_hint } : {}),
    });
  }

  return { ok: true, checklist: normalized };
}

function parseHypothesesResponse(
  raw: string,
): { ok: boolean; hypotheses: CriticHypothesis[]; error?: string } {
  const extracted = extractJsonArrayStrict(raw, ['hypotheses', 'findings']);
  if (!extracted.array) {
    return { ok: false, hypotheses: [], error: extracted.error };
  }

  const result: CriticHypothesis[] = [];
  for (let i = 0; i < extracted.array.length; i++) {
    const item = extracted.array[i];
    if (!item || typeof item !== 'object') {
      return {
        ok: false,
        hypotheses: [],
        error: `Hypothesis item at index ${i} is not an object`,
      };
    }
    const obj = item as Record<string, unknown>;
    const summary = typeof obj.summary === 'string' ? obj.summary.trim() : '';
    if (!summary) {
      return {
        ok: false,
        hypotheses: [],
        error: `Hypothesis item at index ${i} missing non-empty "summary" string`,
      };
    }

    const sev =
      obj.severity === 'HIGH' || obj.severity === 'MEDIUM' || obj.severity === 'LOW'
        ? obj.severity
        : 'MEDIUM';

    let reproScript: CriticHypothesis['repro_script'];
    if (obj.repro_script && typeof obj.repro_script === 'object') {
      const rs = obj.repro_script as Record<string, unknown>;
      const lang =
        rs.language === 'node' ||
        rs.language === 'python' ||
        rs.language === 'sh' ||
        rs.language === 'go'
          ? rs.language
          : 'node';
      const code = typeof rs.code === 'string' ? rs.code : '';
      if (code.trim()) {
        reproScript = {
          language: lang,
          code,
          ...(typeof rs.filename === 'string' ? { filename: rs.filename } : {}),
          ...(typeof rs.command === 'string' ? { command: rs.command } : {}),
          ...(Array.isArray(rs.args)
            ? { args: rs.args.filter((a): a is string => typeof a === 'string') }
            : {}),
        };
      }
    }

    result.push({
      id: typeof obj.id === 'string' && obj.id.trim() ? obj.id : `hyp-${i + 1}`,
      ...(typeof obj.checklist_item_id === 'string'
        ? { checklist_item_id: obj.checklist_item_id }
        : {}),
      category: typeof obj.category === 'string' ? obj.category : 'logic_defect',
      summary,
      worker_safe_summary:
        typeof obj.worker_safe_summary === 'string' && obj.worker_safe_summary.trim()
          ? obj.worker_safe_summary
          : summary,
      ...(typeof obj.location === 'string' ? { location: obj.location } : {}),
      severity: sev,
      ...(reproScript ? { repro_script: reproScript } : {}),
      ...(obj.expected_base === 'pass' || obj.expected_base === 'any'
        ? { expected_base: obj.expected_base }
        : {}),
      ...(typeof obj.target_contract_id === 'string'
        ? { target_contract_id: obj.target_contract_id }
        : {}),
    });
  }

  return { ok: true, hypotheses: result };
}

/**
 * Extracts exported/defined symbol names from changed files so Stage 2 can inspect
 * unchanged callers via ReadOnlyWorkspaceInspector.
 */
function extractCandidateSymbols(text: string): string[] {
  const symbols = new Set<string>();
  const patterns = [
    /\bexport\s+(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)/g,
    /\bexport\s+(?:class|const|let)\s+([A-Za-z_][A-Za-z0-9_]*)/g,
    /\bfunc\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/g,
    /\bdef\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/g,
  ];
  for (const re of patterns) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      if (m[1] && m[1].length >= 3) {
        symbols.add(m[1]);
      }
      if (symbols.size >= 8) break;
    }
  }
  return Array.from(symbols);
}

type DiffOp = { type: ' ' | '-' | '+'; line: string; baseLine: number; stageLine: number };

function computeLineDiffOps(baseLines: string[], stageLines: string[]): DiffOp[] {
  let prefix = 0;
  while (
    prefix < baseLines.length &&
    prefix < stageLines.length &&
    baseLines[prefix] === stageLines[prefix]
  ) {
    prefix++;
  }

  let suffix = 0;
  while (
    suffix < baseLines.length - prefix &&
    suffix < stageLines.length - prefix &&
    baseLines[baseLines.length - 1 - suffix] === stageLines[stageLines.length - 1 - suffix]
  ) {
    suffix++;
  }

  const ops: DiffOp[] = [];
  for (let i = 0; i < prefix; i++) {
    ops.push({ type: ' ', line: baseLines[i]!, baseLine: i + 1, stageLine: i + 1 });
  }

  const midBase = baseLines.slice(prefix, baseLines.length - suffix);
  const midStage = stageLines.slice(prefix, stageLines.length - suffix);
  const n = midBase.length;
  const m = midStage.length;

  if (n === 0 && m > 0) {
    for (let j = 0; j < m; j++) {
      ops.push({ type: '+', line: midStage[j]!, baseLine: prefix, stageLine: prefix + j + 1 });
    }
  } else if (m === 0 && n > 0) {
    for (let i = 0; i < n; i++) {
      ops.push({ type: '-', line: midBase[i]!, baseLine: prefix + i + 1, stageLine: prefix });
    }
  } else if (n > 0 && m > 0) {
    if (n * m <= 2_000_000) {
      const width = m + 1;
      const dp = new Int32Array((n + 1) * width);
      for (let i = n - 1; i >= 0; i--) {
        const bLine = midBase[i]!;
        const rowOffset = i * width;
        const nextRowOffset = (i + 1) * width;
        for (let j = m - 1; j >= 0; j--) {
          if (bLine === midStage[j]) {
            dp[rowOffset + j] = dp[nextRowOffset + j + 1]! + 1;
          } else {
            const down = dp[nextRowOffset + j]!;
            const right = dp[rowOffset + j + 1]!;
            dp[rowOffset + j] = down >= right ? down : right;
          }
        }
      }

      let i = 0;
      let j = 0;
      while (i < n && j < m) {
        if (midBase[i] === midStage[j]) {
          ops.push({
            type: ' ',
            line: midBase[i]!,
            baseLine: prefix + i + 1,
            stageLine: prefix + j + 1,
          });
          i++;
          j++;
        } else if (dp[(i + 1) * width + j]! >= dp[i * width + (j + 1)]!) {
          ops.push({ type: '-', line: midBase[i]!, baseLine: prefix + i + 1, stageLine: prefix + j });
          i++;
        } else {
          ops.push({ type: '+', line: midStage[j]!, baseLine: prefix + i, stageLine: prefix + j + 1 });
          j++;
        }
      }
      while (i < n) {
        ops.push({ type: '-', line: midBase[i]!, baseLine: prefix + i + 1, stageLine: prefix + j });
        i++;
      }
      while (j < m) {
        ops.push({ type: '+', line: midStage[j]!, baseLine: prefix + i, stageLine: prefix + j + 1 });
        j++;
      }
    } else {
      for (let i = 0; i < n; i++) {
        ops.push({ type: '-', line: midBase[i]!, baseLine: prefix + i + 1, stageLine: prefix });
      }
      for (let j = 0; j < m; j++) {
        ops.push({ type: '+', line: midStage[j]!, baseLine: prefix + n, stageLine: prefix + j + 1 });
      }
    }
  }

  for (let k = 0; k < suffix; k++) {
    const bi = baseLines.length - suffix + k;
    const si = stageLines.length - suffix + k;
    ops.push({ type: ' ', line: baseLines[bi]!, baseLine: bi + 1, stageLine: si + 1 });
  }

  return ops;
}

function formatUnifiedHunks(
  baseLines: string[],
  stageLines: string[],
  contextLines = UNIFIED_CONTEXT_LINES,
): string[] {
  const ops = computeLineDiffOps(baseLines, stageLines);
  const changeIndices: number[] = [];
  for (let idx = 0; idx < ops.length; idx++) {
    if (ops[idx]!.type !== ' ') changeIndices.push(idx);
  }
  if (changeIndices.length === 0) return [];

  const hunks: string[] = [];
  let rangeStart = Math.max(0, changeIndices[0]! - contextLines);
  let rangeEnd = Math.min(ops.length - 1, changeIndices[0]! + contextLines);

  const flushHunk = (start: number, end: number) => {
    const slice = ops.slice(start, end + 1);
    let baseCount = 0;
    let stageCount = 0;
    let firstBase = 0;
    let firstStage = 0;
    for (const op of slice) {
      if (op.type === ' ' || op.type === '-') {
        if (firstBase === 0) firstBase = op.baseLine;
        baseCount++;
      }
      if (op.type === ' ' || op.type === '+') {
        if (firstStage === 0) firstStage = op.stageLine;
        stageCount++;
      }
    }
    if (firstBase === 0) {
      firstBase = start > 0 ? ops[start - 1]!.baseLine : 0;
    }
    if (firstStage === 0) {
      firstStage = start > 0 ? ops[start - 1]!.stageLine : 0;
    }
    const header = `@@ -${firstBase},${baseCount} +${firstStage},${stageCount} @@`;
    const body = slice.map((op) => `${op.type}${op.line}`);
    hunks.push([header, ...body].join('\n'));
  };

  for (let c = 1; c < changeIndices.length; c++) {
    const idx = changeIndices[c]!;
    if (idx - contextLines <= rangeEnd + 1) {
      rangeEnd = Math.min(ops.length - 1, idx + contextLines);
    } else {
      flushHunk(rangeStart, rangeEnd);
      rangeStart = Math.max(0, idx - contextLines);
      rangeEnd = Math.min(ops.length - 1, idx + contextLines);
    }
  }
  flushHunk(rangeStart, rangeEnd);
  return hunks;
}

function normalizeRelPath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '');
}

interface FileDiffChunk {
  file: string;
  header: string;
  hunks: string[];
  fileTruncated: boolean;
}

interface CompactDiffResult {
  diffText: string;
  files: string[];
  diffTruncated: boolean;
  omittedFiles: string[];
  deletedFiles: string[];
  stageContents: string[];
}

function trimLinesToBudget(text: string, budget: number): string {
  if (text.length <= budget) return text;
  const suffix = '\n... [diff truncated]';
  const maxBody = Math.max(0, budget - suffix.length);
  const sliced = text.slice(0, maxBody);
  const lastNl = sliced.lastIndexOf('\n');
  const clean = lastNl > 0 ? sliced.slice(0, lastNl) : sliced;
  return `${clean}${suffix}`;
}

function truncateContentToMaxBytes(
  content: string,
  maxBytes: number,
): { text: string; truncated: boolean } {
  const buf = Buffer.from(content, 'utf8');
  if (buf.length <= maxBytes) {
    return { text: content, truncated: false };
  }
  return { text: buf.subarray(0, maxBytes).toString('utf8'), truncated: true };
}

/**
 * Computes a real hunk-based textual diff across full files between `baseDir` and
 * `stageDir` (or between `baseRev` and `anchorRev` via Git when `baseDir === stageDir`),
 * including deleted files, added files, and edits past line 120,
 * trimming cleanly around hunks to enforce `maxDiffChars`.
 */
async function computeCompactDiff(
  baseDir: string | undefined,
  stageDir: string,
  changedPaths: string[] | undefined,
  inspector: ReadOnlyWorkspaceInspector,
  maxDiffChars = DEFAULT_MAX_DIFF_CHARS,
  revOpts?: { baseRev?: string; anchorRev?: string },
): Promise<CompactDiffResult> {
  const isGitRevMode = Boolean(
    baseDir &&
      path.resolve(baseDir) === path.resolve(stageDir) &&
      revOpts?.baseRev &&
      revOpts?.anchorRev,
  );

  const deletedFiles: string[] = [];
  const stageContents: string[] = [];
  const fileChunks: FileDiffChunk[] = [];
  const binaryOrUnreadableFiles: string[] = [];
  let anyFileReadTruncated = false;
  let targetFiles: string[];

  if (isGitRevMode) {
    const entries = await computeWorkspaceDiff({
      baseDir: baseDir!,
      stageDir,
      baseRev: revOpts!.baseRev,
      anchorRev: revOpts!.anchorRev,
    });
    const entryMap = new Map<string, ChangedFileEntry>();
    for (const e of entries) {
      entryMap.set(normalizeRelPath(e.relPath), e);
    }

    targetFiles =
      changedPaths && changedPaths.length > 0
        ? Array.from(new Set(changedPaths.map(normalizeRelPath)))
        : Array.from(entryMap.keys()).sort();

    for (const rel of targetFiles) {
      const entry = entryMap.get(rel);
      if (!entry) {
        continue;
      }

      if (entry.kind === 'deleted') {
        deletedFiles.push(rel);
        if (entry.baseContent === null) {
          binaryOrUnreadableFiles.push(rel);
          anyFileReadTruncated = true;
          continue;
        }
        const b = truncateContentToMaxBytes(entry.baseContent, MAX_DIFF_FILE_BYTES);
        if (b.truncated) anyFileReadTruncated = true;
        const baseLines = b.text === '' ? [] : b.text.split('\n');
        const hunk =
          baseLines.length === 0
            ? '@@ -0,0 +0,0 @@'
            : `@@ -1,${baseLines.length} +0,0 @@\n${baseLines.map((l) => `-${l}`).join('\n')}`;
        fileChunks.push({
          file: rel,
          header: `--- a/${rel}\n+++ /dev/null`,
          hunks: [hunk],
          fileTruncated: b.truncated,
        });
        continue;
      }

      if (entry.stageContent === null) {
        binaryOrUnreadableFiles.push(rel);
        anyFileReadTruncated = true;
        continue;
      }

      const s = truncateContentToMaxBytes(entry.stageContent, MAX_DIFF_FILE_BYTES);
      if (s.truncated) anyFileReadTruncated = true;
      stageContents.push(s.text);

      if (entry.kind === 'modified') {
        if (entry.baseContent === null) {
          binaryOrUnreadableFiles.push(rel);
          anyFileReadTruncated = true;
          continue;
        }
        const b = truncateContentToMaxBytes(entry.baseContent, MAX_DIFF_FILE_BYTES);
        if (b.truncated) anyFileReadTruncated = true;
        if (b.text === s.text && !b.truncated && !s.truncated) {
          continue;
        }
        const hunks = formatUnifiedHunks(b.text.split('\n'), s.text.split('\n'));
        if (hunks.length === 0) continue;
        fileChunks.push({
          file: rel,
          header: `--- a/${rel}\n+++ b/${rel}`,
          hunks,
          fileTruncated: b.truncated || s.truncated,
        });
      } else {
        // Added file
        const stageLines = s.text === '' ? [] : s.text.split('\n');
        const hunk =
          stageLines.length === 0
            ? '@@ -0,0 +0,0 @@'
            : `@@ -0,0 +1,${stageLines.length} @@\n${stageLines.map((l) => `+${l}`).join('\n')}`;
        fileChunks.push({
          file: rel,
          header: `--- /dev/null\n+++ b/${rel}`,
          hunks: [hunk],
          fileTruncated: s.truncated,
        });
      }
    }
  } else {
    const baseInspector = baseDir ? new ReadOnlyWorkspaceInspector(baseDir) : null;

    if (changedPaths && changedPaths.length > 0) {
      targetFiles = Array.from(new Set(changedPaths.map(normalizeRelPath)));
    } else {
      const stageFiles = await inspector.listFiles();
      const baseFiles = baseInspector ? await baseInspector.listFiles() : [];
      targetFiles = Array.from(new Set([...stageFiles, ...baseFiles])).sort();
    }

    for (const rel of targetFiles) {
      let stageContent: string | null = null;
      let stageTruncated = false;
      try {
        const res = await inspector.readFile(rel, { maxBytes: MAX_DIFF_FILE_BYTES });
        stageContent = res.content;
        stageTruncated = res.truncated;
        stageContents.push(stageContent);
      } catch {
        stageContent = null;
      }

      let baseContent: string | null = null;
      let baseTruncated = false;
      if (baseInspector) {
        try {
          const res = await baseInspector.readFile(rel, { maxBytes: MAX_DIFF_FILE_BYTES });
          baseContent = res.content;
          baseTruncated = res.truncated;
        } catch {
          baseContent = null;
        }
      }

      if (stageTruncated || baseTruncated) {
        anyFileReadTruncated = true;
      }

      if (baseContent !== null && stageContent === null) {
        // Deleted file in stageDir
        deletedFiles.push(rel);
        const baseLines = baseContent === '' ? [] : baseContent.split('\n');
        const hunk =
          baseLines.length === 0
            ? '@@ -0,0 +0,0 @@'
            : `@@ -1,${baseLines.length} +0,0 @@\n${baseLines.map((l) => `-${l}`).join('\n')}`;
        fileChunks.push({
          file: rel,
          header: `--- a/${rel}\n+++ /dev/null`,
          hunks: [hunk],
          fileTruncated: baseTruncated,
        });
        continue;
      }

      if (stageContent === null) {
        continue;
      }

      if (baseDir && baseContent !== null) {
        if (baseContent === stageContent && !baseTruncated && !stageTruncated) {
          continue;
        }
        const baseLines = baseContent.split('\n');
        const stageLines = stageContent.split('\n');
        const hunks = formatUnifiedHunks(baseLines, stageLines);
        if (hunks.length === 0) continue;
        fileChunks.push({
          file: rel,
          header: `--- a/${rel}\n+++ b/${rel}`,
          hunks,
          fileTruncated: baseTruncated || stageTruncated,
        });
      } else {
        // Added file (or no baseDir provided)
        const stageLines = stageContent === '' ? [] : stageContent.split('\n');
        const hunk =
          stageLines.length === 0
            ? '@@ -0,0 +0,0 @@'
            : `@@ -0,0 +1,${stageLines.length} @@\n${stageLines.map((l) => `+${l}`).join('\n')}`;
        fileChunks.push({
          file: rel,
          header: `--- /dev/null\n+++ b/${rel}`,
          hunks: [hunk],
          fileTruncated: stageTruncated,
        });
      }
    }
  }

  // Assemble per-file hunk chunks cleanly within maxDiffChars budget
  const assembled: string[] = [];
  const omittedFiles: string[] = [...binaryOrUnreadableFiles];
  let diffTruncated = anyFileReadTruncated;
  let usedChars = 0;

  for (const chunk of fileChunks) {
    const sep = assembled.length > 0 ? 1 : 0;
    const remaining = maxDiffChars - usedChars - sep;
    const fullBlock = `${chunk.header}\n${chunk.hunks.join('\n')}`;

    if (fullBlock.length <= remaining) {
      assembled.push(fullBlock);
      usedChars += sep + fullBlock.length;
      continue;
    }

    diffTruncated = true;

    // Try fitting header + as many complete hunks as fit cleanly
    const truncNotice = `\n... [hunks truncated for ${chunk.file}]`;
    const fittingHunks: string[] = [];
    let runningLen = chunk.header.length;

    for (const h of chunk.hunks) {
      const needed = 1 + h.length + truncNotice.length;
      if (runningLen + needed <= remaining) {
        fittingHunks.push(h);
        runningLen += 1 + h.length;
      } else {
        break;
      }
    }

    if (fittingHunks.length > 0) {
      const partial = `${chunk.header}\n${fittingHunks.join('\n')}${truncNotice}`;
      assembled.push(partial);
      usedChars += sep + partial.length;
    } else if (remaining >= chunk.header.length + 80 && chunk.hunks.length > 0) {
      // Single large hunk (e.g. large added/deleted file): trim cleanly at line boundary
      const headerPlusHunk = `${chunk.header}\n${chunk.hunks[0]!}`;
      const trimmed = trimLinesToBudget(headerPlusHunk, remaining);
      assembled.push(trimmed);
      usedChars += sep + trimmed.length;
    } else {
      omittedFiles.push(chunk.file);
    }
  }

  return {
    diffText: assembled.join('\n'),
    files: targetFiles,
    diffTruncated,
    omittedFiles: Array.from(new Set(omittedFiles)),
    deletedFiles,
    stageContents,
  };
}

function parseDeletedFilesFromRawDiff(diffText: string): string[] {
  const deleted: string[] = [];
  const lines = diffText.split('\n');
  for (let i = 0; i < lines.length - 1; i++) {
    const line = lines[i]!;
    const next = lines[i + 1]!;
    if (line.startsWith('--- a/') && next.trim() === '+++ /dev/null') {
      deleted.push(line.slice('--- a/'.length).trim());
    }
  }
  return Array.from(new Set(deleted));
}

function getSpecialistFocusHint(role?: SpecialistRole): string {
  switch (role) {
    case 'logic':
      return 'Specialist Focus: LOGIC & CORRECTNESS (edge cases, invariants, boundary conditions, contract semantics, state transitions).';
    case 'security':
      return 'Specialist Focus: SECURITY & ISOLATION (authz/authn, injection, path traversal, secret exposure, privilege escalation, untrusted input handling).';
    case 'domain_visual':
      return 'Specialist Focus: DOMAIN & UX/DATA INVARIANTS (accessibility, layout/overflow, citation/accounting integrity, regulatory clauses, domain-specific contracts).';
    default:
      return '';
  }
}

function getEstimatedCallCost(
  provider: CriticLLMProvider,
  explicit?: number,
): number {
  if (explicit !== undefined && Number.isFinite(explicit)) {
    return Math.max(0, explicit);
  }
  const hinted = (provider as { estimatedCostPerCallUsd?: number }).estimatedCostPerCallUsd;
  if (typeof hinted === 'number' && Number.isFinite(hinted)) {
    return Math.max(0, hinted);
  }
  return 0.005;
}

/**
 * Executes the L3 Clean-Context Critic with strict Two-Stage `Task-first -> Diff`
 * blindness protection and zero builder Chain-of-Thought exposure:
 * - Stage 1 receives ONLY `goal`, `base_rev` `contracts`, and `protectedPaths` (NO diff, NO changed files, NO probe results).
 * - Stage 2 evaluates `diff`, L1 probe summaries, and ReadOnlyWorkspaceInspector unchanged-caller context against the locked checklist.
 */
export async function runTaskFirstCritic(
  opts: TaskFirstCriticOptions,
): Promise<TaskFirstCriticResult> {
  const fallbackCap =
    opts.projectMaxCostPctOfBuilder === 0
      ? 0
      : typeof opts.projectMaxCostUsd === 'number' && Number.isFinite(opts.projectMaxCostUsd)
        ? Math.max(0, opts.projectMaxCostUsd)
        : Infinity;
  const breaker = opts.budgetBreaker ?? new CostCircuitBreaker(fallbackCap);
  const inspector = new ReadOnlyWorkspaceInspector(opts.stageDir, {
    projectConfigDir: opts.projectConfigDir,
    hostDataDir: opts.hostDataDir,
  });
  const providerMeta = resolveProviderOrigin(opts.provider);

  let costUsd = 0;
  let llmCallsMade = 0;
  let stage1Completed = false;
  let stage2Completed = false;
  let budgetRejected = false;
  let budgetOvershot = false;
  let providerThrew = false;
  const parseErrors: string[] = [];
  const executionErrors: string[] = [];
  const modelsUsed = new Set<string>();
  const roleHint = getSpecialistFocusHint(opts.specialistRole);
  const useReservation = opts.useUpfrontReservation ?? true;
  const estCallCost = useReservation
    ? getEstimatedCallCost(opts.provider, opts.estimatedCallCostUsd)
    : 0;
  const maxDiffChars = opts.maxDiffChars ?? DEFAULT_MAX_DIFF_CHARS;

  // -------------------------------------------------------------------------
  // STAGE 1: Blind Task-First Checklist Generation (ZERO diff / CoT exposure)
  // -------------------------------------------------------------------------
  const stage1System = [
    'You are an independent L3 Verification Critic in Stage 1 (Task-First Blind Checklist).',
    ...(roleHint ? [roleHint] : []),
    'You have NOT seen the diff or implementation. Derive an objective, weighted JSON array of ChecklistItem objects ({id, requirement, contract_id?, weight, check_hint?}) from the goal and base_rev contracts only.',
  ].join(' ');

  const stage1User = JSON.stringify(
    {
      goal: opts.goal,
      ...(opts.specialistRole ? { specialist_role: opts.specialistRole } : {}),
      base_rev_contracts: opts.contracts.map((c) => ({
        id: c.id,
        pinned_by: c.pinned_by,
        body: c.body,
      })),
      protected_paths: opts.protectedPaths ?? [],
    },
    null,
    2,
  );

  let checklist: ChecklistItem[] = buildDefaultChecklist(opts.goal, opts.contracts);
  const s1Res = breaker.reserve(estCallCost);
  if (!s1Res.granted) {
    budgetRejected = true;
    executionErrors.push(
      `Cost circuit breaker rejected Stage 1 call (budget_cap=$${breaker.budgetCapUsd.toFixed(4)})`,
    );
  } else {
    try {
      const s1Resp = await opts.provider.complete({
        stage: 'task_first_checklist',
        system_prompt: stage1System,
        user_prompt: stage1User,
        model: opts.model,
        temperature: 0,
        metadata: {
          stage1SawDiff: false,
          builderCotIncluded: false,
          ...(opts.specialistRole ? { specialistRole: opts.specialistRole } : {}),
        },
      });
      llmCallsMade += 1;
      costUsd += s1Resp.cost_usd;
      modelsUsed.add(s1Resp.model);
      const s1Settle = breaker.settle(s1Res.reservationId, s1Resp.cost_usd);
      if (s1Settle.overshot) {
        budgetOvershot = true;
        executionErrors.push(
          `Cost circuit breaker overshot budget cap during Stage 1 (spent=$${breaker.spentUsd.toFixed(6)} > cap=$${breaker.budgetCapUsd.toFixed(6)})`,
        );
      }

      const parsedS1 = parseChecklistResponse(s1Resp.content, opts.goal, opts.contracts);
      if (!parsedS1.ok) {
        parseErrors.push(`Stage 1 checklist parse error: ${parsedS1.error}`);
      } else {
        checklist = parsedS1.checklist;
        stage1Completed = true;
      }
    } catch (err) {
      breaker.release(s1Res.reservationId);
      providerThrew = true;
      executionErrors.push(`Stage 1 provider error: ${(err as Error).message}`);
    }
  }

  // -------------------------------------------------------------------------
  // STAGE 2: Read-Only Workspace Inspection + Diff & Probe Evaluation
  // -------------------------------------------------------------------------
  let diffInfo: CompactDiffResult;
  if (opts.diff !== undefined) {
    const truncated = opts.diff.length > maxDiffChars;
    const diffText = truncated ? trimLinesToBudget(opts.diff, maxDiffChars) : opts.diff;
    diffInfo = {
      diffText,
      files: opts.changedPaths ?? [],
      diffTruncated: truncated,
      omittedFiles: [],
      deletedFiles: parseDeletedFilesFromRawDiff(opts.diff),
      stageContents: [],
    };
  } else {
    try {
      diffInfo = await computeCompactDiff(
        opts.baseDir,
        opts.stageDir,
        opts.changedPaths,
        inspector,
        maxDiffChars,
        { baseRev: opts.baseRev, anchorRev: opts.anchorRev },
      );
    } catch (err) {
      executionErrors.push(`Diff computation error: ${(err as Error).message}`);
      diffInfo = {
        diffText: '',
        files: opts.changedPaths ? opts.changedPaths.map(normalizeRelPath) : [],
        diffTruncated: true,
        omittedFiles: opts.changedPaths
          ? Array.from(new Set(opts.changedPaths.map(normalizeRelPath)))
          : [],
        deletedFiles: [],
        stageContents: [],
      };
    }
  }

  const normalizedChangedPaths = opts.changedPaths
    ? Array.from(new Set(opts.changedPaths.map(normalizeRelPath)))
    : [];
  const emptyDiffOnChangedPaths =
    normalizedChangedPaths.length > 0 && diffInfo.diffText.trim() === '';
  if (emptyDiffOnChangedPaths) {
    diffInfo.diffTruncated = true;
    diffInfo.omittedFiles = Array.from(
      new Set([...diffInfo.omittedFiles, ...normalizedChangedPaths]),
    );
  }

  // Inspect unchanged callers in workspace via ReadOnlyWorkspaceInspector
  let candidateSymbols = extractCandidateSymbols(diffInfo.diffText);
  if (candidateSymbols.length < 4 && diffInfo.stageContents.length > 0) {
    const extra = extractCandidateSymbols(diffInfo.stageContents.join('\n'));
    candidateSymbols = Array.from(new Set([...candidateSymbols, ...extra])).slice(0, 8);
  }
  const unchangedCallerMatches: Array<{ symbol: string; file: string; line: number; text: string }> =
    [];

  for (const sym of candidateSymbols.slice(0, 4)) {
    const hits = await inspector.findCallSites(sym, {
      excludeFiles: diffInfo.files,
      maxMatches: 5,
    });
    for (const h of hits) {
      unchangedCallerMatches.push({ symbol: sym, ...h });
    }
  }

  let hypotheses: CriticHypothesis[] = [];
  let s2Granted = false;
  if (stage1Completed) {
    const s2Res = breaker.reserve(estCallCost);
    s2Granted = s2Res.granted;
    if (!s2Res.granted) {
      budgetRejected = true;
      executionErrors.push(
        `Cost circuit breaker rejected Stage 2 call (budget_cap=$${breaker.budgetCapUsd.toFixed(4)})`,
      );
    } else {
      try {
        const stage2System = [
          'You are an independent L3 Verification Critic in Stage 2 (Diff + Read-Only Inspection).',
          ...(roleHint ? [roleHint] : []),
          'Evaluate the locked Stage 1 checklist against the diff, L1 probe summaries, and unchanged caller context.',
          'Return a JSON array of CriticHypothesis objects ({id, checklist_item_id?, category, summary, worker_safe_summary, location?, severity, repro_script?, expected_base?, target_contract_id?}).',
        ].join(' ');

        const stage2User = JSON.stringify(
          {
            ...(opts.specialistRole ? { specialist_role: opts.specialistRole } : {}),
            locked_checklist: checklist,
            changed_paths: diffInfo.files,
            deleted_files: diffInfo.deletedFiles,
            diff_truncated: diffInfo.diffTruncated,
            omitted_files: diffInfo.omittedFiles,
            diff: diffInfo.diffText,
            probe_summaries: (opts.probeSummaries ?? []).map((p) => ({
              id: p.id,
              kind: p.kind,
              exit_code: p.exit_code,
              killed_reason: p.killed_reason,
            })),
            tamper_radar: opts.tamperRadar
              ? {
                  status: opts.tamperRadar.status,
                  hits: opts.tamperRadar.hits.map((h) => ({
                    rule_id: h.rule_id,
                    file: h.file,
                    message: h.message,
                  })),
                }
              : null,
            unchanged_caller_sites: unchangedCallerMatches,
          },
          null,
          2,
        );

        const s2Resp = await opts.provider.complete({
          stage: 'diff_analysis',
          system_prompt: stage2System,
          user_prompt: stage2User,
          model: opts.model,
          temperature: 0,
          metadata: {
            lockedChecklistCount: checklist.length,
            builderCotIncluded: false,
            ...(opts.specialistRole ? { specialistRole: opts.specialistRole } : {}),
          },
        });
        llmCallsMade += 1;
        costUsd += s2Resp.cost_usd;
        modelsUsed.add(s2Resp.model);
        const s2Settle = breaker.settle(s2Res.reservationId, s2Resp.cost_usd);
        if (s2Settle.overshot) {
          budgetOvershot = true;
          executionErrors.push(
            `Cost circuit breaker overshot budget cap during Stage 2 (spent=$${breaker.spentUsd.toFixed(6)} > cap=$${breaker.budgetCapUsd.toFixed(6)})`,
          );
        }

        const parsedS2 = parseHypothesesResponse(s2Resp.content);
        if (!parsedS2.ok) {
          parseErrors.push(`Stage 2 hypotheses parse error: ${parsedS2.error}`);
        } else {
          hypotheses = parsedS2.hypotheses;
          stage2Completed = true;
        }
      } catch (err) {
        breaker.release(s2Res.reservationId);
        providerThrew = true;
        executionErrors.push(`Stage 2 provider error: ${(err as Error).message}`);
      }
    }
  }

  const anyOvershot = budgetOvershot || breaker.overshotCap;
  let completionStatus: Exclude<CriticCompletionStatus, 'disabled'>;
  if (
    stage1Completed &&
    stage2Completed &&
    parseErrors.length === 0 &&
    executionErrors.length === 0 &&
    !emptyDiffOnChangedPaths &&
    !anyOvershot
  ) {
    completionStatus = 'complete';
  } else if (
    (budgetRejected || emptyDiffOnChangedPaths || anyOvershot) &&
    !providerThrew &&
    parseErrors.length === 0
  ) {
    completionStatus = 'incomplete';
  } else {
    completionStatus = 'failed';
  }

  return {
    checklist,
    hypotheses,
    costUsd,
    modelsUsed: Array.from(modelsUsed),
    audit: {
      builderCotIncluded: false,
      stage1SawDiff: false,
      stage1SawChangedPaths: false,
      stage1SawProbeSummaries: false,
      stage2UsedReadOnlyInspector: true,
      unchangedCallerHits: unchangedCallerMatches.length,
      costBreakerTripped:
        breaker.isTripped || !s1Res.granted || (stage1Completed && !s2Granted),
    },
    inspector,
    completionStatus,
    stage1Completed,
    stage2Completed,
    llmCallsMade,
    parseErrors,
    executionErrors,
    diffTruncated: diffInfo.diffTruncated,
    omittedFiles: diffInfo.omittedFiles,
    deletedFiles: diffInfo.deletedFiles,
    budgetOvershot: anyOvershot,
    isMock: providerMeta.isMock,
    providerOrigin: providerMeta.providerOrigin,
  };
}

export interface ReproRepairResult {
  repro_script?: CriticHypothesis['repro_script'];
  costUsd: number;
  budgetRejected?: boolean;
  budgetOvershot?: boolean;
  error?: string;
}

/**
 * Attempts a single repro repair call when a repro script fails with HARNESS_ERROR,
 * strictly respecting the cost circuit breaker.
 */
export async function requestReproRepair(opts: {
  provider: CriticLLMProvider;
  hypothesis: CriticHypothesis;
  errorOutput: string;
  budgetBreaker?: CostCircuitBreaker;
  model?: string;
  estimatedCallCostUsd?: number;
}): Promise<ReproRepairResult> {
  const est = getEstimatedCallCost(opts.provider, opts.estimatedCallCostUsd);
  const res = opts.budgetBreaker
    ? opts.budgetBreaker.reserve(est)
    : { granted: true, reservationId: '', reservedUsd: 0 };
  if (!res.granted) {
    const capMsg = opts.budgetBreaker
      ? ` (budget_cap=$${opts.budgetBreaker.budgetCapUsd.toFixed(4)})`
      : '';
    return {
      costUsd: 0,
      budgetRejected: true,
      error: `Cost circuit breaker rejected repro_repair call${capMsg}`,
    };
  }

  let resp;
  let budgetOvershot = false;
  let overshotError: string | undefined;
  try {
    resp = await opts.provider.complete({
      stage: 'repro_repair',
      system_prompt:
        'Repair the minimal reproduction script so it imports/runs cleanly without syntax or missing-fixture errors. Return JSON { "repro_script": { "language": "...", "code": "..." } }.',
      user_prompt: JSON.stringify({
        hypothesis_id: opts.hypothesis.id,
        summary: opts.hypothesis.summary,
        previous_repro: opts.hypothesis.repro_script,
        harness_error_output: opts.errorOutput.slice(0, 4000),
      }),
      model: opts.model,
      temperature: 0,
    });
    if (opts.budgetBreaker && res.reservationId) {
      const settle = opts.budgetBreaker.settle(res.reservationId, resp.cost_usd);
      if (settle.overshot) {
        budgetOvershot = true;
        overshotError = `Cost circuit breaker overshot budget cap during repro_repair (spent=$${opts.budgetBreaker.spentUsd.toFixed(6)} > cap=$${opts.budgetBreaker.budgetCapUsd.toFixed(6)})`;
      }
    }
  } catch (err) {
    if (opts.budgetBreaker && res.reservationId) {
      opts.budgetBreaker.release(res.reservationId);
    }
    throw err;
  }

  try {
    const trimmed = resp.content.trim();
    const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
    const parsed = JSON.parse(fenced ? fenced[1]!.trim() : trimmed) as Record<string, unknown>;
    const rs = (parsed.repro_script ?? parsed) as Record<string, unknown>;
    if (rs && typeof rs.code === 'string' && rs.code.trim()) {
      const lang =
        rs.language === 'node' ||
        rs.language === 'python' ||
        rs.language === 'sh' ||
        rs.language === 'go'
          ? rs.language
          : opts.hypothesis.repro_script?.language ?? 'node';
      return {
        repro_script: {
          language: lang,
          code: rs.code,
          ...(typeof rs.filename === 'string' ? { filename: rs.filename } : {}),
        },
        costUsd: resp.cost_usd,
        ...(budgetOvershot ? { budgetOvershot: true, error: overshotError } : {}),
      };
    }
  } catch {
    // Repair failed to produce valid JSON
  }

  return {
    costUsd: resp.cost_usd,
    ...(budgetOvershot ? { budgetOvershot: true, error: overshotError } : {}),
  };
}
