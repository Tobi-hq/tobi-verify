import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  closeSync,
  existsSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  readSync,
} from 'node:fs';
import { access, constants, stat } from 'node:fs/promises';
import { extname, join, relative, resolve, sep } from 'node:path';
import { promisify } from 'node:util';
import type { CoverageReport, FileDiffCoverage } from '../types/index.js';

const execFileAsync = promisify(execFile);

export class GitDiffError extends Error {
  readonly code: string;
  constructor(message: string, options?: { cause?: unknown; code?: string }) {
    super(message, options);
    this.name = 'GitDiffError';
    this.code = options?.code ?? 'ERR_GIT_DIFF';
  }
}

export type FileChangeKind = 'added' | 'modified' | 'deleted';

export interface ChangedFileEntry {
  relPath: string;
  kind: FileChangeKind;
  baseContent: string | null;
  stageContent: string | null;
  changedStageLines: number[]; // 1-indexed added/modified lines in stageContent
  isTest: boolean;
  isProductionCode: boolean;
  isBinary?: boolean;
  baseSha256?: string | null;
  stageSha256?: string | null;
}

/**
 * Validate that a snapshot directory exists, is readable, and is a directory.
 * Throws a descriptive Error if missing, unreadable, or not a directory.
 */
export async function validateSnapshotDirectory(dirPath: string, label: string): Promise<void> {
  let st;
  try {
    st = await stat(dirPath);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Snapshot directory for ${label} does not exist or cannot be accessed: ${dirPath} (${msg})`, {
      cause: err,
    });
  }
  if (!st.isDirectory()) {
    throw new Error(`Snapshot path for ${label} is not a directory: ${dirPath}`);
  }
  try {
    await access(dirPath, constants.R_OK);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Snapshot directory for ${label} is not readable: ${dirPath} (${msg})`, {
      cause: err,
    });
  }
}

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.venv',
  'venv',
]);

/**
 * Runtime ephemeral paths under `.tobi-verify/` that should be ignored during workspace diffing.
 * Policy files such as `.tobi-verify/verify.json` MUST NEVER be ignored.
 */
export function isIgnoredVerifyRelPath(relPath: string): boolean {
  const norm = normalizeRelPath(relPath);
  if (norm === '.tobi-verify/verify.json') return false;
  if (norm === '.tobi-verify/bundles' || norm.startsWith('.tobi-verify/bundles/')) return true;
  if (norm === '.tobi-verify/logs' || norm.startsWith('.tobi-verify/logs/')) return true;
  if (norm === '.tobi-verify/calibration.json') return true;
  if (norm.startsWith('.tobi-verify/') && norm.endsWith('.lock')) return true;
  return false;
}

const CODE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.kt',
  '.c',
  '.cc',
  '.cpp',
  '.h',
  '.hpp',
  '.rb',
  '.php',
]);

export function normalizeRelPath(p: string): string {
  return p.split(sep).join('/').replace(/^\.\//, '').replace(/^\/+/, '');
}

export function isTestFile(relPath: string): boolean {
  const p = normalizeRelPath(relPath).toLowerCase();
  const base = p.split('/').pop() ?? p;
  if (/(?:^|\/)__(?:tests|mocks)__\//.test(p)) return true;
  if (/(?:^|\/)(?:test|tests|testdata)\//.test(p)) return true;
  if (/\.(?:test|spec)\.[cm]?[jt]sx?$/.test(base)) return true;
  if (/^test_.*\.py$/.test(base) || /_test\.py$/.test(base)) return true;
  if (/_test\.go$/.test(base)) return true;
  return false;
}

export function isProductionCodeFile(relPath: string): boolean {
  if (isTestFile(relPath)) return false;
  const ext = extname(relPath).toLowerCase();
  return CODE_EXTENSIONS.has(ext);
}

function isBinaryBuffer(buf: Buffer): boolean {
  const len = Math.min(buf.length, 4096);
  for (let i = 0; i < len; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

const MAX_TEXT_ANALYSIS_BYTES = 2 * 1024 * 1024;

interface CollectedFileEntry {
  content: string | null;
  sha256: string;
  isBinary: boolean;
}

function hashLargeFileAndDetectBinary(fullPath: string): { sha256: string; isBinary: boolean } {
  const hash = createHash('sha256');
  const fd = openSync(fullPath, 'r');
  let isBinary = false;
  let checkedHeader = false;
  const buf = Buffer.allocUnsafe(64 * 1024);
  try {
    while (true) {
      const bytesRead = readSync(fd, buf, 0, buf.length, null);
      if (bytesRead === 0) break;
      const chunk = buf.subarray(0, bytesRead);
      if (!checkedHeader) {
        checkedHeader = true;
        isBinary = isBinaryBuffer(chunk);
      }
      hash.update(chunk);
    }
  } finally {
    closeSync(fd);
  }
  return { sha256: hash.digest('hex'), isBinary: true };
}

function collectFiles(rootDir: string): Map<string, CollectedFileEntry> {
  const result = new Map<string, CollectedFileEntry>();

  function walk(current: string): void {
    const entries = readdirSync(current, { withFileTypes: true });
    for (const entry of entries) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const fullPath = join(current, entry.name);
      const rel = normalizeRelPath(relative(rootDir, fullPath));
      if (isIgnoredVerifyRelPath(rel)) continue;
      let st;
      try {
        st = lstatSync(fullPath);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) {
        // Record symlink path marker without following outside root
        let linkTarget = '';
        try {
          linkTarget = readlinkSync(fullPath);
        } catch {
          linkTarget = '';
        }
        result.set(rel, {
          content: '',
          sha256: createHash('sha256').update(`symlink:${linkTarget}`).digest('hex'),
          isBinary: false,
        });
        continue;
      }
      if (st.isDirectory()) {
        walk(fullPath);
      } else if (st.isFile()) {
        if (st.size > MAX_TEXT_ANALYSIS_BYTES) {
          const { sha256 } = hashLargeFileAndDetectBinary(fullPath);
          result.set(rel, {
            content: null,
            sha256,
            isBinary: true,
          });
          continue;
        }
        const buf = readFileSync(fullPath);
        const sha256 = createHash('sha256').update(buf).digest('hex');
        if (isBinaryBuffer(buf)) {
          result.set(rel, {
            content: null,
            sha256,
            isBinary: true,
          });
          continue;
        }
        result.set(rel, {
          content: buf.toString('utf8'),
          sha256,
          isBinary: false,
        });
      }
    }
  }

  walk(rootDir);
  return result;
}

/**
 * Compute 1-indexed line numbers in `stageText` that were added or modified compared to `baseText`.
 */
export function computeChangedLineNumbers(baseText: string | null, stageText: string | null): number[] {
  if (stageText === null) return [];
  const stageLines = stageText.split(/\r?\n/);
  if (baseText === null) {
    return stageLines.map((_, idx) => idx + 1);
  }
  if (baseText === stageText) return [];

  const baseLines = baseText.split(/\r?\n/);
  const n = baseLines.length;
  const m = stageLines.length;

  // Trim common prefix & suffix first for speed
  let prefix = 0;
  while (prefix < n && prefix < m && baseLines[prefix] === stageLines[prefix]) {
    prefix++;
  }
  let suffix = 0;
  while (
    suffix < n - prefix &&
    suffix < m - prefix &&
    baseLines[n - 1 - suffix] === stageLines[m - 1 - suffix]
  ) {
    suffix++;
  }

  const bSlice = baseLines.slice(prefix, n - suffix);
  const sSlice = stageLines.slice(prefix, m - suffix);
  const bn = bSlice.length;
  const sm = sSlice.length;

  if (bn === 0) {
    const out: number[] = [];
    for (let j = 0; j < sm; j++) out.push(prefix + j + 1);
    return out;
  }
  if (sm === 0) return [];

  // Fallback for very large diffs to avoid O(N*M) memory explosion
  if (bn * sm > 2_000_000) {
    const baseSet = new Set(bSlice);
    const out: number[] = [];
    for (let j = 0; j < sm; j++) {
      if (!baseSet.has(sSlice[j])) {
        out.push(prefix + j + 1);
      }
    }
    return out;
  }

  // Standard LCS DP on trimmed middle slice
  const dp: Int32Array[] = Array.from({ length: bn + 1 }, () => new Int32Array(sm + 1));
  for (let i = bn - 1; i >= 0; i--) {
    for (let j = sm - 1; j >= 0; j--) {
      if (bSlice[i] === sSlice[j]) {
        dp[i][j] = 1 + dp[i + 1][j + 1];
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const matchedStage = new Set<number>();
  let i = 0;
  let j = 0;
  while (i < bn && j < sm) {
    if (bSlice[i] === sSlice[j]) {
      matchedStage.add(j);
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      i++;
    } else {
      j++;
    }
  }

  const changed: number[] = [];
  for (let idx = 0; idx < sm; idx++) {
    if (!matchedStage.has(idx)) {
      changed.push(prefix + idx + 1);
    }
  }
  return changed;
}

function isTrackableCodeLine(lineText: string | undefined): boolean {
  if (lineText === undefined) return false;
  const trimmed = lineText.trim();
  if (!trimmed) return false;
  if (trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('/*') || trimmed.startsWith('*')) {
    return false;
  }
  if (trimmed === '{' || trimmed === '}' || trimmed === '*/' || trimmed === ');') {
    return false;
  }
  return true;
}

function formatGitExecError(context: string, err: unknown): GitDiffError {
  const e = err as Error & { code?: string | number; killed?: boolean; signal?: string; stderr?: string | Buffer };
  const stderr = typeof e.stderr === 'string' ? e.stderr.trim() : Buffer.isBuffer(e.stderr) ? e.stderr.toString('utf8').trim() : '';
  const codeStr = e.code !== undefined ? `code=${String(e.code)}` : e.killed ? `killed=${e.signal ?? 'timeout'}` : '';
  const details = [codeStr, stderr || e.message].filter(Boolean).join(': ');
  return new GitDiffError(`${context}${details ? ` (${details})` : ''}`, {
    cause: err,
    code: typeof e.code === 'string' ? e.code : 'ERR_GIT_DIFF',
  });
}

function assertValidGitRevArg(rev: string, label: string): void {
  const trimmed = rev.trim();
  if (!trimmed || trimmed.startsWith('-')) {
    throw new GitDiffError(`Invalid git revision for ${label}: "${rev}"`);
  }
}

async function verifyGitRevision(repoDir: string, rev: string, label: string): Promise<void> {
  assertValidGitRevArg(rev, label);
  try {
    await execFileAsync(
      'git',
      ['-C', repoDir, 'rev-parse', '--verify', `${rev}^{tree}`],
      { timeout: 10_000, maxBuffer: 1024 * 1024 },
    );
  } catch (err) {
    throw formatGitExecError(`git rev-parse failed for ${label} "${rev}" in ${repoDir}`, err);
  }
}

/**
 * Read a file at a specific git revision using `git -c core.quotePath=false show <rev>:<relPath>`.
 * Distinguishes path-absent-in-rev (`{ exists: false }`) from invalid-rev or git errors (throws `GitDiffError`).
 */
export async function readFileAtGitRevision(
  repoDir: string,
  rev: string,
  relPath: string,
): Promise<{ exists: boolean; content?: string }> {
  await verifyGitRevision(repoDir, rev, 'revision');
  const normPath = normalizeRelPath(relPath);
  if (!normPath) {
    throw new GitDiffError(`Invalid relative path for git show: "${relPath}"`);
  }
  try {
    const res = await execFileAsync(
      'git',
      ['-C', repoDir, '-c', 'core.quotePath=false', 'show', `${rev}:${normPath}`],
      { timeout: 10_000, maxBuffer: 32 * 1024 * 1024, encoding: 'buffer' },
    );
    const buf = res.stdout as unknown as Buffer;
    return { exists: true, content: buf.toString('utf8') };
  } catch (err) {
    const e = err as Error & { code?: string | number; killed?: boolean; stderr?: string | Buffer };
    const stderr =
      typeof e.stderr === 'string'
        ? e.stderr
        : Buffer.isBuffer(e.stderr)
          ? e.stderr.toString('utf8')
          : '';
    if (
      !e.killed &&
      e.code === 128 &&
      /(?:does not exist in|exists on disk, but not in|path .+ not in)/i.test(stderr)
    ) {
      return { exists: false };
    }
    throw formatGitExecError(`git show failed for ${rev}:${normPath} in ${repoDir}`, err);
  }
}

async function gitShowFileInfo(
  repoDir: string,
  rev: string,
  relPath: string,
): Promise<CollectedFileEntry> {
  try {
    const res = await execFileAsync(
      'git',
      ['-C', repoDir, '-c', 'core.quotePath=false', 'show', `${rev}:${relPath}`],
      { timeout: 10_000, maxBuffer: 32 * 1024 * 1024, encoding: 'buffer' },
    );
    const buf = res.stdout as unknown as Buffer;
    const sha256 = createHash('sha256').update(buf).digest('hex');
    const isBinary = buf.length > MAX_TEXT_ANALYSIS_BYTES || isBinaryBuffer(buf);
    return {
      content: isBinary ? null : buf.toString('utf8'),
      sha256,
      isBinary,
    };
  } catch (err) {
    throw formatGitExecError(`git show failed for ${rev}:${relPath} in ${repoDir}`, err);
  }
}

function unescapeGitDiffHeaderPath(raw: string): string {
  if (raw.startsWith('"') && raw.endsWith('"') && raw.length >= 2) {
    const inner = raw.slice(1, -1);
    const bytes: number[] = [];
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i];
      if (ch !== '\\') {
        const encoded = Buffer.from(ch, 'utf8');
        for (const b of encoded) bytes.push(b);
        continue;
      }
      const next = inner[++i];
      if (next === undefined) break;
      if (next === 'n') bytes.push(10);
      else if (next === 'r') bytes.push(13);
      else if (next === 't') bytes.push(9);
      else if (next === 'b') bytes.push(8);
      else if (next === 'f') bytes.push(12);
      else if (next === 'a') bytes.push(7);
      else if (next === 'v') bytes.push(11);
      else if (next === '\\') bytes.push(92);
      else if (next === '"') bytes.push(34);
      else if (/[0-7]/.test(next)) {
        const oct = inner.slice(i, i + 3);
        if (/^[0-7]{3}$/.test(oct)) {
          bytes.push(parseInt(oct, 8));
          i += 2;
        } else {
          const encoded = Buffer.from(next, 'utf8');
          for (const b of encoded) bytes.push(b);
        }
      } else {
        const encoded = Buffer.from(next, 'utf8');
        for (const b of encoded) bytes.push(b);
      }
    }
    const unquoted = Buffer.from(bytes).toString('utf8');
    return normalizeRelPath(unquoted.startsWith('b/') ? unquoted.slice(2) : unquoted);
  }
  // Git appends a trailing tab on unquoted paths containing spaces
  const cleaned = raw.endsWith('\t') ? raw.slice(0, -1) : raw;
  return normalizeRelPath(cleaned.startsWith('b/') ? cleaned.slice(2) : cleaned);
}

async function computeGitDiffEntries(
  repoDir: string,
  baseRev: string,
  anchorRev: string,
): Promise<ChangedFileEntry[]> {
  await verifyGitRevision(repoDir, baseRev, 'baseRev');
  await verifyGitRevision(repoDir, anchorRev, 'anchorRev');

  let statusOut: string;
  let diffOut: string;
  try {
    ({ stdout: statusOut } = await execFileAsync(
      'git',
      [
        '-C',
        repoDir,
        '-c',
        'core.quotePath=false',
        'diff',
        '--name-status',
        '-z',
        '--no-renames',
        baseRev,
        anchorRev,
        '--',
      ],
      { timeout: 10_000, maxBuffer: 8 * 1024 * 1024, encoding: 'utf8' },
    ));
    ({ stdout: diffOut } = await execFileAsync(
      'git',
      [
        '-C',
        repoDir,
        '-c',
        'core.quotePath=false',
        'diff',
        '--unified=0',
        '--no-renames',
        baseRev,
        anchorRev,
        '--',
      ],
      { timeout: 10_000, maxBuffer: 16 * 1024 * 1024, encoding: 'utf8' },
    ));
  } catch (err) {
    throw formatGitExecError(`git diff failed for ${baseRev}..${anchorRev} in ${repoDir}`, err);
  }

  const lineMap = new Map<string, number[]>();
  let currentFile: string | null = null;
  for (const line of diffOut.split(/\r?\n/)) {
    if (line.startsWith('+++ b/') || line.startsWith('+++ "b/')) {
      currentFile = unescapeGitDiffHeaderPath(line.slice(4));
      if (!lineMap.has(currentFile)) lineMap.set(currentFile, []);
    } else if (line.startsWith('+++ /dev/null')) {
      currentFile = null;
    } else if (line.startsWith('@@ ') && currentFile) {
      const m = line.match(/\+(\d+)(?:,(\d+))?/);
      if (m) {
        const start = Number(m[1]);
        const count = m[2] !== undefined ? Number(m[2]) : 1;
        const arr = lineMap.get(currentFile)!;
        for (let k = 0; k < count; k++) arr.push(start + k);
      }
    }
  }

  const entries: ChangedFileEntry[] = [];
  const tokens = statusOut.split('\0');
  let idx = 0;
  while (idx < tokens.length) {
    const statusTok = tokens[idx++];
    if (!statusTok) continue;
    const code = statusTok[0];
    let rawPath: string | undefined;
    if (code === 'R' || code === 'C') {
      idx++; // skip old path defensively
      rawPath = tokens[idx++];
    } else {
      rawPath = tokens[idx++];
    }
    if (rawPath === undefined) break;

    const relPath = normalizeRelPath(rawPath);
    if (isIgnoredVerifyRelPath(relPath)) continue;
    const kind: FileChangeKind = code === 'A' ? 'added' : code === 'D' ? 'deleted' : 'modified';

    const baseInfo = kind !== 'added' ? await gitShowFileInfo(repoDir, baseRev, relPath) : null;
    const stageInfo = kind !== 'deleted' ? await gitShowFileInfo(repoDir, anchorRev, relPath) : null;
    const isBinary = Boolean(baseInfo?.isBinary || stageInfo?.isBinary);
    const baseContent = isBinary ? null : (baseInfo?.content ?? null);
    const stageContent = isBinary ? null : (stageInfo?.content ?? null);

    entries.push({
      relPath,
      kind,
      baseContent,
      stageContent,
      changedStageLines: isBinary
        ? []
        : (lineMap.get(relPath) ?? computeChangedLineNumbers(baseContent, stageContent)),
      isTest: isTestFile(relPath),
      isProductionCode: isProductionCodeFile(relPath),
      isBinary,
      baseSha256: baseInfo?.sha256 ?? null,
      stageSha256: stageInfo?.sha256 ?? null,
    });
  }
  return entries;
}

/**
 * Compute changed files and changed line numbers between `baseDir` and `stageDir`
 * (or via `git diff` if `baseDir === stageDir` and git revisions are provided).
 * Validates that both `baseDir` and `stageDir` exist, are readable, and are directories.
 * Throws `GitDiffError` if explicit git revisions are provided for git comparison and git fails.
 */
export async function computeWorkspaceDiff(opts: {
  baseDir: string;
  stageDir: string;
  baseRev?: string;
  anchorRev?: string;
}): Promise<ChangedFileEntry[]> {
  await validateSnapshotDirectory(opts.baseDir, 'baseDir');
  await validateSnapshotDirectory(opts.stageDir, 'stageDir');

  const sameDir = resolve(opts.baseDir) === resolve(opts.stageDir);
  if (sameDir && (opts.baseRev !== undefined || opts.anchorRev !== undefined)) {
    if (!opts.baseRev || !opts.anchorRev) {
      throw new GitDiffError('Both baseRev and anchorRev are required for git revision comparison');
    }
    return computeGitDiffEntries(opts.stageDir, opts.baseRev, opts.anchorRev);
  }

  const baseFiles = collectFiles(opts.baseDir);
  const stageFiles = collectFiles(opts.stageDir);
  const allPaths = new Set<string>([...baseFiles.keys(), ...stageFiles.keys()]);
  const entries: ChangedFileEntry[] = [];

  for (const relPath of [...allPaths].sort()) {
    const baseEntry = baseFiles.get(relPath) ?? null;
    const stageEntry = stageFiles.get(relPath) ?? null;
    if (
      baseEntry &&
      stageEntry &&
      baseEntry.sha256 === stageEntry.sha256 &&
      baseEntry.content === stageEntry.content
    ) {
      continue;
    }

    const kind: FileChangeKind =
      baseEntry === null ? 'added' : stageEntry === null ? 'deleted' : 'modified';
    const isBinary = Boolean(baseEntry?.isBinary || stageEntry?.isBinary);
    const baseContent = isBinary ? null : (baseEntry?.content ?? null);
    const stageContent = isBinary ? null : (stageEntry?.content ?? null);

    entries.push({
      relPath,
      kind,
      baseContent,
      stageContent,
      changedStageLines: isBinary ? [] : computeChangedLineNumbers(baseContent, stageContent),
      isTest: isTestFile(relPath),
      isProductionCode: isProductionCodeFile(relPath),
      isBinary,
      baseSha256: baseEntry?.sha256 ?? null,
      stageSha256: stageEntry?.sha256 ?? null,
    });
  }

  return entries;
}

export interface ParsedCoverageMap {
  coveredByFile: Map<string, Set<number>>;
  instrumentedByFile: Map<string, Set<number>>;
}

/**
 * Parse LCOV (`lcov.info`), Go (`cover.out`), or JSON (`{ [path]: number[] }`) coverage artifacts.
 */
export function parseCoverageArtifact(rawContent: string): ParsedCoverageMap {
  const coveredByFile = new Map<string, Set<number>>();
  const instrumentedByFile = new Map<string, Set<number>>();

  const addLine = (file: string, line: number, covered: boolean) => {
    const norm = normalizeRelPath(file);
    if (!instrumentedByFile.has(norm)) instrumentedByFile.set(norm, new Set());
    instrumentedByFile.get(norm)!.add(line);
    if (covered) {
      if (!coveredByFile.has(norm)) coveredByFile.set(norm, new Set());
      coveredByFile.get(norm)!.add(line);
    }
  };

  const trimmed = rawContent.trim();
  if (!trimmed) return { coveredByFile, instrumentedByFile };

  // 1. JSON format: { "src/a.ts": [1, 2, 3] } or { "files": { ... } }
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      const obj =
        parsed.files && typeof parsed.files === 'object' && !Array.isArray(parsed.files)
          ? (parsed.files as Record<string, unknown>)
          : parsed;
      for (const [filePath, val] of Object.entries(obj)) {
        if (Array.isArray(val)) {
          for (const ln of val) {
            if (typeof ln === 'number' && Number.isFinite(ln)) {
              addLine(filePath, ln, true);
            }
          }
        } else if (val && typeof val === 'object') {
          const rec = val as Record<string, unknown>;
          if (Array.isArray(rec.covered)) {
            for (const ln of rec.covered) {
              if (typeof ln === 'number') addLine(filePath, ln, true);
            }
          }
          if (Array.isArray(rec.uncovered)) {
            for (const ln of rec.uncovered) {
              if (typeof ln === 'number') addLine(filePath, ln, false);
            }
          }
        }
      }
      return { coveredByFile, instrumentedByFile };
    } catch {
      // Fall through
    }
  }

  // 2. Go cover.out format: `mode: set` / `pkg/file.go:10.2,15.3 2 1`
  if (/^mode:\s*\w+/m.test(trimmed)) {
    for (const line of trimmed.split(/\r?\n/)) {
      const m = line.match(/^(.+?):(\d+)\.\d+,(\d+)\.\d+\s+\d+\s+(\d+)$/);
      if (!m) continue;
      const file = m[1];
      const startLine = Number(m[2]);
      const endLine = Number(m[3]);
      const count = Number(m[4]);
      for (let ln = startLine; ln <= endLine; ln++) {
        addLine(file, ln, count > 0);
      }
    }
    return { coveredByFile, instrumentedByFile };
  }

  // 3. LCOV format: `SF:<path>`, `DA:<line>,<hits>`, `end_of_record`
  let currentFile: string | null = null;
  for (const line of trimmed.split(/\r?\n/)) {
    if (line.startsWith('SF:')) {
      currentFile = line.slice(3).trim();
    } else if (line.startsWith('DA:') && currentFile) {
      const [lnStr, hitStr] = line.slice(3).split(',');
      const ln = Number(lnStr);
      const hits = Number(hitStr);
      if (Number.isFinite(ln) && Number.isFinite(hits)) {
        addLine(currentFile, ln, hits > 0);
      }
    } else if (line.startsWith('end_of_record')) {
      currentFile = null;
    }
  }

  return { coveredByFile, instrumentedByFile };
}

function resolveCoverageForFile(
  relPath: string,
  covMap: ParsedCoverageMap,
  stageDir: string,
): { covered: Set<number>; instrumented: Set<number> } {
  const normRel = normalizeRelPath(relPath);
  const absNorm = normalizeRelPath(resolve(stageDir, relPath));

  const findMatch = (map: Map<string, Set<number>>): Set<number> | undefined => {
    if (map.has(normRel)) return map.get(normRel);
    if (map.has(absNorm)) return map.get(absNorm);
    for (const [k, v] of map.entries()) {
      if (k.endsWith(`/${normRel}`) || normRel.endsWith(`/${k}`)) {
        return v;
      }
    }
    return undefined;
  };

  return {
    covered: findMatch(covMap.coveredByFile) ?? new Set<number>(),
    instrumented: findMatch(covMap.instrumentedByFile) ?? new Set<number>(),
  };
}

/**
 * Audit diff-line coverage across changed non-test production code files.
 */
export function auditDiffCoverage(opts: {
  stageDir: string;
  changedEntries: ChangedFileEntry[];
  coverageArtifactPath?: string;
  coverageData?: Record<string, number[]>;
}): CoverageReport {
  const changedFiles = opts.changedEntries.map((e) => e.relPath);
  let parsedCov: ParsedCoverageMap | null = null;

  if (opts.coverageData) {
    parsedCov = parseCoverageArtifact(JSON.stringify(opts.coverageData));
  } else {
    const candidatePaths = opts.coverageArtifactPath
      ? [opts.coverageArtifactPath]
      : [
          join(opts.stageDir, 'lcov.info'),
          join(opts.stageDir, 'coverage', 'lcov.info'),
          join(opts.stageDir, 'cover.out'),
          join(opts.stageDir, 'coverage.json'),
        ];

    for (const p of candidatePaths) {
      if (existsSync(p)) {
        try {
          parsedCov = parseCoverageArtifact(readFileSync(p, 'utf8'));
          break;
        } catch {
          // try next
        }
      }
    }
  }

  const files: Record<string, FileDiffCoverage> = {};
  const zeroCoverageProductionFiles: string[] = [];

  if (!parsedCov) {
    for (const entry of opts.changedEntries) {
      if (!entry.isProductionCode || entry.stageContent === null) continue;
      const lines = entry.stageContent.split(/\r?\n/);
      const trackable = entry.changedStageLines.filter((ln) => isTrackableCodeLine(lines[ln - 1]));
      files[entry.relPath] = {
        file: entry.relPath,
        changedLines: trackable,
        coveredLines: [],
        uncoveredLines: trackable,
        coveragePct: null,
      };
    }
    return {
      diff_line_coverage_pct: null,
      changedFiles,
      files,
      zeroCoverageProductionFiles: [],
    };
  }

  let totalTrackable = 0;
  let totalCovered = 0;

  for (const entry of opts.changedEntries) {
    if (!entry.isProductionCode || entry.stageContent === null) continue;
    const lines = entry.stageContent.split(/\r?\n/);
    const { covered, instrumented } = resolveCoverageForFile(entry.relPath, parsedCov, opts.stageDir);

    const trackable = entry.changedStageLines.filter((ln) => {
      if (!isTrackableCodeLine(lines[ln - 1])) return false;
      if (instrumented.size > 0 && !instrumented.has(ln)) {
        // If coverage tool instrumented specific lines in this file, prefer instrumented lines if any overlap
        return entry.changedStageLines.some((c) => instrumented.has(c)) ? false : true;
      }
      return true;
    });

    if (trackable.length === 0) continue;

    const coveredLines = trackable.filter((ln) => covered.has(ln));
    const uncoveredLines = trackable.filter((ln) => !covered.has(ln));
    const coveragePct = Number(((coveredLines.length / trackable.length) * 100).toFixed(1));

    files[entry.relPath] = {
      file: entry.relPath,
      changedLines: trackable,
      coveredLines,
      uncoveredLines,
      coveragePct,
    };

    totalTrackable += trackable.length;
    totalCovered += coveredLines.length;

    if (coveredLines.length === 0) {
      zeroCoverageProductionFiles.push(entry.relPath);
    }
  }

  const diff_line_coverage_pct =
    totalTrackable > 0 ? Number(((totalCovered / totalTrackable) * 100).toFixed(1)) : null;

  return {
    diff_line_coverage_pct,
    changedFiles,
    files,
    zeroCoverageProductionFiles,
  };
}
