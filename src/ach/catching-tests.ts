import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { CleanroomRunner } from '../sandbox/index.js';
import { detectLanguage } from '../tamper/ast-engine.js';
import { normalizeRelPath } from '../tamper/coverage.js';
import type {
  AchResult,
  BaselineTestStatus,
  CatchingTestResult,
  CleanroomExecOptions,
  CleanroomExecResult,
  MutantSpec,
  RevisitTriggerState,
} from '../types/index.js';
import { filterEquivalentMutants } from './equiv-filter.js';
import { generateDiffMutants, type GeneratedMutant } from './mutator.js';
import { applyRubFakeFilter } from './rubfake.js';

export interface AchPipelineOptions {
  baseDir?: string;
  stageDir: string;
  baseRev?: string;
  anchorRev?: string;
  changedPaths?: string[];
  testCommand?: string;
  testArgs?: string[];
  allowUnsandboxed?: boolean;
  timeoutMs?: number;
  maxMutantsPerFile?: number;
  maxTotalMutants?: number;
  expandedRubFake?: boolean;
  customRubFakePatterns?: Array<string | RegExp>;
  revisitTriggers?: RevisitTriggerState;
  execFn?: (opts: CleanroomExecOptions) => Promise<CleanroomExecResult>;
  synthesizeCatchingTests?: boolean;
  synthesizeCatchingTestFn?: (mutant: MutantSpec) => string;
}

const SKIP_COPY_DIRS = new Set(['.git', '.tobi-verify', '__pycache__', '.pytest_cache']);
const SKIP_DISCOVER_DIRS = new Set(['.git', '.tobi-verify', 'node_modules', '__pycache__', '.pytest_cache']);
const MAX_NODE_MODULES_FILES = 5000;
const MAX_NODE_MODULES_BYTES = 50 * 1024 * 1024; // 50 MiB
const MODULE_LOAD_ERROR_RE =
  /ERR_MODULE_NOT_FOUND|Cannot find package\b|Cannot find module\b|ModuleNotFoundError\b/;

interface CopyTreeState {
  nodeModulesFiles: number;
  nodeModulesBytes: number;
  nodeModulesTruncated: boolean;
  skippedSymlinkInNodeModules: boolean;
}

function copyWorkspaceTree(
  srcDir: string,
  destDir: string,
  state?: CopyTreeState,
  inNodeModules = false,
): CopyTreeState {
  const copyState: CopyTreeState = state ?? {
    nodeModulesFiles: 0,
    nodeModulesBytes: 0,
    nodeModulesTruncated: false,
    skippedSymlinkInNodeModules: false,
  };
  mkdirSync(destDir, { recursive: true });
  const entries = readdirSync(srcDir, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name),
  );
  for (const entry of entries) {
    if (SKIP_COPY_DIRS.has(entry.name)) continue;
    const entryInNodeModules = inNodeModules || entry.name === 'node_modules';
    const srcPath = join(srcDir, entry.name);
    const destPath = join(destDir, entry.name);
    let st;
    try {
      st = lstatSync(srcPath);
    } catch {
      continue;
    }
    if (st.isSymbolicLink()) {
      if (entryInNodeModules) {
        copyState.skippedSymlinkInNodeModules = true;
      }
      continue;
    }
    if (st.isFIFO() || st.isSocket() || st.isBlockDevice() || st.isCharacterDevice()) {
      continue;
    }
    if (st.isDirectory()) {
      if (
        entryInNodeModules &&
        (copyState.nodeModulesFiles >= MAX_NODE_MODULES_FILES ||
          copyState.nodeModulesBytes >= MAX_NODE_MODULES_BYTES)
      ) {
        copyState.nodeModulesTruncated = true;
        continue;
      }
      copyWorkspaceTree(srcPath, destPath, copyState, entryInNodeModules);
    } else if (st.isFile()) {
      if (entryInNodeModules) {
        if (
          copyState.nodeModulesFiles >= MAX_NODE_MODULES_FILES ||
          copyState.nodeModulesBytes + st.size > MAX_NODE_MODULES_BYTES
        ) {
          copyState.nodeModulesTruncated = true;
          continue;
        }
        copyState.nodeModulesFiles += 1;
        copyState.nodeModulesBytes += st.size;
      }
      try {
        copyFileSync(srcPath, destPath);
      } catch {
        if (entryInNodeModules) {
          copyState.nodeModulesTruncated = true;
        }
      }
    }
  }
  return copyState;
}

const SAFE_NPM_PACKAGE_NAME_RE = /^(?:@[A-Za-z0-9._-]+\/)?[A-Za-z0-9._-]+$/;

function isStrictlyInsideDir(parentDir: string, childPath: string): boolean {
  const rel = relative(parentDir, childPath);
  return rel.length > 0 && rel !== '.' && !rel.startsWith('..') && !isAbsolute(rel);
}

function readPackageJsonObject(pkgJsonPath: string): Record<string, unknown> | null {
  if (!existsSync(pkgJsonPath)) return null;
  try {
    if (!lstatSync(pkgJsonPath).isFile()) return null;
    const parsed = JSON.parse(readFileSync(pkgJsonPath, 'utf8')) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Ignore unreadable or invalid package.json
  }
  return null;
}

export interface MaterializeLocalFileDependenciesOptions {
  overwriteExisting?: boolean;
}

function pathEntryExists(targetPath: string): boolean {
  try {
    lstatSync(targetPath);
    return true;
  } catch {
    return false;
  }
}

function materializeLocalFileDependenciesWithState(
  workspaceDir: string,
  opts: MaterializeLocalFileDependenciesOptions | undefined,
  copyState: CopyTreeState,
): string[] {
  const manifest = readPackageJsonObject(join(workspaceDir, 'package.json'));
  if (!manifest) return [];

  let realRoot: string;
  try {
    realRoot = realpathSync(workspaceDir);
  } catch {
    return [];
  }

  const absRoot = resolve(workspaceDir);
  const nodeModulesRoot = resolve(workspaceDir, 'node_modules');
  try {
    if (pathEntryExists(nodeModulesRoot) && lstatSync(nodeModulesRoot).isSymbolicLink()) {
      return [];
    }
  } catch {
    return [];
  }

  const overwriteExisting = opts?.overwriteExisting === true;
  const materialized: string[] = [];

  for (const section of ['dependencies', 'devDependencies', 'optionalDependencies'] as const) {
    const depsObj = manifest[section];
    if (!depsObj || typeof depsObj !== 'object' || Array.isArray(depsObj)) continue;

    for (const [pkgName, rawSpec] of Object.entries(depsObj as Record<string, unknown>)) {
      if (typeof rawSpec !== 'string' || !rawSpec.startsWith('file:')) continue;
      if (!SAFE_NPM_PACKAGE_NAME_RE.test(pkgName) || pkgName.includes('..')) continue;

      const destPkgDir = resolve(nodeModulesRoot, pkgName);
      if (!isStrictlyInsideDir(nodeModulesRoot, destPkgDir)) continue;

      const scopeDir = dirname(destPkgDir);
      if (scopeDir !== nodeModulesRoot) {
        try {
          if (pathEntryExists(scopeDir) && lstatSync(scopeDir).isSymbolicLink()) continue;
        } catch {
          continue;
        }
      }

      const rawTarget = rawSpec.slice('file:'.length).trim();
      if (!rawTarget || isAbsolute(rawTarget)) continue;

      const resolvedTarget = resolve(workspaceDir, rawTarget);
      if (!isStrictlyInsideDir(absRoot, resolvedTarget)) continue;
      if (
        resolvedTarget === destPkgDir ||
        isStrictlyInsideDir(destPkgDir, resolvedTarget) ||
        isStrictlyInsideDir(resolvedTarget, destPkgDir)
      ) {
        continue;
      }
      if (!existsSync(resolvedTarget)) continue;

      try {
        const st = lstatSync(resolvedTarget);
        if (st.isSymbolicLink() || !st.isDirectory()) continue;
        const realTarget = realpathSync(resolvedTarget);
        if (!isStrictlyInsideDir(realRoot, realTarget)) continue;
      } catch {
        continue;
      }

      if (pathEntryExists(destPkgDir)) {
        if (!overwriteExisting) continue;
        rmSync(destPkgDir, { recursive: true, force: true });
      }

      copyWorkspaceTree(resolvedTarget, destPkgDir, copyState, true);
      materialized.push(pkgName);
    }
  }

  return materialized;
}

/**
 * Materialize local `file:` dependencies declared in `workspaceDir/package.json` into
 * `workspaceDir/node_modules/<pkg>` using only files committed inside `workspaceDir`.
 * Rejects any path traversal or symlink escape outside `workspaceDir`.
 */
export function materializeLocalFileDependencies(
  workspaceDir: string,
  opts?: MaterializeLocalFileDependenciesOptions,
): string[] {
  const copyState: CopyTreeState = {
    nodeModulesFiles: 0,
    nodeModulesBytes: 0,
    nodeModulesTruncated: false,
    skippedSymlinkInNodeModules: false,
  };
  return materializeLocalFileDependenciesWithState(workspaceDir, opts, copyState);
}

function prepareAchWorkspaceCopy(srcDir: string, destDir: string): CopyTreeState {
  const copyState = copyWorkspaceTree(srcDir, destDir);
  materializeLocalFileDependenciesWithState(destDir, undefined, copyState);
  return copyState;
}

function extractMissingPackageSpecifiers(output: string): string[] {
  const specs: string[] = [];
  const seen = new Set<string>();
  const re = /Cannot find (?:package|module) ['"`]([^'"`]+)['"`]/g;
  for (const match of output.matchAll(re)) {
    const raw = match[1]?.trim() ?? '';
    if (!raw || raw.startsWith('.') || raw.startsWith('/') || raw.startsWith('node:') || raw.startsWith('file:')) {
      continue;
    }
    let pkgName: string;
    if (raw.startsWith('@')) {
      const parts = raw.split('/');
      if (parts.length < 2) continue;
      pkgName = `${parts[0]}/${parts[1]}`;
    } else {
      pkgName = raw.split('/')[0] ?? '';
    }
    if (!SAFE_NPM_PACKAGE_NAME_RE.test(pkgName) || pkgName.includes('..')) continue;
    if (!seen.has(pkgName)) {
      seen.add(pkgName);
      specs.push(pkgName);
    }
  }
  return specs;
}

function findUninstalledDeclaredPackage(tempDir: string, output: string): string | null {
  if (/AssertionError|Assertion failed|ERR_ASSERTION/i.test(output)) {
    return null;
  }
  const manifest = readPackageJsonObject(join(tempDir, 'package.json'));
  if (!manifest) return null;

  const declared = new Set<string>();
  for (const section of [
    'dependencies',
    'devDependencies',
    'peerDependencies',
    'optionalDependencies',
  ] as const) {
    const depsObj = manifest[section];
    if (!depsObj || typeof depsObj !== 'object' || Array.isArray(depsObj)) continue;
    for (const pkgName of Object.keys(depsObj as Record<string, unknown>)) {
      declared.add(pkgName);
    }
  }

  for (const pkgName of extractMissingPackageSpecifiers(output)) {
    if (!declared.has(pkgName)) continue;
    const installedPath = resolve(tempDir, 'node_modules', pkgName);
    if (!existsSync(installedPath)) {
      return pkgName;
    }
  }
  return null;
}

function discoverTestFiles(rootDir: string): {
  nodeTests: string[];
  pythonTests: string[];
  goTests: string[];
} {
  const nodeTests: string[] = [];
  const pythonTests: string[] = [];
  const goTests: string[] = [];

  function walk(cur: string): void {
    if (!existsSync(cur)) return;
    for (const entry of readdirSync(cur, { withFileTypes: true })) {
      if (SKIP_DISCOVER_DIRS.has(entry.name)) continue;
      const full = join(cur, entry.name);
      let st;
      try {
        st = lstatSync(full);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        walk(full);
      } else if (st.isFile()) {
        const rel = relative(rootDir, full).split(sep).join('/');
        if (/\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(entry.name)) {
          nodeTests.push(rel);
        } else if (/^test_.*\.py$|_test\.py$/i.test(entry.name)) {
          pythonTests.push(rel);
        } else if (/_test\.go$/i.test(entry.name)) {
          goTests.push(rel);
        }
      }
    }
  }

  walk(rootDir);
  return { nodeTests, pythonTests, goTests };
}

function resolvePythonBinary(): string {
  for (const c of [
    '/Library/Frameworks/Python.framework/Versions/Current/bin/python3',
    '/opt/homebrew/bin/python3',
    '/usr/local/bin/python3',
    '/usr/bin/python3',
  ]) {
    if (existsSync(c)) return c;
  }
  return 'python3';
}

function resolveGoBinary(): string {
  for (const c of ['/usr/local/go/bin/go', '/opt/homebrew/bin/go', '/usr/bin/go']) {
    if (existsSync(c)) return c;
  }
  return 'go';
}

function resolveDefaultTestRunner(stageDir: string): { command: string; args: string[]; hasTests: boolean } {
  const discovered = discoverTestFiles(stageDir);
  if (discovered.nodeTests.length > 0) {
    return { command: process.execPath, args: ['--test', ...discovered.nodeTests], hasTests: true };
  }
  if (discovered.pythonTests.length > 0) {
    return { command: resolvePythonBinary(), args: ['-m', 'unittest', ...discovered.pythonTests], hasTests: true };
  }
  if (discovered.goTests.length > 0) {
    return { command: resolveGoBinary(), args: ['test', './...'], hasTests: true };
  }
  return { command: process.execPath, args: ['--test'], hasTests: false };
}

/**
 * Synthesize a targeted deterministic catching-test candidate for a survived mutant.
 * Templates are intentionally non-vacuous: they fail if the target module/symbol is missing
 * and require explicit behavioral verification (`pass(head_rev) && fail(mutant)`) before
 * being promoted from `candidate` to `verified_catching`.
 */
export function synthesizeCatchingTestForMutant(mutant: MutantSpec): string {
  const lang = detectLanguage(mutant.file);
  const relFile = normalizeRelPath(mutant.file);
  const hasNamedSymbol = Boolean(mutant.symbol && mutant.symbol !== '<module>' && mutant.symbol !== '<package>');
  const sym = hasNamedSymbol ? mutant.symbol! : 'targetFn';

  if (lang === 'python') {
    const lines = [
      `# Synthesized catching test candidate for ${mutant.id} (${mutant.kind})`,
      `import importlib.util`,
      `import os`,
      `import unittest`,
      ``,
      `class TestCatch_${mutant.line}(unittest.TestCase):`,
      `    def test_kill_${mutant.kind}_line_${mutant.line}(self):`,
      `        target_path = os.path.join(os.getcwd(), ${JSON.stringify(relFile)})`,
      `        self.assertTrue(os.path.isfile(target_path), f"Missing target module: {target_path}")`,
      `        spec = importlib.util.spec_from_file_location("tobi_ach_target", target_path)`,
      `        self.assertIsNotNone(spec, "Failed to create module spec")`,
      `        self.assertIsNotNone(spec.loader, "Missing module loader")`,
      `        mod = importlib.util.module_from_spec(spec)`,
      `        spec.loader.exec_module(mod)`,
    ];
    if (hasNamedSymbol) {
      lines.push(
        `        fn = getattr(mod, ${JSON.stringify(sym)}, None)`,
        `        self.assertTrue(callable(fn), ${JSON.stringify(`Missing callable symbol '${sym}' in ${relFile}`)})`,
      );
    }
    lines.push(
      `        # Unverified candidate: replace with concrete oracle differentiating '${mutant.original_snippet}' vs '${mutant.mutated_snippet}'`,
      `        self.fail(${JSON.stringify(`Unverified candidate catching test for ${mutant.id} (${sym} at ${relFile}:${mutant.line})`)})`,
    );
    return lines.join('\n');
  }

  if (lang === 'go') {
    return [
      `// Synthesized catching test candidate for ${mutant.id} (${mutant.kind})`,
      `package main`,
      ``,
      `import "testing"`,
      ``,
      `func TestCatch_${mutant.line}_${mutant.kind}(t *testing.T) {`,
      `	// Unverified candidate: differentiate '${mutant.original_snippet}' vs '${mutant.mutated_snippet}' in ${sym}`,
      `	t.Fatalf("Unverified candidate catching test for ${mutant.id} (%s at %s:%d)", ${JSON.stringify(sym)}, ${JSON.stringify(relFile)}, ${mutant.line})`,
      `}`,
    ].join('\n');
  }

  const importPath = `./${relFile}`;
  const jsLines = [
    `// Synthesized catching test candidate for ${mutant.id} (${mutant.kind})`,
    `import test from 'node:test';`,
    `import assert from 'node:assert/strict';`,
    `import * as mod from ${JSON.stringify(importPath)};`,
    ``,
    `test(${JSON.stringify(`kills ${mutant.kind} mutant in ${sym} (${relFile}:${mutant.line})`)}, () => {`,
    `  // Expected ${JSON.stringify(mutant.original_snippet)}, mutated ${JSON.stringify(mutant.mutated_snippet)}`,
    `  assert.ok(mod, ${JSON.stringify(`Module ${relFile} must load cleanly`)});`,
  ];
  if (hasNamedSymbol) {
    jsLines.push(
      `  const target = mod[${JSON.stringify(sym)}];`,
      `  assert.strictEqual(typeof target, 'function', ${JSON.stringify(`Target symbol '${sym}' must be exported as a function in ${relFile}`)});`,
    );
  }
  jsLines.push(
    `  assert.fail(${JSON.stringify(`Unverified candidate catching test for ${mutant.id} (${sym} at ${relFile}:${mutant.line})`)});`,
    `});`,
  );
  return jsLines.join('\n');
}

export interface VerifyCatchingTestOptions {
  stageDir: string;
  mutant: GeneratedMutant;
  testCode: string;
  allowUnsandboxed?: boolean;
  timeoutMs?: number;
  execFn?: (opts: CleanroomExecOptions) => Promise<CleanroomExecResult>;
}

export interface VerifyCatchingTestOutcome {
  head_rev_passed: boolean;
  mutant_failed: boolean;
  verified: boolean;
  classification: 'verified_catching' | 'candidate';
  duration_ms: number;
  stdout_preview: string;
  stderr_preview: string;
  timed_out: boolean;
}

function getCandidateRunnerSpec(
  mutantFile: string,
  testCode: string,
): { relTestPath: string; command: string; args: string[] } {
  const lang = detectLanguage(mutantFile);
  if (lang === 'python') {
    return {
      relTestPath: 'test_tobi_ach_candidate.py',
      command: resolvePythonBinary(),
      args: ['-m', 'unittest', 'test_tobi_ach_candidate.py'],
    };
  }
  if (lang === 'go') {
    const dir = dirname(normalizeRelPath(mutantFile));
    const relTestPath = dir === '.' ? 'tobi_ach_candidate_test.go' : `${dir}/tobi_ach_candidate_test.go`;
    const pkgTarget = dir === '.' ? '.' : `./${dir}`;
    return {
      relTestPath,
      command: resolveGoBinary(),
      args: ['test', pkgTarget],
    };
  }
  const needsTsExtension =
    mutantFile.endsWith('.ts') &&
    /(?:\bas\s+Record<|:\s*(?:string|number|boolean|unknown|any)\b)/.test(testCode);
  const relTestPath = needsTsExtension ? '__tobi_ach_candidate.test.ts' : '__tobi_ach_candidate.test.mjs';
  return {
    relTestPath,
    command: process.execPath,
    args: ['--test', relTestPath],
  };
}

/**
 * Execute a synthesized candidate catching test inside Cleanroom against both
 * `head_rev` (`stageDir`) and the mutated workspace (`mutant.mutatedContent`).
 * Only `pass(head_rev) && fail(mutant)` qualifies as `verified_catching`.
 */
export async function verifyCatchingTestInCleanroom(
  opts: VerifyCatchingTestOptions,
): Promise<VerifyCatchingTestOutcome> {
  const start = Date.now();
  const execFn = opts.execFn ?? ((o: CleanroomExecOptions) => CleanroomRunner.exec(o));
  const timeoutMs = opts.timeoutMs ?? 15_000;
  const spec = getCandidateRunnerSpec(opts.mutant.file, opts.testCode);

  let headPassed = false;
  let headStdout = '';
  let headStderr = '';
  const headTempDir = mkdtempSync(join(tmpdir(), 'tobi-ach-cand-head-'));
  try {
    prepareAchWorkspaceCopy(opts.stageDir, headTempDir);
    const candPath = join(headTempDir, spec.relTestPath);
    mkdirSync(dirname(candPath), { recursive: true });
    writeFileSync(candPath, opts.testCode, 'utf8');
    const headRes = await execFn({
      workspaceDir: headTempDir,
      command: spec.command,
      args: spec.args,
      timeoutMs,
      allowUnsandboxed: opts.allowUnsandboxed,
    });
    headPassed = headRes.exit_code === 0 && !headRes.killed_reason;
    headStdout = headRes.stdout;
    headStderr = headRes.stderr;
  } catch (err) {
    headPassed = false;
    headStderr = (err as Error).message;
  } finally {
    rmSync(headTempDir, { recursive: true, force: true });
  }

  let mutantFailed = false;
  let timedOut = false;
  let mutStdout = '';
  let mutStderr = '';
  const mutTempDir = mkdtempSync(join(tmpdir(), 'tobi-ach-cand-mut-'));
  try {
    prepareAchWorkspaceCopy(opts.stageDir, mutTempDir);
    const targetPath = join(mutTempDir, opts.mutant.file);
    mkdirSync(dirname(targetPath), { recursive: true });
    writeFileSync(targetPath, opts.mutant.mutatedContent, 'utf8');
    materializeLocalFileDependencies(mutTempDir, { overwriteExisting: true });
    const candPath = join(mutTempDir, spec.relTestPath);
    mkdirSync(dirname(candPath), { recursive: true });
    writeFileSync(candPath, opts.testCode, 'utf8');
    const mutRes = await execFn({
      workspaceDir: mutTempDir,
      command: spec.command,
      args: spec.args,
      timeoutMs,
      allowUnsandboxed: opts.allowUnsandboxed,
    });
    timedOut = mutRes.killed_reason === 'timeout';
    mutantFailed = !timedOut && mutRes.exit_code !== 0;
    mutStdout = mutRes.stdout;
    mutStderr = mutRes.stderr;
  } catch (err) {
    mutantFailed = false;
    mutStderr = (err as Error).message;
  } finally {
    rmSync(mutTempDir, { recursive: true, force: true });
  }

  const verified = headPassed && mutantFailed;
  return {
    head_rev_passed: headPassed,
    mutant_failed: mutantFailed,
    verified,
    classification: verified ? 'verified_catching' : 'candidate',
    duration_ms: Date.now() - start,
    stdout_preview: (headPassed ? mutStdout : headStdout).slice(0, 512),
    stderr_preview: (headPassed ? mutStderr : headStderr).slice(0, 512),
    timed_out: timedOut,
  };
}

function toPublicMutantSpec(m: GeneratedMutant): MutantSpec {
  return {
    id: m.id,
    file: m.file,
    ...(m.symbol ? { symbol: m.symbol } : {}),
    line: m.line,
    kind: m.kind,
    original_snippet: m.original_snippet,
    mutated_snippet: m.mutated_snippet,
    status: m.status,
    ...(m.suppression_reason ? { suppression_reason: m.suppression_reason } : {}),
    ...(m.catching_test ? { catching_test: m.catching_test } : {}),
    ...(m.duration_ms !== undefined ? { duration_ms: m.duration_ms } : {}),
  };
}

/**
 * Execute Phase B Post-Implementation ACH / JiTTests Pipeline:
 * 1. Diff-scoped AST mutant synthesis on changed non-test production files
 * 2. AST equivalence pre-filter (rejecting equivalent/comment-only/dead-code mutants)
 * 3. RubFake deterministic false-positive suppression (with Anti-Honk expanded mode)
 * 4. Cleanroom execution on isolated temp mutant copies (`pass(head_rev) && fail(mutant)`)
 * 5. Deterministic catching test synthesis for uncovered survivors
 */
export async function runAchPipeline(opts: AchPipelineOptions): Promise<AchResult> {
  const start = Date.now();
  const execFn = opts.execFn ?? ((o: CleanroomExecOptions) => CleanroomRunner.exec(o));
  const timeoutMs = opts.timeoutMs ?? 15_000;
  const expandedRubFake =
    opts.expandedRubFake ?? opts.revisitTriggers?.overrides.expanded_rubfake_exemptions ?? false;

  const { changedFiles, mutants: rawMutants } = await generateDiffMutants({
    baseDir: opts.baseDir,
    stageDir: opts.stageDir,
    baseRev: opts.baseRev,
    anchorRev: opts.anchorRev,
    changedPaths: opts.changedPaths,
    maxMutantsPerFile: opts.maxMutantsPerFile,
    maxTotalMutants: opts.maxTotalMutants,
  });

  if (rawMutants.length === 0) {
    return {
      enabled: true,
      changed_files: changedFiles,
      total_generated: 0,
      killed: 0,
      survived: 0,
      equivalent_filtered: 0,
      rubfake_suppressed: 0,
      timeout_errors: 0,
      mutation_score_pct: null,
      mutants: [],
      catching_tests: [],
      duration_ms: Date.now() - start,
      baseline_test_status: 'skipped',
    };
  }

  // Step 2: AST Equivalence Pre-Filter
  const { active: postEquiv, filtered: equivFiltered } = await filterEquivalentMutants(rawMutants);

  // Step 3: RubFake Deterministic Suppression Table
  const { active: activeMutants, suppressed: rubfakeSuppressed } = applyRubFakeFilter(postEquiv, {
    expandedExemptions: expandedRubFake,
    customPatterns: opts.customRubFakePatterns,
  });

  const runnerSpec = opts.testCommand
    ? { command: opts.testCommand, args: opts.testArgs ?? [], hasTests: true }
    : resolveDefaultTestRunner(opts.stageDir);

  const catchingTests: CatchingTestResult[] = [];
  const executedMutants: GeneratedMutant[] = [];
  let baselineTestStatus: BaselineTestStatus = 'skipped';
  let baselineTestExitCode: number | undefined;
  let baselineTestError: string | undefined;

  if (activeMutants.length > 0) {
    // Baseline verification on head_rev (stageDir)
    let headRevPassed = false;
    if (runnerSpec.hasTests) {
      const headBaseTemp = mkdtempSync(join(tmpdir(), 'tobi-ach-head-'));
      try {
        prepareAchWorkspaceCopy(opts.stageDir, headBaseTemp);
        const headRes = await execFn({
          workspaceDir: headBaseTemp,
          command: runnerSpec.command,
          args: runnerSpec.args,
          timeoutMs,
          allowUnsandboxed: opts.allowUnsandboxed,
        });
        baselineTestExitCode = headRes.exit_code;
        if (headRes.killed_reason) {
          baselineTestStatus = 'harness_error';
          baselineTestError = `Baseline test suite killed (${headRes.killed_reason})${
            headRes.stderr ? `: ${headRes.stderr.trim().slice(0, 300)}` : ''
          }`;
          headRevPassed = false;
        } else if (headRes.exit_code === 0) {
          baselineTestStatus = 'passed';
          headRevPassed = true;
        } else {
          const combined = `${headRes.stderr}\n${headRes.stdout}`;
          let isHarnessErr =
            headRes.exit_code === 126 ||
            headRes.exit_code === 127 ||
            (/^(?:SyntaxError|IndentationError):/m.test(combined) &&
              !/AssertionError|Assertion failed|not ok /i.test(combined)) ||
            (/command not found|No such file or directory/i.test(combined) &&
              !/AssertionError|Assertion failed|not ok /i.test(combined));
          let harnessErrorDetail: string | undefined;

          if (!isHarnessErr && MODULE_LOAD_ERROR_RE.test(combined)) {
            const uninstalledDeclaredPkg = findUninstalledDeclaredPackage(headBaseTemp, combined);
            if (uninstalledDeclaredPkg) {
              isHarnessErr = true;
              harnessErrorDetail = `Snapshot is missing installed dependency '${uninstalledDeclaredPkg}' declared in package.json (node_modules/${uninstalledDeclaredPkg} not present)`;
            } else {
              try {
                const origRes = await execFn({
                  workspaceDir: opts.stageDir,
                  command: runnerSpec.command,
                  args: runnerSpec.args,
                  timeoutMs,
                  allowUnsandboxed: opts.allowUnsandboxed,
                });
                if (!origRes.killed_reason && origRes.exit_code === 0) {
                  isHarnessErr = true;
                  const copyErrPreview = (headRes.stderr || headRes.stdout).trim().slice(0, 320);
                  harnessErrorDetail = `ACH isolated copy failed to load dependency while original stageDir passed (exit_code=0): ${copyErrPreview}`;
                }
              } catch {
                // Original stageDir could not execute in Cleanroom either; keep failed status.
              }
            }
          }

          baselineTestStatus = isHarnessErr ? 'harness_error' : 'failed';
          baselineTestError =
            harnessErrorDetail ??
            ((headRes.stderr || headRes.stdout).trim().slice(0, 512) ||
              `Baseline test suite exited with code ${headRes.exit_code}`);
          headRevPassed = false;
        }
      } catch (err) {
        baselineTestStatus = 'harness_error';
        baselineTestError = err instanceof Error ? err.message : String(err);
        headRevPassed = false;
      } finally {
        rmSync(headBaseTemp, { recursive: true, force: true });
      }
    }

    // Step 4: Execute each active mutant in an isolated temp Cleanroom copy
    for (const mutant of activeMutants) {
      const mutTempDir = mkdtempSync(join(tmpdir(), 'tobi-ach-mut-'));
      const mutStart = Date.now();
      try {
        prepareAchWorkspaceCopy(opts.stageDir, mutTempDir);
        const targetPath = join(mutTempDir, mutant.file);
        mkdirSync(dirname(targetPath), { recursive: true });
        writeFileSync(targetPath, mutant.mutatedContent, 'utf8');
        materializeLocalFileDependencies(mutTempDir, { overwriteExisting: true });

        const mutRes = await execFn({
          workspaceDir: mutTempDir,
          command: runnerSpec.command,
          args: runnerSpec.args,
          timeoutMs,
          allowUnsandboxed: opts.allowUnsandboxed,
        });

        const dur = Date.now() - mutStart;
        if (mutRes.killed_reason === 'timeout') {
          executedMutants.push({
            ...mutant,
            status: 'TIMEOUT_ERROR',
            duration_ms: dur,
          });
        } else {
          const preexistingFailed = mutRes.exit_code !== 0;
          const preexistingKilled = headRevPassed && preexistingFailed;

          if (preexistingKilled) {
            executedMutants.push({
              ...mutant,
              status: 'KILLED',
              duration_ms: dur,
            });
            catchingTests.push({
              mutant_id: mutant.id,
              file: mutant.file,
              head_rev_passed: headRevPassed,
              mutant_failed: true,
              killed: true,
              verified: true,
              classification: 'preexisting_kill',
              duration_ms: dur,
              stdout_preview: mutRes.stdout.slice(0, 512),
              stderr_preview: mutRes.stderr.slice(0, 512),
            });
          } else if (opts.synthesizeCatchingTests === false) {
            executedMutants.push({
              ...mutant,
              status: 'SURVIVED',
              duration_ms: dur,
            });
            catchingTests.push({
              mutant_id: mutant.id,
              file: mutant.file,
              head_rev_passed: headRevPassed,
              mutant_failed: preexistingFailed,
              killed: false,
              verified: false,
              classification: 'candidate',
              duration_ms: dur,
              stdout_preview: mutRes.stdout.slice(0, 512),
              stderr_preview: mutRes.stderr.slice(0, 512),
            });
          } else {
            const testCode = opts.synthesizeCatchingTestFn
              ? opts.synthesizeCatchingTestFn(mutant)
              : synthesizeCatchingTestForMutant(mutant);

            const verification = await verifyCatchingTestInCleanroom({
              stageDir: opts.stageDir,
              mutant,
              testCode,
              allowUnsandboxed: opts.allowUnsandboxed,
              timeoutMs,
              execFn,
            });

            const totalDur = dur + verification.duration_ms;
            const verifiedKill = verification.verified;

            executedMutants.push({
              ...mutant,
              status: verifiedKill ? 'KILLED' : 'SURVIVED',
              duration_ms: totalDur,
              catching_test: testCode,
            });

            catchingTests.push({
              mutant_id: mutant.id,
              file: mutant.file,
              head_rev_passed: verification.head_rev_passed,
              mutant_failed: verification.mutant_failed,
              killed: verifiedKill,
              verified: verifiedKill,
              classification: verification.classification,
              duration_ms: totalDur,
              test_code: testCode,
              stdout_preview: verification.stdout_preview,
              stderr_preview: verification.stderr_preview,
            });
          }
        }
      } catch (err) {
        const dur = Date.now() - mutStart;
        executedMutants.push({
          ...mutant,
          status: 'TIMEOUT_ERROR',
          suppression_reason: (err as Error).message,
          duration_ms: dur,
        });
      } finally {
        rmSync(mutTempDir, { recursive: true, force: true });
      }
    }
  }

  const allMutants = [...equivFiltered, ...rubfakeSuppressed, ...executedMutants];
  const killed = executedMutants.filter((m) => m.status === 'KILLED').length;
  const survived = executedMutants.filter((m) => m.status === 'SURVIVED').length;
  const timeoutErrors = executedMutants.filter((m) => m.status === 'TIMEOUT_ERROR').length;
  const denom = killed + survived;
  const mutationScorePct = denom > 0 ? Number(((killed / denom) * 100).toFixed(1)) : null;

  return {
    enabled: true,
    changed_files: changedFiles,
    total_generated: allMutants.length,
    killed,
    survived,
    equivalent_filtered: equivFiltered.length,
    rubfake_suppressed: rubfakeSuppressed.length,
    timeout_errors: timeoutErrors,
    mutation_score_pct: mutationScorePct,
    mutants: allMutants.map(toPublicMutantSpec),
    catching_tests: catchingTests,
    duration_ms: Date.now() - start,
    baseline_test_status: baselineTestStatus,
    ...(baselineTestExitCode !== undefined ? { baseline_test_exit_code: baselineTestExitCode } : {}),
    ...(baselineTestError !== undefined ? { baseline_test_error: baselineTestError } : {}),
  };
}
