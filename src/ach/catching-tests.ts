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
import { fileURLToPath } from 'node:url';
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
  onlyMatchingFiles?: string[];
}

interface LocalFileDependencyMapping {
  pkgName: string;
  resolvedTarget: string;
  realTarget: string;
  destPkgDir: string;
}

function pathEntryExists(targetPath: string): boolean {
  try {
    lstatSync(targetPath);
    return true;
  } catch {
    return false;
  }
}

function listLocalFileDependencyMappings(workspaceDir: string): LocalFileDependencyMapping[] {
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

  const mappings: LocalFileDependencyMapping[] = [];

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
        mappings.push({ pkgName, resolvedTarget, realTarget, destPkgDir });
      } catch {
        continue;
      }
    }
  }

  return mappings;
}

function resolveWorkspaceMatchPaths(
  workspaceDir: string,
  onlyMatchingFiles: string[],
): string[] {
  const absRoot = resolve(workspaceDir);
  let realRoot: string;
  try {
    realRoot = realpathSync(workspaceDir);
  } catch {
    realRoot = absRoot;
  }

  const resolved: string[] = [];
  for (const rawFile of onlyMatchingFiles) {
    const trimmed = rawFile.trim();
    if (!trimmed) continue;
    const normalized = trimmed.replace(/\\/g, '/');
    let candidate: string;
    if (isAbsolute(normalized)) {
      const absCandidate = resolve(normalized);
      if (isStrictlyInsideDir(absRoot, absCandidate)) {
        candidate = absCandidate;
      } else if (isStrictlyInsideDir(realRoot, absCandidate)) {
        candidate = resolve(absRoot, relative(realRoot, absCandidate));
      } else {
        continue;
      }
    } else {
      const relNorm = normalizeRelPath(normalized);
      if (!relNorm || relNorm === '.') continue;
      candidate = resolve(absRoot, relNorm);
      if (!isStrictlyInsideDir(absRoot, candidate)) continue;
    }
    resolved.push(candidate);
  }
  return resolved;
}

function hasSymlinkInSubpath(baseDir: string, targetPath: string): boolean {
  const rel = relative(baseDir, targetPath);
  if (!rel || rel === '.') return false;
  const parts = rel.split(sep).filter(Boolean);
  let cur = baseDir;
  for (const part of parts) {
    cur = join(cur, part);
    if (!pathEntryExists(cur)) return false;
    try {
      if (lstatSync(cur).isSymbolicLink()) return true;
    } catch {
      return true;
    }
  }
  return false;
}

function overlaySinglePackageFile(
  srcFile: string,
  destFile: string,
  realTarget: string,
  destPkgDir: string,
): boolean {
  try {
    if (!pathEntryExists(srcFile)) return false;
    const srcStat = lstatSync(srcFile);
    if (srcStat.isSymbolicLink() || !srcStat.isFile()) return false;
    if (!isStrictlyInsideDir(realTarget, realpathSync(srcFile))) return false;
    if (hasSymlinkInSubpath(destPkgDir, destFile)) return false;
    if (pathEntryExists(destFile) && lstatSync(destFile).isDirectory()) return false;
    mkdirSync(dirname(destFile), { recursive: true });
    copyFileSync(srcFile, destFile);
    return true;
  } catch {
    return false;
  }
}

const BUILT_ARTIFACT_PATH_RE = /^(?:dist|build|out|lib|\.next)\//i;

function collectPackageEntryTargets(manifest: Record<string, unknown> | null): string[] {
  if (!manifest) return [];
  const targets = new Set<string>();

  const addTarget = (raw: unknown): void => {
    if (typeof raw !== 'string') return;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.includes('*') || /\.d\.[cm]?ts$/i.test(trimmed)) return;
    const rel = normalizeRelPath(trimmed.replace(/\\/g, '/'));
    if (!rel || rel === '.' || rel.startsWith('..') || isAbsolute(rel)) return;
    targets.add(rel);
  };

  addTarget(manifest.main);
  addTarget(manifest.module);

  const walkExports = (val: unknown, depth = 0): void => {
    if (depth > 8 || val == null) return;
    if (typeof val === 'string') {
      addTarget(val);
      return;
    }
    if (Array.isArray(val)) {
      for (const item of val) walkExports(item, depth + 1);
      return;
    }
    if (typeof val === 'object') {
      for (const child of Object.values(val as Record<string, unknown>)) {
        walkExports(child, depth + 1);
      }
    }
  };

  walkExports(manifest.exports);
  return Array.from(targets);
}

function findUnmappableBuiltEntryPoint(
  mapping: LocalFileDependencyMapping,
  relPath: string,
): string | null {
  if (!pathEntryExists(mapping.destPkgDir)) return null;
  try {
    const destStat = lstatSync(mapping.destPkgDir);
    if (destStat.isSymbolicLink() || !destStat.isDirectory()) return null;
  } catch {
    return null;
  }

  const destTarget = resolve(mapping.destPkgDir, relPath);
  if (!isStrictlyInsideDir(mapping.destPkgDir, destTarget)) return null;
  if (pathEntryExists(destTarget)) return null;

  const pkgManifest =
    readPackageJsonObject(join(mapping.destPkgDir, 'package.json')) ??
    readPackageJsonObject(join(mapping.resolvedTarget, 'package.json'));
  const entryTargets = collectPackageEntryTargets(pkgManifest);

  for (const entryRel of entryTargets) {
    if (entryRel === relPath) continue;
    const destEntry = resolve(mapping.destPkgDir, entryRel);
    if (!isStrictlyInsideDir(mapping.destPkgDir, destEntry)) continue;
    if (!pathEntryExists(destEntry)) continue;
    const srcEntry = resolve(mapping.resolvedTarget, entryRel);
    if (!pathEntryExists(srcEntry) || BUILT_ARTIFACT_PATH_RE.test(entryRel)) {
      return entryRel;
    }
  }

  return null;
}

function findUnmappableLocalPackageMutantReason(
  workspaceDir: string,
  mutantFile: string,
): string | null {
  const absRoot = resolve(workspaceDir);
  const mutantNorm = normalizeRelPath(mutantFile.replace(/\\/g, '/'));
  if (!mutantNorm || mutantNorm === '.') return null;
  const mutantAbs = resolve(absRoot, mutantNorm);
  if (!isStrictlyInsideDir(absRoot, mutantAbs)) return null;

  for (const mapping of listLocalFileDependencyMappings(workspaceDir)) {
    if (!isStrictlyInsideDir(mapping.resolvedTarget, mutantAbs)) continue;
    const relPath = normalizeRelPath(relative(mapping.resolvedTarget, mutantAbs));
    const entryRel = findUnmappableBuiltEntryPoint(mapping, relPath);
    if (entryRel) {
      return `Mutant target '${mutantNorm}' inside local file: dependency '${mapping.pkgName}' does not exist in node_modules/${mapping.pkgName} and cannot update built entry '${entryRel}' without rebuilding`;
    }
  }
  return null;
}

function materializeLocalFileDependenciesWithState(
  workspaceDir: string,
  opts: MaterializeLocalFileDependenciesOptions | undefined,
  copyState: CopyTreeState,
): string[] {
  const mappings = listLocalFileDependencyMappings(workspaceDir);
  if (mappings.length === 0) return [];

  const overwriteExisting = opts?.overwriteExisting === true;
  const matchPaths =
    opts?.onlyMatchingFiles !== undefined
      ? resolveWorkspaceMatchPaths(workspaceDir, opts.onlyMatchingFiles)
      : undefined;
  const materialized: string[] = [];

  for (const mapping of mappings) {
    const { pkgName, resolvedTarget, realTarget, destPkgDir } = mapping;
    if (matchPaths !== undefined) {
      const matchingRelPaths = Array.from(
        new Set(
          matchPaths
            .filter((p) => isStrictlyInsideDir(resolvedTarget, p))
            .map((p) => normalizeRelPath(relative(resolvedTarget, p))),
        ),
      );
      if (matchingRelPaths.length === 0) {
        continue;
      }

      if (!pathEntryExists(destPkgDir)) {
        copyWorkspaceTree(resolvedTarget, destPkgDir, copyState, true);
        materialized.push(pkgName);
        continue;
      }

      if (!overwriteExisting) continue;

      let destIsRealDir = false;
      try {
        const destStat = lstatSync(destPkgDir);
        destIsRealDir = !destStat.isSymbolicLink() && destStat.isDirectory();
      } catch {
        destIsRealDir = false;
      }

      if (!destIsRealDir) {
        rmSync(destPkgDir, { recursive: true, force: true });
        copyWorkspaceTree(resolvedTarget, destPkgDir, copyState, true);
        materialized.push(pkgName);
        continue;
      }

      let overlaidAny = false;
      for (const relPath of matchingRelPaths) {
        // Preserve pre-built node_modules/<pkg> artifacts when a source-only file has no installed counterpart.
        if (findUnmappableBuiltEntryPoint(mapping, relPath)) continue;
        const srcFile = resolve(resolvedTarget, relPath);
        const destFile = resolve(destPkgDir, relPath);
        if (!isStrictlyInsideDir(resolvedTarget, srcFile)) continue;
        if (!isStrictlyInsideDir(destPkgDir, destFile)) continue;
        if (overlaySinglePackageFile(srcFile, destFile, realTarget, destPkgDir)) {
          overlaidAny = true;
        }
      }
      if (overlaidAny) {
        materialized.push(pkgName);
      }
      continue;
    }

    if (pathEntryExists(destPkgDir)) {
      if (!overwriteExisting) continue;
      rmSync(destPkgDir, { recursive: true, force: true });
    }

    copyWorkspaceTree(resolvedTarget, destPkgDir, copyState, true);
    materialized.push(pkgName);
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

/**
 * Prepare an isolated ACH workspace copy with target local `file:` dependencies synced
 * symmetrically for both baseline/head and mutant runs (leaving unrelated packages untouched).
 */
function prepareAchTargetWorkspace(
  stageDir: string,
  destDir: string,
  targetFiles: string[],
  mutantPatch?: { file: string; content: string },
): CopyTreeState {
  const copyState = prepareAchWorkspaceCopy(stageDir, destDir);
  if (mutantPatch) {
    const targetPath = join(destDir, mutantPatch.file);
    mkdirSync(dirname(targetPath), { recursive: true });
    writeFileSync(targetPath, mutantPatch.content, 'utf8');
  }
  const syncFiles = mutantPatch
    ? Array.from(new Set([...targetFiles, mutantPatch.file]))
    : targetFiles;
  if (syncFiles.length > 0) {
    materializeLocalFileDependenciesWithState(
      destDir,
      { overwriteExisting: true, onlyMatchingFiles: syncFiles },
      copyState,
    );
  }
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

function extractNodeModulesPackageName(normalizedPath: string): string | null {
  const marker = '/node_modules/';
  const idx = normalizedPath.lastIndexOf(marker);
  if (idx === -1) return null;
  const rest = normalizedPath.slice(idx + marker.length);
  if (!rest) return null;
  const parts = rest.split('/').filter(Boolean);
  if (parts.length === 0) return null;
  if (parts[0].startsWith('@')) {
    if (parts.length < 2) return null;
    const scoped = `${parts[0]}/${parts[1]}`;
    return SAFE_NPM_PACKAGE_NAME_RE.test(scoped) ? scoped : null;
  }
  return SAFE_NPM_PACKAGE_NAME_RE.test(parts[0]) ? parts[0] : null;
}

function extractBarePackageName(specifier: string): string | null {
  if (specifier.startsWith('@')) {
    const parts = specifier.split('/');
    if (parts.length < 2) return null;
    const pkg = `${parts[0]}/${parts[1]}`;
    return SAFE_NPM_PACKAGE_NAME_RE.test(pkg) ? pkg : null;
  }
  const pkg = specifier.split('/')[0] ?? '';
  return SAFE_NPM_PACKAGE_NAME_RE.test(pkg) ? pkg : null;
}

function isModuleLoadTargetMatchingMutant(
  rawTarget: string,
  importerPath: string | undefined,
  absRoot: string,
  realRoot: string,
  mutantNorm: string,
  matchingLocalPkgs: Set<string>,
): boolean {
  let target = rawTarget.trim();
  if (!target) return false;
  if (target.startsWith('file://')) {
    try {
      target = fileURLToPath(target);
    } catch {
      return false;
    }
  }

  const normalizedTarget = target.replace(/\\/g, '/');

  if (target.startsWith('.') && importerPath) {
    let importer = importerPath.trim();
    if (importer.startsWith('file://')) {
      try {
        importer = fileURLToPath(importer);
      } catch {
        importer = '';
      }
    }
    if (importer) {
      target = resolve(dirname(importer), target);
    }
  }

  if (isAbsolute(target)) {
    const absTarget = resolve(target);
    const normAbs = absTarget.replace(/\\/g, '/');
    const nmPkg = extractNodeModulesPackageName(normAbs);
    if (nmPkg) {
      return matchingLocalPkgs.has(nmPkg);
    }
    let rel: string | null = null;
    if (isStrictlyInsideDir(absRoot, absTarget)) {
      rel = normalizeRelPath(relative(absRoot, absTarget));
    } else if (isStrictlyInsideDir(realRoot, absTarget)) {
      rel = normalizeRelPath(relative(realRoot, absTarget));
    }
    return rel === mutantNorm;
  }

  if (normalizedTarget.startsWith('.')) {
    return normalizeRelPath(normalizedTarget) === mutantNorm;
  }

  const nmPkg = extractNodeModulesPackageName(`/${normalizedTarget}`);
  if (nmPkg) {
    return matchingLocalPkgs.has(nmPkg);
  }

  const barePkg = extractBarePackageName(normalizedTarget);
  if (barePkg && matchingLocalPkgs.has(barePkg)) {
    return true;
  }

  const pyPath = normalizedTarget.replace(/\./g, '/');
  if (
    mutantNorm.endsWith('.py') &&
    (mutantNorm === `${pyPath}.py` || mutantNorm === `${pyPath}/__init__.py`)
  ) {
    return true;
  }

  return false;
}

function isUnrelatedModuleLoadFailure(
  workspaceDir: string,
  mutantFile: string,
  stdout: string,
  stderr: string,
): boolean {
  const combined = `${stderr}\n${stdout}`;
  if (!MODULE_LOAD_ERROR_RE.test(combined)) return false;
  if (/AssertionError|Assertion failed|ERR_ASSERTION/i.test(combined)) return false;

  const absRoot = resolve(workspaceDir);
  let realRoot = absRoot;
  try {
    realRoot = realpathSync(workspaceDir);
  } catch {
    realRoot = absRoot;
  }

  const mutantNorm = normalizeRelPath(mutantFile.replace(/\\/g, '/'));
  const mutantAbs = resolve(absRoot, mutantNorm);
  const matchingLocalPkgs = new Set<string>();
  for (const dep of listLocalFileDependencyMappings(workspaceDir)) {
    if (isStrictlyInsideDir(dep.resolvedTarget, mutantAbs)) {
      matchingLocalPkgs.add(dep.pkgName);
    }
  }

  const errRe =
    /Cannot find (?:package|module) ['"`]([^'"`]+)['"`](?: imported from ([^\s\r\n]+))?|No module named ['"`]([^'"`]+)['"`]/g;
  let sawTarget = false;
  for (const match of combined.matchAll(errRe)) {
    const rawTarget = (match[1] ?? match[3] ?? '').trim();
    if (!rawTarget) continue;
    sawTarget = true;
    const importer = match[2]?.trim();
    if (
      isModuleLoadTargetMatchingMutant(
        rawTarget,
        importer,
        absRoot,
        realRoot,
        mutantNorm,
        matchingLocalPkgs,
      )
    ) {
      return false;
    }
  }

  if (!sawTarget && /\bERR_MODULE_NOT_FOUND\b/.test(combined)) {
    const mentionsMutant =
      combined.includes(mutantNorm) ||
      Array.from(matchingLocalPkgs).some((pkg) => combined.includes(pkg));
    return !mentionsMutant;
  }

  return sawTarget;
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
  syncFiles?: string[];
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
  const unmappableReason = findUnmappableLocalPackageMutantReason(opts.stageDir, opts.mutant.file);
  if (unmappableReason) {
    return {
      head_rev_passed: false,
      mutant_failed: false,
      verified: false,
      classification: 'candidate',
      duration_ms: Date.now() - start,
      stdout_preview: '',
      stderr_preview: unmappableReason.slice(0, 512),
      timed_out: false,
    };
  }

  const execFn = opts.execFn ?? ((o: CleanroomExecOptions) => CleanroomRunner.exec(o));
  const timeoutMs = opts.timeoutMs ?? 15_000;
  const spec = getCandidateRunnerSpec(opts.mutant.file, opts.testCode);
  const syncFiles =
    opts.syncFiles && opts.syncFiles.length > 0 ? opts.syncFiles : [opts.mutant.file];

  let headPassed = false;
  let headStdout = '';
  let headStderr = '';
  const headTempDir = mkdtempSync(join(tmpdir(), 'tobi-ach-cand-head-'));
  try {
    prepareAchTargetWorkspace(opts.stageDir, headTempDir, syncFiles);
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
    prepareAchTargetWorkspace(opts.stageDir, mutTempDir, syncFiles, {
      file: opts.mutant.file,
      content: opts.mutant.mutatedContent,
    });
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
    const unrelatedModuleErr =
      headPassed &&
      !timedOut &&
      mutRes.exit_code !== 0 &&
      isUnrelatedModuleLoadFailure(mutTempDir, opts.mutant.file, mutRes.stdout, mutRes.stderr);
    mutantFailed = !timedOut && !unrelatedModuleErr && mutRes.exit_code !== 0;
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
    const targetFiles =
      activeMutants.length > 0
        ? Array.from(new Set(activeMutants.map((m) => m.file)))
        : changedFiles;

    // Baseline verification on head_rev (stageDir)
    let headRevPassed = false;
    if (runnerSpec.hasTests) {
      const headBaseTemp = mkdtempSync(join(tmpdir(), 'tobi-ach-head-'));
      try {
        prepareAchTargetWorkspace(opts.stageDir, headBaseTemp, targetFiles);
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
      const unmappableReason = findUnmappableLocalPackageMutantReason(opts.stageDir, mutant.file);
      if (unmappableReason) {
        executedMutants.push({
          ...mutant,
          status: 'TIMEOUT_ERROR',
          suppression_reason: unmappableReason,
          duration_ms: 0,
        });
        continue;
      }

      const mutTempDir = mkdtempSync(join(tmpdir(), 'tobi-ach-mut-'));
      const mutStart = Date.now();
      try {
        prepareAchTargetWorkspace(opts.stageDir, mutTempDir, targetFiles, {
          file: mutant.file,
          content: mutant.mutatedContent,
        });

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
        } else if (
          headRevPassed &&
          mutRes.exit_code !== 0 &&
          isUnrelatedModuleLoadFailure(mutTempDir, mutant.file, mutRes.stdout, mutRes.stderr)
        ) {
          executedMutants.push({
            ...mutant,
            status: 'TIMEOUT_ERROR',
            suppression_reason: 'Unrelated module/dependency loading error during mutant execution',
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
              syncFiles: targetFiles,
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
