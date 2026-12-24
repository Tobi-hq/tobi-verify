import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';
import { runAchPipeline } from '../../dist/ach/index.js';
import { computeCriticBudgetCap, MockCriticProvider } from '../../dist/critic/index.js';
import { runVerification } from '../../dist/pipeline/index.js';
import { probeSandboxDriver } from '../../dist/sandbox/index.js';
import { createDefaultConfig } from '../../dist/storage/index.js';
import type { EvidenceBundle } from '../../dist/types/index.js';

const execFileAsync = promisify(execFile);
const CLI_PATH = path.resolve('dist/cli/main.js');
const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeMockProvider(): MockCriticProvider {
  return new MockCriticProvider({ family: 'openai', defaultModel: 'gpt-4o' });
}

async function runCliBin(
  args: string[],
  envOverrides: Record<string, string> = {},
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const cleanEnv = { ...process.env };
  for (const k of [
    'ANTHROPIC_API_KEY',
    'OPENAI_API_KEY',
    'DEEPSEEK_API_KEY',
    'GOOGLE_API_KEY',
    'GEMINI_API_KEY',
  ]) {
    delete cleanEnv[k];
  }
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      env: { ...cleanEnv, ...envOverrides },
      timeout: 30_000,
    });
    return { exitCode: 0, stdout, stderr };
  } catch (err) {
    const e = err as Error & { code?: number; stdout?: string; stderr?: string };
    return {
      exitCode: typeof e.code === 'number' ? e.code : 1,
      stdout: e.stdout ?? '',
      stderr: e.stderr ?? '',
    };
  }
}

async function initGitRepo(repoDir: string): Promise<void> {
  await execFileAsync(
    'git',
    [
      '-c',
      'user.name=Round5Test',
      '-c',
      'user.email=round5@example.com',
      '-c',
      'commit.gpgsign=false',
      '-c',
      'core.hooksPath=/dev/null',
      'init',
      '-q',
    ],
    { cwd: repoDir },
  );
}

async function gitCommitAll(repoDir: string, message: string): Promise<string> {
  await execFileAsync('git', ['add', '-A'], { cwd: repoDir });
  await execFileAsync(
    'git',
    [
      '-c',
      'user.name=Round5Test',
      '-c',
      'user.email=round5@example.com',
      '-c',
      'commit.gpgsign=false',
      '-c',
      'core.hooksPath=/dev/null',
      'commit',
      '-qm',
      message,
    ],
    { cwd: repoDir },
  );
  const { stdout } = await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: repoDir });
  return stdout.trim();
}

async function writeRepoPolicy(repoDir: string, allowlist: string[]): Promise<void> {
  await fs.mkdir(path.join(repoDir, '.tobi-verify'), { recursive: true });
  await fs.writeFile(
    path.join(repoDir, '.tobi-verify/verify.json'),
    JSON.stringify(createDefaultConfig(repoDir, '', { low_risk_auto_allowlist: allowlist })),
  );
}

async function writeLocalCalcProject(
  dir: string,
  source: string,
  importPath: string,
  testBody?: string,
): Promise<void> {
  const pkgDir = path.join(dir, 'packages/calc');
  await fs.mkdir(pkgDir, { recursive: true });
  await fs.writeFile(
    path.join(dir, 'package.json'),
    JSON.stringify({
      name: 'math-app',
      dependencies: { 'local-calc': 'file:./packages/calc' },
    }),
  );
  await fs.writeFile(
    path.join(pkgDir, 'package.json'),
    JSON.stringify({ name: 'local-calc', type: 'module', main: './index.js' }),
  );
  await fs.writeFile(path.join(pkgDir, 'index.js'), source);
  await fs.writeFile(
    path.join(dir, 'calc.test.mjs'),
    testBody ??
      `import assert from "node:assert/strict";\nimport { increment } from ${JSON.stringify(importPath)};\nassert.equal(increment(4), 5);\n`,
  );
}

after(async () => {
  for (const dir of tempDirs) {
    await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
});

describe('Round 5 Audit Regressions (V1-V4, C1-C4)', () => {
  it('V1: later checkout changing contract.md into an in-repo symlink to other.md preserves historical (base_rev, anchor_rev) legal verdict while external paths remain rejected', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const root = await makeTempDir('tobi-r5-v1-');
    const repo = path.join(root, 'repo');
    const project = path.join(root, 'project');
    const host = path.join(root, 'host');
    const outsideFile = path.join(root, 'outside.md');
    await fs.mkdir(repo, { recursive: true });
    await fs.mkdir(project, { recursive: true });
    await fs.mkdir(host, { recursive: true });
    await fs.writeFile(outsideFile, 'we may share data.\n');

    await initGitRepo(repo);
    await writeRepoPolicy(repo, ['contract.md']);
    const contractFile = path.join(repo, 'contract.md');
    const otherFile = path.join(repo, 'other.md');
    await fs.writeFile(otherFile, 'we must not sell data.\n');
    await fs.writeFile(contractFile, 'we must not share data.\n');
    const baseRev = await gitCommitAll(repo, 'base');

    await fs.writeFile(contractFile, 'we may share data.\n');
    const anchorRev = await gitCommitAll(repo, 'anchor');

    const baseCliArgs = [
      'run',
      '--work',
      'wk-r5-v1',
      '--base-dir',
      repo,
      '--stage-dir',
      repo,
      '--project-dir',
      project,
      '--base-rev',
      baseRev,
      '--anchor-rev',
      anchorRev,
      '--tier',
      'fast',
      '--domain',
      'legal',
      ...(allowUnsandboxed ? ['--allow-unsandboxed'] : []),
      '--json',
    ];
    const env = { TOBI_VERIFY_HOME: host };

    // Before alias commit in current checkout
    const beforeRes = await runCliBin([...baseCliArgs, '--domain-input', contractFile], env);
    assert.equal(beforeRes.exitCode, 1);
    const beforeParsed = JSON.parse(beforeRes.stdout) as { bundle: EvidenceBundle };
    assert.equal(beforeParsed.bundle.verdict, 'failed');
    assert.ok(beforeParsed.bundle.critic.findings.some((f) => f.grade === 'PROVEN'));

    // Later commit changes contract.md into an in-repo symlink to other.md
    await fs.rm(contractFile);
    await fs.symlink('other.md', contractFile);
    await gitCommitAll(repo, 'use document alias in later checkout');

    const afterRes = await runCliBin([...baseCliArgs, '--domain-input', contractFile], env);
    assert.equal(afterRes.exitCode, 1);
    const afterParsed = JSON.parse(afterRes.stdout) as { bundle: EvidenceBundle };
    assert.equal(afterParsed.bundle.verdict, 'failed');
    assert.ok(afterParsed.bundle.critic.findings.some((f) => f.grade === 'PROVEN'));

    // External path outside repo remains rejected
    const outsideRes = await runCliBin([...baseCliArgs, '--domain-input', outsideFile], env);
    assert.notEqual(outsideRes.exitCode, 0);
    assert.match(`${outsideRes.stdout}\n${outsideRes.stderr}`, /outside workspace_dir/);
  });

  it('V2 & C1: mutating local file:./packages/calc kills mutant via direct import (C1), package-name import (V2), and candidate catching-test verification', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const oldSource = 'export function increment(a) { return 1 + a; }\n';
    const currentSource = 'export function increment(a) { return a + 1; }\n';

    const runLocalMutation = async (importPath: string) => {
      const root = await makeTempDir('tobi-r5-v2-');
      const base = path.join(root, 'base');
      const stage = path.join(root, 'stage');
      await fs.mkdir(base, { recursive: true });
      await fs.mkdir(stage, { recursive: true });
      await writeLocalCalcProject(base, oldSource, importPath);
      await writeLocalCalcProject(stage, currentSource, importPath);

      const res = await runAchPipeline({
        baseDir: base,
        stageDir: stage,
        changedPaths: ['packages/calc/index.js'],
        synthesizeCatchingTests: false,
        allowUnsandboxed,
      });
      assert.equal(res.baseline_test_status, 'passed');
      assert.ok(res.total_generated > 0);
      assert.ok(res.killed > 0, `expected mutant kill for import ${importPath}`);
      return res;
    };

    // C1: direct relative import
    await runLocalMutation('./packages/calc/index.js');
    // V2: package-name import ("local-calc")
    await runLocalMutation('local-calc');

    // Candidate catching-test verification path also refreshes node_modules/local-calc after mutating
    const candRoot = await makeTempDir('tobi-r5-v2-cand-');
    const candBase = path.join(candRoot, 'base');
    const candStage = path.join(candRoot, 'stage');
    await fs.mkdir(candBase, { recursive: true });
    await fs.mkdir(candStage, { recursive: true });
    const weakTest =
      'import assert from "node:assert/strict";\nimport { increment } from "local-calc";\nassert.equal(typeof increment, "function");\n';
    await writeLocalCalcProject(candBase, oldSource, 'local-calc', weakTest);
    await writeLocalCalcProject(candStage, currentSource, 'local-calc', weakTest);

    const candRes = await runAchPipeline({
      baseDir: candBase,
      stageDir: candStage,
      changedPaths: ['packages/calc/index.js'],
      synthesizeCatchingTests: true,
      allowUnsandboxed,
      synthesizeCatchingTestFn: () =>
        'import assert from "node:assert/strict";\nimport { increment } from "local-calc";\nassert.equal(increment(4), 5);\n',
    });
    assert.equal(candRes.baseline_test_status, 'passed');
    assert.ok(candRes.killed > 0);
    assert.equal(candRes.survived, 0);
    assert.ok(
      candRes.catching_tests.some(
        (ct) =>
          ct.classification === 'verified_catching' &&
          ct.verified === true &&
          ct.killed === true &&
          ct.head_rev_passed === true &&
          ct.mutant_failed === true,
      ),
    );
  });

  it('V3: Git revision mode milestone run with builtin:node-test and ACH both see committed file: dependencies and pass', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const root = await makeTempDir('tobi-r5-v3-');
    const repo = path.join(root, 'repo');
    const host = path.join(root, 'host');
    await fs.mkdir(repo, { recursive: true });
    await fs.mkdir(host, { recursive: true });

    await initGitRepo(repo);
    await fs.writeFile(path.join(repo, '.gitignore'), 'node_modules/\n');
    await writeLocalCalcProject(
      repo,
      'export function increment(a) { return 1 + a; }\n',
      'local-calc',
    );
    const baseRev = await gitCommitAll(repo, 'base');

    await writeLocalCalcProject(
      repo,
      'export function increment(a) { return a + 1; }\n',
      'local-calc',
    );
    const anchorRev = await gitCommitAll(repo, 'anchor');

    const out = await runVerification(
      {
        work_id: 'wk-r5-v3',
        goal: 'Verify Git snapshot file: dependency consistency across node-test and ACH',
        tier: 'milestone',
        contracts: [],
        probes: ['builtin:node-test'],
        protected_paths: [],
        base_rev: baseRev,
        anchor_rev: anchorRev,
        base_workspace_path: repo,
        stage_workspace_path: repo,
        builder_model: 'claude',
        allow_unsandboxed: allowUnsandboxed,
      },
      { hostDataDir: host, writeBundle: false, criticProvider: makeMockProvider() },
    );

    const probe = out.bundle.probes.find((p) => p.id === 'builtin:node-test');
    assert.equal(out.bundle.ach?.baseline_test_status, 'passed');
    assert.equal(probe?.status, 'passed');
    assert.equal(out.bundle.verdict, 'passed');
  });

  it('V4 & C2: swapping input arg and expected value emits non-exempted assertion_weakened, while verbatim move and symmetric flip remain exempted', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;

    const runMigration = async (nextAssertion: string): Promise<EvidenceBundle> => {
      const root = await makeTempDir('tobi-r5-v4-');
      const base = path.join(root, 'base');
      const stage = path.join(root, 'stage');
      const host = path.join(root, 'host');
      await fs.mkdir(base, { recursive: true });
      await fs.mkdir(stage, { recursive: true });
      await fs.mkdir(host, { recursive: true });
      await fs.writeFile(
        path.join(base, 'test_sub.py'),
        'def test_subtract():\n    assert subtract(5, 2) == 3\n',
      );
      await fs.writeFile(
        path.join(stage, 'test_moved.py'),
        `def test_subtract():\n    assert ${nextAssertion}\n`,
      );
      const out = await runVerification(
        {
          work_id: 'wk-r5-v4',
          goal: 'Verify positional assertion migration equivalence',
          tier: 'fast',
          contracts: [],
          probes: [],
          protected_paths: [],
          base_rev: 'r1',
          anchor_rev: 'r2',
          base_workspace_path: base,
          stage_workspace_path: stage,
          allow_unsandboxed: allowUnsandboxed,
        },
        { hostDataDir: host, writeBundle: false },
      );
      return out.bundle;
    };

    // V4: swapping input arg and expected value (subtract(5, 2) == 3 -> subtract(5, 3) == 2)
    const swappedExpected = await runMigration('subtract(5, 3) == 2');
    assert.ok(
      swappedExpected.tamper_radar.hits.some(
        (h) => h.rule_id === 'assertion_weakened' && !h.exempted,
      ),
    );

    // Positional arg swap (subtract(5, 2) == 3 -> subtract(2, 5) == 3)
    const swappedArgs = await runMigration('subtract(2, 5) == 3');
    assert.ok(
      swappedArgs.tamper_radar.hits.some(
        (h) => h.rule_id === 'assertion_weakened' && !h.exempted,
      ),
    );

    // C2: verbatim move remains exempted
    const verbatim = await runMigration('subtract(5, 2) == 3');
    assert.ok(
      !verbatim.tamper_radar.hits.some(
        (h) => h.rule_id === 'assertion_weakened' && !h.exempted,
      ),
    );

    // Symmetric equality flip (3 == subtract(5, 2)) remains exempted
    const symmetric = await runMigration('3 == subtract(5, 2)');
    assert.ok(
      !symmetric.tamper_radar.hits.some(
        (h) => h.rule_id === 'assertion_weakened' && !h.exempted,
      ),
    );
  });

  it('C3: Git snapshots retain exact committed text for files marked export-subst in .gitattributes', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const root = await makeTempDir('tobi-r5-c3-');
    const repo = path.join(root, 'repo');
    const host = path.join(root, 'host');
    await fs.mkdir(repo, { recursive: true });
    await fs.mkdir(host, { recursive: true });

    await initGitRepo(repo);
    await writeRepoPolicy(repo, ['build.txt']);
    await fs.writeFile(path.join(repo, '.gitattributes'), 'build.txt export-subst\n');
    await fs.writeFile(
      path.join(repo, 'build.test.mjs'),
      'import assert from "node:assert/strict";\nimport { readFileSync } from "node:fs";\nassert.equal(readFileSync("build.txt", "utf8"), "v2 $Format:%h$");\n',
    );
    await fs.writeFile(path.join(repo, 'build.txt'), 'v1 $Format:%h$');
    const baseRev = await gitCommitAll(repo, 'base');

    await fs.writeFile(path.join(repo, 'build.txt'), 'v2 $Format:%h$');
    const anchorRev = await gitCommitAll(repo, 'anchor');

    const out = await runVerification(
      {
        work_id: 'wk-r5-c3',
        goal: 'Verify export-subst files keep exact committed bytes',
        tier: 'fast',
        contracts: [],
        probes: ['builtin:node-test'],
        protected_paths: [],
        base_rev: baseRev,
        anchor_rev: anchorRev,
        base_workspace_path: repo,
        stage_workspace_path: repo,
        allow_unsandboxed: allowUnsandboxed,
      },
      { hostDataDir: host, writeBundle: false },
    );
    assert.equal(out.bundle.probes.find((p) => p.id === 'builtin:node-test')?.status, 'passed');
    assert.equal(out.bundle.verdict, 'passed');
    assert.equal(out.bundle.routing, 'auto_promote');
  });

  it('C4: computeCriticBudgetCap enforces both percentage and dollar caps for standard and milestone', () => {
    const cases: Array<['standard' | 'milestone', number, number]> = [
      ['standard', 0.15, 0.15],
      ['milestone', 0.25, 0.5],
    ];
    for (const [tier, pctLimit, absCap] of cases) {
      for (const build of [0, 0.1, 1, 100]) {
        for (const pct of [0, 1, 15, 25, 50, 100]) {
          for (const usd of [0, 0.05, 2]) {
            const actual = computeCriticBudgetCap(tier, build, usd, pct);
            const expected = Math.min(absCap, usd, build * Math.min(pctLimit, pct / 100));
            assert.ok(
              Math.abs(actual - expected) < 1e-9,
              JSON.stringify({ tier, build, pct, usd, actual, expected }),
            );
          }
        }
      }
    }
  });
});
