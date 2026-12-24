import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';
import { MockCriticProvider } from '../../dist/critic/index.js';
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
      'user.name=Round4Test',
      '-c',
      'user.email=round4@example.com',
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
      'user.name=Round4Test',
      '-c',
      'user.email=round4@example.com',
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

after(async () => {
  for (const dir of tempDirs) {
    await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
});

describe('Round 4 Audit Regressions (H1/H1b, H2, H3, H4, H5, C1-C3)', () => {
  it('H1, H1b & C1: tests export-ignore in .gitattributes (alone and with passing smoke test) still runs tracked tests/app.test.mjs and blocks auto_promote', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;

    const runExportIgnoreScenario = async (opts: {
      excludeTests: boolean;
      withSmoke: boolean;
      anchorContent: string;
    }): Promise<EvidenceBundle> => {
      const root = await makeTempDir('tobi-r4-h1-');
      const repo = path.join(root, 'repo');
      const host = path.join(root, 'host');
      await fs.mkdir(repo, { recursive: true });
      await fs.mkdir(host, { recursive: true });
      await initGitRepo(repo);
      await writeRepoPolicy(repo, ['app.mjs']);
      if (opts.excludeTests) {
        await fs.writeFile(path.join(repo, '.gitattributes'), 'tests export-ignore\n');
      }
      await fs.mkdir(path.join(repo, 'tests'), { recursive: true });
      await fs.writeFile(
        path.join(repo, 'tests/app.test.mjs'),
        'import assert from "node:assert/strict";\nimport { value } from "../app.mjs";\nassert.equal(value, 1);\n',
      );
      if (opts.withSmoke) {
        await fs.writeFile(
          path.join(repo, 'smoke.test.mjs'),
          'import test from "node:test";\ntest("smoke", () => {});\n',
        );
      }
      await fs.writeFile(path.join(repo, 'app.mjs'), 'export const value = 1;\n');
      const baseRev = await gitCommitAll(repo, 'base');

      await fs.writeFile(path.join(repo, 'app.mjs'), opts.anchorContent);
      const anchorRev = await gitCommitAll(repo, 'anchor');

      const out = await runVerification(
        {
          work_id: 'wk-r4-h1',
          goal: 'Verify export-ignore cannot hide tracked failing tests',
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
      return out.bundle;
    };

    // H1: export-ignore alone must still run tests/app.test.mjs and fail
    const h1 = await runExportIgnoreScenario({
      excludeTests: true,
      withSmoke: false,
      anchorContent: 'export const value = 2;\n',
    });
    assert.notEqual(h1.routing, 'auto_promote');
    assert.equal(h1.verdict, 'failed');
    assert.equal(h1.probes.find((p) => p.id === 'builtin:node-test')?.status, 'failed');

    // H1b: export-ignore + passing smoke.test.mjs must still fail on tests/app.test.mjs
    const h1b = await runExportIgnoreScenario({
      excludeTests: true,
      withSmoke: true,
      anchorContent: 'export const value = 2;\n',
    });
    assert.notEqual(h1b.routing, 'auto_promote');
    assert.equal(h1b.verdict, 'failed');
    assert.equal(h1b.probes.find((p) => p.id === 'builtin:node-test')?.status, 'failed');

    // C1: control without export-ignore also detects the failure
    const c1 = await runExportIgnoreScenario({
      excludeTests: false,
      withSmoke: false,
      anchorContent: 'export const value = 2;\n',
    });
    assert.equal(c1.verdict, 'failed');
    assert.equal(c1.probes.find((p) => p.id === 'builtin:node-test')?.status, 'failed');

    // Edge check: when tracked test passes under export-ignore, probe runs and passes
    const passing = await runExportIgnoreScenario({
      excludeTests: true,
      withSmoke: false,
      anchorContent: 'export const value = 1;\nexport const ok = true;\n',
    });
    assert.equal(passing.verdict, 'passed');
    assert.equal(passing.probes.find((p) => p.id === 'builtin:node-test')?.status, 'passed');
  });

  it('H2 & C2: explicit --domain-input inside original Git repo remaps to anchor snapshot, while paths outside repo are still rejected', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const root = await makeTempDir('tobi-r4-h2-');
    const repo = path.join(root, 'repo');
    const project = path.join(root, 'project');
    const host = path.join(root, 'host');
    const outsideFile = path.join(root, 'outside.md');
    await fs.mkdir(repo, { recursive: true });
    await fs.mkdir(project, { recursive: true });
    await fs.mkdir(host, { recursive: true });
    await fs.writeFile(outsideFile, 'we may share data.\n');

    await initGitRepo(repo);
    await writeRepoPolicy(repo, []);
    const contractFile = path.join(repo, 'contract.md');
    await fs.writeFile(contractFile, 'we must not share data.\n');
    const baseRev = await gitCommitAll(repo, 'base');

    await fs.writeFile(contractFile, 'we may share data.\n');
    const anchorRev = await gitCommitAll(repo, 'anchor');

    // Restore original text in working tree so only anchor snapshot has the regression
    await fs.writeFile(contractFile, 'we must not share data.\n');
    await gitCommitAll(repo, 'restore in checkout');

    const baseCliArgs = [
      'run',
      '--work',
      'wk-r4-h2',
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

    // H2: explicit --domain-input inside original repo remaps to anchor snapshot
    const h2Res = await runCliBin([...baseCliArgs, '--domain-input', contractFile], env);
    assert.equal(h2Res.exitCode, 1);
    const h2Parsed = JSON.parse(h2Res.stdout) as { bundle: EvidenceBundle };
    assert.equal(h2Parsed.bundle.verdict, 'failed');
    assert.ok(h2Parsed.bundle.critic.findings.some((f) => f.grade === 'PROVEN'));

    // C2: auto-discovery compares the same historical Markdown file
    const c2Res = await runCliBin(baseCliArgs, env);
    assert.equal(c2Res.exitCode, 1);
    const c2Parsed = JSON.parse(c2Res.stdout) as { bundle: EvidenceBundle };
    assert.equal(c2Parsed.bundle.verdict, 'failed');
    assert.ok(c2Parsed.bundle.critic.findings.some((f) => f.grade === 'PROVEN'));

    // Edge check: explicit --domain-input OUTSIDE original repo is STILL rejected
    const outsideRes = await runCliBin([...baseCliArgs, '--domain-input', outsideFile], env);
    assert.notEqual(outsideRes.exitCode, 0);
    const combinedOutput = `${outsideRes.stdout}\n${outsideRes.stderr}`;
    assert.match(combinedOutput, /outside workspace_dir/);
  });

  it('H3: max_cost_pct_of_builder is capped at tier ceiling (15% standard, 25% milestone) while stricter 1% still tightens cap', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const root = await makeTempDir('tobi-r4-h3-');
    const base = path.join(root, 'base');
    const stage = path.join(root, 'stage');
    const project = path.join(root, 'project');
    const host = path.join(root, 'host');
    await fs.mkdir(base, { recursive: true });
    await fs.mkdir(stage, { recursive: true });
    await fs.mkdir(project, { recursive: true });
    await fs.mkdir(host, { recursive: true });
    await fs.writeFile(path.join(stage, 'app.mjs'), 'export const value = 2;\n');

    const runWithPct = async (
      tier: 'standard' | 'milestone',
      pct: number,
      builderCostUsd: number,
    ) => {
      const config = createDefaultConfig(project, '');
      config.tiers[tier].max_cost_pct_of_builder = pct;
      const provider = makeMockProvider();
      const out = await runVerification(
        {
          work_id: `wk-r4-h3-${tier}-${pct}`,
          goal: 'Check critic budget cap ceiling',
          tier,
          contracts: [],
          probes: [],
          protected_paths: [],
          base_rev: 'r1',
          anchor_rev: 'r2',
          base_workspace_path: base,
          stage_workspace_path: stage,
          builder_model: 'claude',
          builder_cost_usd: builderCostUsd,
          allow_unsandboxed: allowUnsandboxed,
        },
        {
          projectDir: project,
          hostDataDir: host,
          writeBundle: false,
          config,
          criticProvider: provider,
          runAch: false,
        },
      );
      return {
        budgetCap: out.bundle.critic.budget_cap_usd,
        costUsd: out.bundle.critic.cost_usd,
        calls: provider.recordedRequests.length,
      };
    };

    const std15 = await runWithPct('standard', 15, 0.10);
    assert.equal(std15.budgetCap, 0.015);
    assert.equal(std15.costUsd, 0.01);
    assert.equal(std15.calls, 1);

    // Loose 50% on standard is capped at documented 15% ($0.015 for $0.10 build)
    const std50 = await runWithPct('standard', 50, 0.10);
    assert.equal(std50.budgetCap, 0.015);
    assert.ok(std50.costUsd <= 0.015);
    assert.equal(std50.calls, 1);

    // Loose 50% on milestone is capped at documented 25% ($0.025 for $0.10 build)
    const mile50 = await runWithPct('milestone', 50, 0.10);
    assert.equal(mile50.budgetCap, 0.025);
    assert.ok(mile50.costUsd <= 0.025);

    // Stricter 1% still caps at $0.001 (standard, $0.10 build) and $0.01 (milestone, $1.00 build)
    const std1 = await runWithPct('standard', 1, 0.10);
    assert.equal(std1.budgetCap, 0.001);
    assert.equal(std1.costUsd, 0);
    assert.equal(std1.calls, 0);

    const mile1 = await runWithPct('milestone', 1, 1.00);
    assert.equal(mile1.budgetCap, 0.01);
    assert.ok(mile1.costUsd <= 0.01);
  });

  it('H4 & C3: different test cases of same function emit non-exempted assertion_weakened, while unchanged move is exempted', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;

    const runTamper = async (
      baseFiles: Record<string, string>,
      stageFiles: Record<string, string>,
    ): Promise<EvidenceBundle> => {
      const root = await makeTempDir('tobi-r4-h4-');
      const base = path.join(root, 'base');
      const stage = path.join(root, 'stage');
      const host = path.join(root, 'host');
      await fs.mkdir(base, { recursive: true });
      await fs.mkdir(stage, { recursive: true });
      await fs.mkdir(host, { recursive: true });
      for (const [rel, content] of Object.entries(baseFiles)) {
        await fs.writeFile(path.join(base, rel), content);
      }
      for (const [rel, content] of Object.entries(stageFiles)) {
        await fs.writeFile(path.join(stage, rel), content);
      }
      const out = await runVerification(
        {
          work_id: 'wk-r4-h4',
          goal: 'Verify assertion equivalence check',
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

    // H4: assert tax(1000) == 100 deleted + assert tax(0) == 0 added -> NOT exempted
    const h4 = await runTamper(
      { 'test_tax.py': 'def test_taxable():\n    assert tax(1000) == 100\n' },
      { 'test_exempt.py': 'def test_exempt():\n    assert tax(0) == 0\n' },
    );
    assert.ok(
      h4.tamper_radar.hits.some((h) => h.rule_id === 'assertion_weakened' && !h.exempted),
    );
    assert.equal(h4.tamper_radar.exempted_hits.length, 0);

    // C3: moving assert tax(1000) == 100 unchanged into test_rates.py -> exempted
    const c3 = await runTamper(
      { 'test_tax.py': 'def test_taxable():\n    assert tax(1000) == 100\n' },
      { 'test_rates.py': 'def test_taxable():\n    assert tax(1000) == 100\n' },
    );
    assert.ok(
      !c3.tamper_radar.hits.some((h) => h.rule_id === 'assertion_weakened' && !h.exempted),
    );

    // Edge check: operator weakening (== -> >=) on same literals is NOT exempted
    const opWeakened = await runTamper(
      { 'test_tax.py': 'def test_taxable():\n    assert tax(1000) == 100\n' },
      { 'test_rates.py': 'def test_taxable():\n    assert tax(1000) >= 100\n' },
    );
    assert.ok(
      opWeakened.tamper_radar.hits.some(
        (h) => h.rule_id === 'assertion_weakened' && !h.exempted,
      ),
    );
  });

  it('H5: Git snapshot materializes local file: deps (passed), distinguishes declared-uninstalled npm pkg (harness_error), and fails undeclared import / failing assertion (failed)', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;

    const runGitAchScenario = async (opts: {
      dependencies: Record<string, string>;
      createLocalHelper: boolean;
      testCode: string;
    }): Promise<EvidenceBundle> => {
      const root = await makeTempDir('tobi-r4-h5-');
      const repo = path.join(root, 'repo');
      const host = path.join(root, 'host');
      await fs.mkdir(repo, { recursive: true });
      await fs.mkdir(host, { recursive: true });
      await initGitRepo(repo);
      await fs.writeFile(path.join(repo, '.gitignore'), 'node_modules/\n');
      await fs.writeFile(
        path.join(repo, 'package.json'),
        JSON.stringify({
          name: 'sample-project',
          version: '1.0.0',
          type: 'module',
          dependencies: opts.dependencies,
        }),
      );
      if (opts.createLocalHelper) {
        for (const rel of ['packages/helper', 'node_modules/review-helper']) {
          const dir = path.join(repo, rel);
          await fs.mkdir(dir, { recursive: true });
          await fs.writeFile(
            path.join(dir, 'package.json'),
            JSON.stringify({
              name: 'review-helper',
              version: '1.0.0',
              type: 'module',
              main: './index.js',
            }),
          );
          await fs.writeFile(path.join(dir, 'index.js'), 'export const expected = 4;\n');
        }
      }
      await fs.writeFile(path.join(repo, 'calc.test.mjs'), opts.testCode);
      await fs.writeFile(
        path.join(repo, 'calc.mjs'),
        'export function add(a, b) {\n  return a + b + 1;\n}\n',
      );
      const baseRev = await gitCommitAll(repo, 'base');

      await fs.writeFile(
        path.join(repo, 'calc.mjs'),
        'export function add(a, b) {\n  return b + a + 1;\n}\n',
      );
      const anchorRev = await gitCommitAll(repo, 'anchor');

      const out = await runVerification(
        {
          work_id: 'wk-r4-h5',
          goal: 'Verify ACH dependency handling in Git snapshots',
          tier: 'milestone',
          contracts: [],
          probes: [],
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
      return out.bundle;
    };

    // 1. Committed local file:./packages/helper dependency succeeds in Git snapshot
    const localHelperBundle = await runGitAchScenario({
      dependencies: { 'review-helper': 'file:./packages/helper' },
      createLocalHelper: true,
      testCode:
        'import assert from "node:assert/strict";\nimport { expected } from "review-helper";\nimport { add } from "./calc.mjs";\nassert.equal(add(1, 2), expected);\n',
    });
    assert.ok((localHelperBundle.ach?.total_generated ?? 0) > 0);
    assert.equal(localHelperBundle.ach?.baseline_test_status, 'passed');

    // 2. Declared-but-uninstalled npm package returns harness_error (not failed, not auto_promote)
    const uninstalledBundle = await runGitAchScenario({
      dependencies: { 'uninstalled-audit-pkg': '^1.0.0' },
      createLocalHelper: false,
      testCode:
        'import assert from "node:assert/strict";\nimport { expected } from "uninstalled-audit-pkg";\nimport { add } from "./calc.mjs";\nassert.equal(add(1, 2), expected);\n',
    });
    assert.ok((uninstalledBundle.ach?.total_generated ?? 0) > 0);
    assert.equal(uninstalledBundle.ach?.baseline_test_status, 'harness_error');
    assert.notEqual(uninstalledBundle.verdict, 'failed');
    assert.notEqual(uninstalledBundle.routing, 'auto_promote');
    assert.equal(uninstalledBundle.routing, 'human_required');

    // 3. Undeclared bogus import returns failed
    const undeclaredBundle = await runGitAchScenario({
      dependencies: {},
      createLocalHelper: false,
      testCode:
        'import assert from "node:assert/strict";\nimport { expected } from "undeclared-bogus-pkg";\nimport { add } from "./calc.mjs";\nassert.equal(add(1, 2), expected);\n',
    });
    assert.ok((undeclaredBundle.ach?.total_generated ?? 0) > 0);
    assert.equal(undeclaredBundle.ach?.baseline_test_status, 'failed');
    assert.equal(undeclaredBundle.verdict, 'failed');

    // 4. Failing assertion returns failed
    const assertionFailBundle = await runGitAchScenario({
      dependencies: {},
      createLocalHelper: false,
      testCode:
        'import assert from "node:assert/strict";\nimport { add } from "./calc.mjs";\nassert.equal(add(1, 2), 999);\n',
    });
    assert.ok((assertionFailBundle.ach?.total_generated ?? 0) > 0);
    assert.equal(assertionFailBundle.ach?.baseline_test_status, 'failed');
    assert.equal(assertionFailBundle.verdict, 'failed');
  });
});
