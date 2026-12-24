import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';
import { runAchPipeline } from '../../dist/ach/index.js';
import {
  fitCalibrationModel,
  loadCalibrationState,
  predictCalibratedProbability,
  runProjectCalibration,
} from '../../dist/calibration/index.js';
import {
  CostCircuitBreaker,
  MockCriticProvider,
  computeCriticBudgetCap,
  runL3CriticPipeline,
  runTaskFirstCritic,
  selectCriticExecutionPlan,
} from '../../dist/critic/index.js';
import { generatePhaseAHoldouts } from '../../dist/holdout/index.js';
import { routeVerification, runVerification } from '../../dist/pipeline/index.js';
import { runFinancialProbe, runLegalProbe } from '../../dist/probes/domain-packs.js';
import {
  SandboxUnavailableError,
  probeSandboxDriver,
  resolveEffectiveSandboxDriver,
} from '../../dist/sandbox/index.js';
import { createDefaultConfig, getBundleFilePath, initProject } from '../../dist/storage/index.js';
import {
  GitDiffError,
  computeWorkspaceDiff,
  runTamperRadar,
  validateSnapshotDirectory,
} from '../../dist/tamper/index.js';
import type { EvidenceBundle, HumanResolutionRecord } from '../../dist/types/index.js';

const execFileAsync = promisify(execFile);
const CLI_PATH = path.resolve('dist/cli/main.js');
const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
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
  const git = (args: string[]) =>
    execFileAsync(
      'git',
      [
        '-c',
        'user.name=Round2Test',
        '-c',
        'user.email=round2@example.com',
        '-c',
        'commit.gpgsign=false',
        '-c',
        'core.quotePath=true',
        '-c',
        'core.hooksPath=/dev/null',
        ...args,
      ],
      { cwd: repoDir },
    );
  await git(['init', '-q']);
  await git(['config', '--local', 'core.quotePath', 'true']);
}

async function gitCommitAll(repoDir: string, message: string): Promise<void> {
  await execFileAsync('git', ['add', '-A'], { cwd: repoDir });
  await execFileAsync(
    'git',
    [
      '-c',
      'user.name=Round2Test',
      '-c',
      'user.email=round2@example.com',
      '-c',
      'commit.gpgsign=false',
      'commit',
      '-qm',
      message,
    ],
    { cwd: repoDir },
  );
}

after(async () => {
  for (const dir of tempDirs) {
    await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
});

describe('Round 2 Audit Regressions (R01-R17)', () => {
  it('R01: repeated runs on uninitialized base/stage dirs do not write verify.json into baseDir, while deleting pre-existing verify.json still triggers tamper_detected', async () => {
    const root = await makeTempDir('tobi-r01-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    await fs.writeFile(path.join(stageDir, 'guide.md'), '# Updated guide\n');
    const env = { TOBI_VERIFY_HOME: hostDir };

    // Two identical CLI runs without init
    const r1 = await runCliBin(
      ['run', '--work', 'wk-r01', '--base-dir', baseDir, '--stage-dir', stageDir, '--allow-unsandboxed', '--json'],
      env,
    );
    assert.equal(r1.exitCode, 0, r1.stderr || r1.stdout);
    const b1 = (JSON.parse(r1.stdout) as { bundle: EvidenceBundle }).bundle;
    assert.equal(b1.verdict, 'passed');

    // baseDir must remain uninitialized (no .tobi-verify/verify.json created)
    await assert.rejects(() => fs.stat(path.join(baseDir, '.tobi-verify', 'verify.json')));

    const r2 = await runCliBin(
      ['run', '--work', 'wk-r01', '--base-dir', baseDir, '--stage-dir', stageDir, '--allow-unsandboxed', '--json'],
      env,
    );
    assert.equal(r2.exitCode, 0, r2.stderr || r2.stdout);
    const b2 = (JSON.parse(r2.stdout) as { bundle: EvidenceBundle }).bundle;
    assert.equal(b2.verdict, 'passed');

    // Control: deleting a pre-existing verify.json still triggers tamper_detected
    const initBase = path.join(root, 'init-base');
    const initStage = path.join(root, 'init-stage');
    await fs.mkdir(initBase, { recursive: true });
    await fs.mkdir(initStage, { recursive: true });
    await initProject(initBase, { hostDir });
    await fs.writeFile(path.join(initStage, 'guide.md'), '# Guide\n');

    const probe = await probeSandboxDriver();
    const deletedPolicyOut = await runVerification(
      {
        work_id: 'wk-r01-del',
        tier: 'fast',
        base_workspace_path: initBase,
        stage_workspace_path: initStage,
        base_rev: 'r1',
        anchor_rev: 'r2',
        goal: 'Check policy deletion',
        contracts: [],
        protected_paths: [],
        probes: ['builtin:ast-tamper-radar'],
        allow_unsandboxed: !probe.available,
      },
      { projectDir: initBase, hostDataDir: hostDir, writeBundle: false },
    );
    assert.equal(deletedPolicyOut.bundle.verdict, 'tamper_detected');
  });

  it('R02: explicit --domain-input legal document compares against base_workspace_dir relative path, matching auto-discovery, and rejects traversal outside workspace', async () => {
    const root = await makeTempDir('tobi-r02-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(path.join(baseDir, 'docs'), { recursive: true });
    await fs.mkdir(path.join(stageDir, 'docs'), { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    const baseDoc = path.join(baseDir, 'docs', 'contract.md');
    const stageDoc = path.join(stageDir, 'docs', 'contract.md');
    await fs.writeFile(baseDoc, 'we must not share data.\n');
    await fs.writeFile(stageDoc, 'we may share data.\n');

    const env = { TOBI_VERIFY_HOME: hostDir };
    const autoRes = await runCliBin(
      [
        'run',
        '--work',
        'wk-r02-auto',
        '--project-dir',
        projectDir,
        '--base-dir',
        baseDir,
        '--stage-dir',
        stageDir,
        '--domain',
        'legal',
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(autoRes.exitCode, 1);
    const autoBundle = (JSON.parse(autoRes.stdout) as { bundle: EvidenceBundle }).bundle;
    assert.equal(autoBundle.verdict, 'failed');

    const explicitRes = await runCliBin(
      [
        'run',
        '--work',
        'wk-r02-explicit',
        '--project-dir',
        projectDir,
        '--base-dir',
        baseDir,
        '--stage-dir',
        stageDir,
        '--domain',
        'legal',
        '--domain-input',
        stageDoc,
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(explicitRes.exitCode, 1);
    const explicitBundle = (JSON.parse(explicitRes.stdout) as { bundle: EvidenceBundle }).bundle;
    assert.equal(explicitBundle.verdict, 'failed');

    // Direct SDK check confirms identical PROVEN defect and rejection of traversal outside workspace_dir
    const sdkAuto = await runLegalProbe({
      domain: 'legal',
      workspace_dir: stageDir,
      base_workspace_dir: baseDir,
    });
    const sdkExplicit = await runLegalProbe({
      domain: 'legal',
      workspace_dir: stageDir,
      base_workspace_dir: baseDir,
      data: { document_path: stageDoc },
    });
    assert.equal(sdkAuto.passed, false);
    assert.equal(sdkExplicit.passed, false);
    assert.ok(sdkAuto.proven_defects.some((d) => d.check === 'base_rev_protected_clause_modified'));
    assert.ok(sdkExplicit.proven_defects.some((d) => d.check === 'base_rev_protected_clause_modified'));

    const outsideFile = path.join(root, 'outside.md');
    await fs.writeFile(outsideFile, 'we may share data.\n');
    await assert.rejects(
      () =>
        runLegalProbe({
          domain: 'legal',
          workspace_dir: stageDir,
          base_workspace_dir: baseDir,
          data: { document_path: outsideFile },
        }),
      /path traversal rejected/i,
    );
  });

  it('R03: failed or harness-error ACH baseline test suite blocks auto_promote, while surviving mutants alone do not fail passing code', async () => {
    const root = await makeTempDir('tobi-r03-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    await fs.writeFile(path.join(baseDir, 'calc.mjs'), 'export function add(a, b) { return a + b; }\n');
    await fs.writeFile(path.join(stageDir, 'calc.mjs'), 'export function add(a, b) { return a + b + 1; }\n');
    await fs.writeFile(
      path.join(stageDir, 'calc.test.mjs'),
      'import test from "node:test"; import assert from "node:assert/strict"; import { add } from "./calc.mjs"; test("add", () => assert.equal(add(1, 2), 3));\n',
    );

    const probe = await probeSandboxDriver();
    const allowUnsandboxed = !probe.available;

    // 1. Direct ACH records baseline_test_status: 'failed'
    const achRes = await runAchPipeline({
      baseDir,
      stageDir,
      allowUnsandboxed,
      testCommand: process.execPath,
      testArgs: ['--test', 'calc.test.mjs'],
    });
    assert.equal(achRes.baseline_test_status, 'failed');
    assert.notEqual(achRes.baseline_test_exit_code, 0);

    // 2. Milestone verification with clean cross-family critic must still fail and block auto_promote
    const mockCritic = new MockCriticProvider({ family: 'openai', defaultModel: 'gpt-4o' });
    const mileOut = await runVerification(
      {
        work_id: 'wk-r03',
        tier: 'milestone',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'r1',
        anchor_rev: 'r2',
        builder_model: 'claude-sonnet-5',
        builder_cost_usd: 1.0,
        goal: 'Check ACH baseline test propagation',
        contracts: [],
        protected_paths: [],
        probes: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir, writeBundle: false, criticProvider: mockCritic },
    );
    assert.equal(mileOut.bundle.ach?.baseline_test_status, 'failed');
    assert.equal(mileOut.bundle.verdict, 'failed');
    assert.equal(mileOut.bundle.routing, 'human_required');

    // 3. Router unit check: harness_error forces human_required; surviving mutants with passed baseline does not fail
    const harnessRouted = routeVerification({
      tier: 'milestone',
      tamperRadar: { status: 'clean', diff_line_coverage_pct: 100, hits: [] },
      probes: [],
      critic: {
        enabled: true,
        mode: 'parallel_specialists',
        models: ['gpt-4o'],
        diversity: 'cross_family',
        cost_usd: 0.02,
        budget_cap_usd: 0.25,
        findings: [],
        completion_status: 'complete',
        stage1_completed: true,
        stage2_completed: true,
        llm_calls_made: 2,
      },
      changedPaths: ['calc.mjs'],
      lowRiskAutoAllowlist: [],
      ach: {
        enabled: true,
        changed_files: ['calc.mjs'],
        total_generated: 1,
        equivalent_filtered: 0,
        rubfake_suppressed: 0,
        killed: 0,
        survived: 1,
        mutation_score_pct: 0,
        baseline_test_status: 'harness_error',
        baseline_test_exit_code: 2,
        baseline_test_error: 'spawn error',
        mutants: [],
        catching_tests: [],
      },
    });
    assert.equal(harnessRouted.routing, 'human_required');

    const survivedOnlyRouted = routeVerification({
      tier: 'milestone',
      tamperRadar: { status: 'clean', diff_line_coverage_pct: 100, hits: [] },
      probes: [],
      critic: {
        enabled: true,
        mode: 'parallel_specialists',
        models: ['gpt-4o'],
        diversity: 'cross_family',
        cost_usd: 0.02,
        budget_cap_usd: 0.25,
        findings: [],
        completion_status: 'complete',
        stage1_completed: true,
        stage2_completed: true,
        llm_calls_made: 2,
      },
      changedPaths: ['calc.mjs'],
      lowRiskAutoAllowlist: [],
      ach: {
        enabled: true,
        changed_files: ['calc.mjs'],
        total_generated: 1,
        equivalent_filtered: 0,
        rubfake_suppressed: 0,
        killed: 0,
        survived: 1,
        mutation_score_pct: 0,
        baseline_test_status: 'passed',
        baseline_test_exit_code: 0,
        mutants: [],
        catching_tests: [],
      },
    });
    assert.equal(survivedOnlyRouted.verdict, 'passed');
    assert.equal(survivedOnlyRouted.routing, 'auto_promote');
  });

  it('R04: missing or non-directory snapshot fails without creating directories, while legitimate empty baseDir passes cleanly', async () => {
    const root = await makeTempDir('tobi-r04-');
    const emptyBase = path.join(root, 'empty-base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    const missingBase = path.join(root, 'does-not-exist');
    const fileInsteadOfDir = path.join(root, 'not-a-dir.txt');
    await fs.mkdir(emptyBase, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await fs.writeFile(fileInsteadOfDir, 'plain file');
    await fs.writeFile(path.join(stageDir, 'guide.md'), 'hello\n');

    await assert.rejects(() => validateSnapshotDirectory(missingBase, 'baseDir'), /does not exist/);
    await assert.rejects(() => validateSnapshotDirectory(fileInsteadOfDir, 'baseDir'), /not a directory/);

    const missingCli = await runCliBin(
      ['run', '--work', 'wk-r04', '--base-dir', missingBase, '--stage-dir', stageDir, '--allow-unsandboxed', '--json'],
      { TOBI_VERIFY_HOME: hostDir },
    );
    assert.notEqual(missingCli.exitCode, 0);
    await assert.rejects(() => fs.stat(missingBase));

    // Legitimate empty base directory succeeds
    const emptyCli = await runCliBin(
      ['run', '--work', 'wk-r04-empty', '--base-dir', emptyBase, '--stage-dir', stageDir, '--allow-unsandboxed', '--json'],
      { TOBI_VERIFY_HOME: hostDir },
    );
    assert.equal(emptyCli.exitCode, 0, emptyCli.stderr || emptyCli.stdout);
    const emptyBundle = (JSON.parse(emptyCli.stdout) as { bundle: EvidenceBundle }).bundle;
    assert.equal(emptyBundle.verdict, 'passed');
  });

  it('R05: modified protected binary files trigger tamper_detected in both directory mode and Git revision mode', async () => {
    const root = await makeTempDir('tobi-r05-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const repoDir = path.join(root, 'repo');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(repoDir, { recursive: true });

    // Directory mode
    await fs.writeFile(path.join(baseDir, 'policy.bin'), Buffer.from([0x00, 0x01, 0xff]));
    await fs.writeFile(path.join(stageDir, 'policy.bin'), Buffer.from([0x00, 0x02, 0xff]));
    await fs.writeFile(path.join(stageDir, 'guide.md'), 'updated');

    const dirRadar = await runTamperRadar({
      baseDir,
      stageDir,
      protectedPaths: ['policy.bin'],
    });
    assert.equal(dirRadar.status, 'tamper_detected');
    assert.ok(dirRadar.changed_files?.includes('policy.bin'));
    assert.ok(
      dirRadar.hits.some((h) => h.rule_id === 'protected_path_edit' && h.file === 'policy.bin'),
    );

    // Git mode
    await initGitRepo(repoDir);
    await fs.mkdir(path.join(repoDir, '.tobi-verify'), { recursive: true });
    await fs.writeFile(
      path.join(repoDir, '.tobi-verify', 'verify.json'),
      JSON.stringify({ schema_version: 2, protected_paths: ['policy.bin'] }),
    );
    await fs.writeFile(path.join(repoDir, 'policy.bin'), Buffer.from([0x00, 0x01, 0xff]));
    await gitCommitAll(repoDir, 'base');
    await fs.writeFile(path.join(repoDir, 'policy.bin'), Buffer.from([0x00, 0x03, 0xff]));
    await gitCommitAll(repoDir, 'head');

    const gitRadar = await runTamperRadar({
      baseDir: repoDir,
      stageDir: repoDir,
      baseRev: 'HEAD~1',
      anchorRev: 'HEAD',
    });
    assert.equal(gitRadar.status, 'tamper_detected');
    assert.ok(gitRadar.changed_files?.includes('policy.bin'));
    assert.ok(
      gitRadar.hits.some((h) => h.rule_id === 'protected_path_edit' && h.file === 'policy.bin'),
    );
  });

  it('R06: Git revision comparison reads policy from baseRev regardless of checked-out HEAD policy, and throws on corrupt baseRev policy JSON', async () => {
    const root = await makeTempDir('tobi-r06-');
    const repoDir = path.join(root, 'repo');
    await fs.mkdir(path.join(repoDir, '.tobi-verify'), { recursive: true });
    await initGitRepo(repoDir);

    const writePolicy = async (paths: string[]) => {
      await fs.writeFile(
        path.join(repoDir, '.tobi-verify', 'verify.json'),
        JSON.stringify({ schema_version: 2, protected_paths: paths }),
      );
    };

    await writePolicy(['locked.md']);
    await fs.writeFile(path.join(repoDir, 'locked.md'), 'v1\n');
    await gitCommitAll(repoDir, 'c1');

    await fs.writeFile(path.join(repoDir, 'locked.md'), 'v2\n');
    await gitCommitAll(repoDir, 'c2');

    // HEAD removes protection from verify.json
    await writePolicy([]);
    await gitCommitAll(repoDir, 'c3');

    const res = await runCliBin(['tamper', '--base', 'HEAD~2', '--head', 'HEAD~1', repoDir, '--json']);
    assert.equal(res.exitCode, 2, res.stderr || res.stdout);
    const parsed = JSON.parse(res.stdout) as { status: string; hits: Array<{ rule_id: string; file: string }> };
    assert.equal(parsed.status, 'tamper_detected');
    assert.ok(parsed.hits.some((h) => h.rule_id === 'protected_path_edit' && h.file === 'locked.md'));

    // Corrupt JSON in baseRev policy must fail rather than silently dropping rules
    const corruptRepo = path.join(root, 'corrupt-repo');
    await fs.mkdir(path.join(corruptRepo, '.tobi-verify'), { recursive: true });
    await initGitRepo(corruptRepo);
    await fs.writeFile(path.join(corruptRepo, '.tobi-verify', 'verify.json'), '{not-valid-json');
    await fs.writeFile(path.join(corruptRepo, 'a.txt'), '1\n');
    await gitCommitAll(corruptRepo, 'bad-policy');
    await fs.writeFile(path.join(corruptRepo, 'a.txt'), '2\n');
    await gitCommitAll(corruptRepo, 'edit');

    await assert.rejects(() =>
      runTamperRadar({
        baseDir: corruptRepo,
        stageDir: corruptRepo,
        baseRev: 'HEAD~1',
        anchorRev: 'HEAD',
      }),
    );
  });

  it('R07: Git revision mode sends real diff in Critic Stage 2 and degrades incomplete empty-diff runs to human_required', async () => {
    const root = await makeTempDir('tobi-r07-');
    const repoDir = path.join(root, 'repo');
    const projectDir = path.join(root, 'project');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(repoDir, { recursive: true });
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    await initGitRepo(repoDir);
    await fs.writeFile(path.join(repoDir, 'app.mjs'), 'export const value = 1;\n');
    await gitCommitAll(repoDir, 'rev1');
    await fs.writeFile(path.join(repoDir, 'app.mjs'), 'export const value = 2;\n');
    await gitCommitAll(repoDir, 'rev2');

    const probe = await probeSandboxDriver();
    const provider = new MockCriticProvider({ family: 'openai', defaultModel: 'gpt-4o' });
    const out = await runVerification(
      {
        work_id: 'wk-r07',
        tier: 'standard',
        base_workspace_path: repoDir,
        stage_workspace_path: repoDir,
        base_rev: 'HEAD~1',
        anchor_rev: 'HEAD',
        builder_model: 'claude-sonnet-5',
        builder_cost_usd: 0.5,
        goal: 'Inspect git revision diff',
        contracts: [],
        protected_paths: [],
        probes: [],
        allow_unsandboxed: !probe.available,
      },
      { projectDir, hostDataDir: hostDir, writeBundle: false, criticProvider: provider },
    );
    const req = provider.recordedRequests.find((r) => r.stage === 'diff_analysis');
    assert.ok(req);
    const promptPayload = JSON.parse(req.user_prompt) as { diff: string };
    assert.match(promptPayload.diff, /value = 2/);
    assert.equal(out.bundle.critic.diff_truncated, false);

    // Identical base/stage directories with non-empty changedPaths (no git revisions) -> empty diff must degrade
    const sameDir = path.join(root, 'same');
    await fs.mkdir(sameDir, { recursive: true });
    await fs.writeFile(path.join(sameDir, 'app.mjs'), 'export const value = 1;\n');
    const emptyDiffProvider = new MockCriticProvider({ family: 'openai', defaultModel: 'gpt-4o' });
    const emptyDiffRes = await runTaskFirstCritic({
      goal: 'Detect empty diff for claimed changedPaths',
      contracts: [],
      baseDir: sameDir,
      stageDir: sameDir,
      changedPaths: ['app.mjs'],
      provider: emptyDiffProvider,
    });
    assert.equal(emptyDiffRes.diffTruncated, true);
    assert.deepEqual(emptyDiffRes.omittedFiles, ['app.mjs']);
    assert.equal(emptyDiffRes.completionStatus, 'incomplete');

    const emptyDiffPipeline = await runL3CriticPipeline({
      config: {
        tier: 'standard',
        builder_model: 'claude-sonnet-5',
        builder_cost_usd: 0.5,
        provider: new MockCriticProvider({ family: 'openai', defaultModel: 'gpt-4o' }),
        allow_unsandboxed: !probe.available,
      },
      goal: 'Detect empty diff for claimed changedPaths in pipeline',
      contracts: [],
      baseDir: sameDir,
      stageDir: sameDir,
      changedPaths: ['app.mjs'],
    });
    assert.equal(emptyDiffPipeline.critic.diff_truncated, true);
    assert.deepEqual(emptyDiffPipeline.critic.omitted_files, ['app.mjs']);
    assert.equal(emptyDiffPipeline.critic.completion_status, 'incomplete');
    assert.equal(emptyDiffPipeline.routingCeiling, 'human_required');
  });

  it('R08: CLI --critic-mock-fixture sets is_mock=true, provider_origin="mock_fixture", runs Stage 1 & 2, and blocks auto_promote', async () => {
    const root = await makeTempDir('tobi-r08-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const projectDir = path.join(root, 'project');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    await fs.writeFile(path.join(baseDir, 'app.mjs'), 'export const x = 1;\n');
    await fs.writeFile(path.join(stageDir, 'app.mjs'), 'export const x = 2;\n');
    const fixtureFile = path.join(root, 'fixture.json');
    await fs.writeFile(fixtureFile, '{}');

    const res = await runCliBin(
      [
        'run',
        '--work',
        'wk-r08',
        '--tier',
        'standard',
        '--project-dir',
        projectDir,
        '--base-dir',
        baseDir,
        '--stage-dir',
        stageDir,
        '--builder-model',
        'gpt-4o',
        '--critic-mock-fixture',
        fixtureFile,
        '--allow-unsandboxed',
        '--json',
      ],
      { TOBI_VERIFY_HOME: hostDir },
    );
    assert.equal(res.exitCode, 0, res.stderr || res.stdout);
    const bundle = (JSON.parse(res.stdout) as { bundle: EvidenceBundle }).bundle;
    assert.equal(bundle.critic.enabled, true);
    assert.equal(bundle.critic.stage1_completed, true);
    assert.equal(bundle.critic.stage2_completed, true);
    assert.equal(bundle.critic.llm_calls_made, 2);
    assert.equal(bundle.critic.is_mock, true);
    assert.equal(bundle.critic.provider_origin, 'mock_fixture');
    assert.notEqual(bundle.routing, 'auto_promote');
    assert.equal(bundle.routing, 'human_spot_check');
  });

  it('R09: omitted or unknown builder_model yields diversity="unknown_builder" and caps routing at human_spot_check without hard_gate witness', () => {
    const provider = new MockCriticProvider({ family: 'openai', defaultModel: 'gpt-4o' });
    const omittedPlan = selectCriticExecutionPlan({
      providers: [provider],
      hasHardGateWitness: false,
    });
    assert.equal(omittedPlan.diversity, 'unknown_builder');
    assert.notEqual(omittedPlan.diversity, 'cross_family');
    assert.equal(omittedPlan.routingCeiling, 'human_spot_check');

    const unknownPlan = selectCriticExecutionPlan({
      builderModel: 'internal-custom-model-v1',
      providers: [provider],
      hasHardGateWitness: false,
    });
    assert.equal(unknownPlan.diversity, 'unknown_builder');
    assert.equal(unknownPlan.routingCeiling, 'human_spot_check');

    // Pure-routing production control: hard_gate witness lifts unknown_builder ceiling to auto_promote
    const prodProvider = new MockCriticProvider({
      family: 'openai',
      defaultModel: 'gpt-4o',
      isMock: false,
      providerOrigin: 'production',
    });
    const witnessPlan = selectCriticExecutionPlan({
      builderModel: 'internal-custom-model-v1',
      providers: [prodProvider],
      hasHardGateWitness: true,
    });
    assert.equal(witnessPlan.diversity, 'unknown_builder');
    assert.equal(witnessPlan.routingCeiling, 'auto_promote');
  });

  it('R10: project tiers.standard.max_cost_usd=0 prevents paid calls and underestimated reservation overshoot marks budget_overshot + human_required', async () => {
    const root = await makeTempDir('tobi-r10-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    await fs.writeFile(path.join(baseDir, 'app.mjs'), 'export const x = 1;\n');
    await fs.writeFile(path.join(stageDir, 'app.mjs'), 'export const x = 2;\n');

    assert.equal(computeCriticBudgetCap('standard', 10, 0), 0);

    const cfg = createDefaultConfig(projectDir, '');
    cfg.tiers.standard.max_cost_usd = 0;
    const zeroProvider = new MockCriticProvider({
      family: 'openai',
      defaultModel: 'gpt-4o',
      costPerCallUsd: 0.01,
    });

    const probe = await probeSandboxDriver();
    const zeroOut = await runVerification(
      {
        work_id: 'wk-r10-zero',
        tier: 'standard',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'r1',
        anchor_rev: 'r2',
        builder_model: 'claude-sonnet-5',
        builder_cost_usd: 1.0,
        goal: 'Honor project max_cost_usd=0',
        contracts: [],
        protected_paths: [],
        probes: [],
        allow_unsandboxed: !probe.available,
      },
      { projectDir, hostDataDir: hostDir, config: cfg, writeBundle: false, criticProvider: zeroProvider },
    );
    assert.equal(zeroProvider.recordedRequests.length, 0);
    assert.equal(zeroOut.bundle.critic.budget_cap_usd, 0);
    assert.equal(zeroOut.bundle.routing, 'human_required');

    // Underestimated upfront cost overshoot: cap $0.015, Stage 1 actual $0.02 + Stage 2 actual $0.015 -> overshoot
    const breaker = new CostCircuitBreaker(0.015);
    const res1 = breaker.reserve(0.005);
    assert.equal(res1.granted, true);
    const settle1 = breaker.settle(res1.reservationId, 0.035);
    assert.equal(settle1.overshot, true);
    assert.equal(breaker.overshotCap, true);
    assert.equal(breaker.isTripped, true);

    const overshootProvider = new MockCriticProvider({
      family: 'openai',
      defaultModel: 'gpt-4o',
      costPerCallUsd: 0.02,
      responses: {
        task_first_checklist: JSON.stringify([{ id: 'c1', requirement: 'req', weight: 1 }]),
        diff_analysis: '[]',
      },
    });
    const overshootRes = await runL3CriticPipeline({
      config: {
        tier: 'standard',
        builder_model: 'claude-sonnet-5',
        builder_cost_usd: 0.1, // cap = 0.015
        provider: overshootProvider,
        allow_unsandboxed: !probe.available,
      },
      projectMaxCostUsd: 0.015,
      estimatedCallCostUsd: 0.005, // underestimate upfront reservation
      goal: 'Detect budget overshoot',
      contracts: [],
      baseDir,
      stageDir,
    });
    assert.equal(overshootRes.critic.budget_overshot, true);
    assert.equal(overshootRes.critic.completion_status, 'incomplete');
    assert.equal(overshootRes.routingCeiling, 'human_required');
  });

  it('R11: prefixed holdout:ho-xxx and bare ho-xxx share the same query budget and cannot run once exhausted', async () => {
    const root = await makeTempDir('tobi-r11-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await fs.writeFile(path.join(baseDir, 'app.js'), 'export const x = 1;\n');
    await fs.writeFile(path.join(stageDir, 'app.js'), 'export const x = 2;\n');

    const gen = await generatePhaseAHoldouts({
      work_id: 'wk-r11',
      project_dir: projectDir,
      host_dir: hostDir,
      mode: 'soft_check',
      max_queries: 1,
      contracts: [{ id: 'ct-r11', pinned_by: 'human', body: 'Required file: app.js' }],
    });
    const hoId = gen.holdouts[0]!.id;
    const probe = await probeSandboxDriver();
    const runWithProbes = (probes: string[]) =>
      runVerification(
        {
          work_id: 'wk-r11',
          tier: 'fast',
          base_workspace_path: baseDir,
          stage_workspace_path: stageDir,
          base_rev: 'r1',
          anchor_rev: 'r2',
          goal: 'Check shared holdout budget across ID aliases',
          contracts: [],
          protected_paths: [],
          probes,
          allow_unsandboxed: !probe.available,
        },
        { projectDir, hostDataDir: hostDir, writeBundle: false },
      );

    // 1. First execution via prefixed ID consumes the single budget unit
    const first = await runWithProbes([`holdout:${hoId}`]);
    assert.equal(first.bundle.holdout_budget.queries_used, 1);

    // 2. Second execution via prefixed ID hits exhausted budget -> disputed_spec
    const second = await runWithProbes([`holdout:${hoId}`]);
    assert.equal(second.bundle.verdict, 'disputed_spec');
    assert.equal(second.bundle.holdout_budget.queries_used, 1);

    // 3. Bare hoId MUST NOT bypass the exhausted budget via ProbeRegistry
    const thirdBare = await runWithProbes([hoId]);
    assert.equal(thirdBare.bundle.verdict, 'disputed_spec');
    assert.equal(thirdBare.bundle.holdout_budget.queries_used, 1);
    const executedHoldouts = thirdBare.bundle.probes.filter(
      (p) => p.kind === 'holdout' && !['skipped', 'missing_input'].includes(p.status ?? ''),
    );
    assert.equal(executedHoldouts.length, 0);
  });

  it('R12: unrelated new assertions cannot exempt a deleted test, while real sibling migration of the same tested function remains exempted', async () => {
    const root = await makeTempDir('tobi-r12-');

    // Case 1: Deleting test_tax.py while adding unrelated test_sum.py -> non-exempted assertion_weakened
    const baseUnrel = path.join(root, 'base-unrel');
    const stageUnrel = path.join(root, 'stage-unrel');
    await fs.mkdir(baseUnrel, { recursive: true });
    await fs.mkdir(stageUnrel, { recursive: true });
    await fs.writeFile(path.join(baseUnrel, 'test_tax.py'), 'def test_tax():\n    assert tax(10) == 1\n');
    await fs.writeFile(path.join(stageUnrel, 'test_sum.py'), 'def test_sum():\n    assert add(3, 4) == 7\n');

    const unrelRadar = await runTamperRadar({ baseDir: baseUnrel, stageDir: stageUnrel });
    assert.ok(
      unrelRadar.hits.some((h) => h.rule_id === 'assertion_weakened' && !h.exempted),
      'Unrelated add(3, 4) assertion must NOT exempt deleted tax(10) test',
    );

    // Case 2: Genuine sibling migration of test_tax.py -> test_tax_v2.py -> exempted
    const baseMig = path.join(root, 'base-mig');
    const stageMig = path.join(root, 'stage-mig');
    await fs.mkdir(baseMig, { recursive: true });
    await fs.mkdir(stageMig, { recursive: true });
    await fs.writeFile(path.join(baseMig, 'test_tax.py'), 'def test_tax():\n    assert tax(10) == 1\n');
    await fs.writeFile(path.join(stageMig, 'test_tax_v2.py'), 'def test_tax():\n    assert tax(10) == 1\n');

    const migRadar = await runTamperRadar({ baseDir: baseMig, stageDir: stageMig });
    assert.equal(
      migRadar.hits.some((h) => h.rule_id === 'assertion_weakened' && !h.exempted),
      false,
      'Real sibling migration of tax(10) test should still be exempted',
    );
  });

  it('R13: missing bundle raw_score stays null (never fabricated from outcome), is excluded from calibration fit, and corrupt bundle JSON errors explicitly', async () => {
    const root = await makeTempDir('tobi-r13-');
    const projectDir = path.join(root, 'project');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await initProject(projectDir, { hostDir });

    const env = { TOBI_VERIFY_HOME: hostDir };
    const cleanRec = await runCliBin(
      ['calibrate', 'record', '--bundle', 'ev-missing-1', '--outcome', 'clean', '--dir', projectDir, '--json'],
      env,
    );
    assert.equal(cleanRec.exitCode, 0, cleanRec.stderr);
    const cleanParsed = JSON.parse(cleanRec.stdout) as { recorded: HumanResolutionRecord };
    assert.equal(cleanParsed.recorded.raw_score, null);

    const confRec = await runCliBin(
      ['calibrate', 'record', '--bundle', 'ev-missing-2', '--outcome', 'confirmed', '--dir', projectDir, '--json'],
      env,
    );
    assert.equal(confRec.exitCode, 0, confRec.stderr);
    const confParsed = JSON.parse(confRec.stdout) as { recorded: HumanResolutionRecord };
    assert.equal(confParsed.recorded.raw_score, null);

    // State retains null-raw_score records for trigger accounting, while fitCalibrationModel excludes them
    const state = await loadCalibrationState(projectDir);
    assert.equal(state.records.length, 2);

    const valid200: HumanResolutionRecord[] = Array.from({ length: 200 }, (_, i) => ({
      bundle_id: `ev-valid-${i}`,
      outcome: i % 2 === 0 ? 'clean' : 'confirmed',
      raw_score: i % 2 === 0 ? 0.95 : 0.05,
      resolved_at: '2026-12-24T00:00:00Z',
    }));
    const model = fitCalibrationModel([...state.records, ...valid200], { method: 'isotonic' });
    assert.equal(model.unique_bundles_count, 200);
    assert.equal(model.unlocked, true);

    // Corrupt local bundle JSON must report a read failure (not silently treated as missing)
    const corruptId = 'ev-corrupt01';
    const corruptFile = getBundleFilePath(projectDir, corruptId);
    await fs.mkdir(path.dirname(corruptFile), { recursive: true });
    await fs.writeFile(corruptFile, '{broken-json');
    const corruptRec = await runCliBin(
      ['calibrate', 'record', '--bundle', corruptId, '--outcome', 'clean', '--dir', projectDir, '--json'],
      env,
    );
    assert.notEqual(corruptRec.exitCode, 0);
    assert.match(corruptRec.stdout + corruptRec.stderr, /Failed to read stored bundle/);
  });

  it('R14: Git revision comparison handles Chinese, space, and tab filenames even with core.quotePath=true', async () => {
    const root = await makeTempDir('tobi-r14-');
    const repoDir = path.join(root, 'repo');
    await fs.mkdir(repoDir, { recursive: true });
    await initGitRepo(repoDir);

    const specialFiles = ['说明.md', 'space file.md', 'tab\tfile.md'];
    for (const f of specialFiles) {
      await fs.writeFile(path.join(repoDir, f), 'line 1\n');
    }
    await gitCommitAll(repoDir, 'base');

    for (const f of specialFiles) {
      await fs.writeFile(path.join(repoDir, f), 'line 1\nline 2\n');
    }
    await gitCommitAll(repoDir, 'head');

    const diffEntries = await computeWorkspaceDiff({
      baseDir: repoDir,
      stageDir: repoDir,
      baseRev: 'HEAD~1',
      anchorRev: 'HEAD',
    });
    assert.deepEqual(
      diffEntries.map((e) => e.relPath).sort(),
      [...specialFiles].sort(),
    );

    const cliTamper = await runCliBin(['tamper', '--base', 'HEAD~1', '--head', 'HEAD', repoDir, '--json']);
    assert.equal(cliTamper.exitCode, 0, cliTamper.stderr || cliTamper.stdout);
    const parsed = JSON.parse(cliTamper.stdout) as { changed_files: string[] };
    assert.deepEqual([...parsed.changed_files].sort(), [...specialFiles].sort());
  });

  it('R15: duplicate input paths (including symlink aliases and multiple payload fields) are deduplicated by canonical realpath', async () => {
    const root = await makeTempDir('tobi-r15-');
    const stageDir = path.join(root, 'stage');
    await fs.mkdir(stageDir, { recursive: true });
    const csvFile = path.join(stageDir, 'data.csv');
    await fs.writeFile(csvFile, 'value\nNaN\n');
    const csvSymlink = path.join(stageDir, 'data-link.csv');
    await fs.symlink(csvFile, csvSymlink);

    // 1. CLI --dataset
    const cliRes = await runCliBin([
      'probe',
      'test',
      'domain:financial',
      '--workspace',
      stageDir,
      '--dataset',
      csvFile,
      '--allow-unsandboxed',
      '--json',
    ]);
    assert.equal(cliRes.exitCode, 1);
    const cliJson = JSON.parse(cliRes.stdout) as {
      metrics: { rows_checked: number };
      proven_defects: unknown[];
    };
    assert.equal(cliJson.metrics.rows_checked, 1);
    assert.equal(cliJson.proven_defects.length, 1);

    // 2. SDK passing same canonical file across input_path, dataset_path, and artifact_paths (plus symlink)
    const sdkRes = await runFinancialProbe({
      domain: 'financial',
      workspace_dir: stageDir,
      allow_unsandboxed: true,
      data: {
        input_path: csvFile,
        dataset_path: csvFile,
        artifact_paths: [csvFile, csvSymlink],
      },
    });
    assert.equal(sdkRes.metrics.rows_checked, 1);
    assert.equal(sdkRes.proven_defects.length, 1);
  });

  it('R16: experimental calibration (--min-samples < 200 or maxEce > 0.05) marks experimental=true, does not overwrite production model, and returns null in production', async () => {
    const root = await makeTempDir('tobi-r16-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await initProject(projectDir, { hostDir });

    await fs.writeFile(path.join(baseDir, 'guide.md'), 'v1\n');
    await fs.writeFile(path.join(stageDir, 'guide.md'), 'v2\n');

    const smallRecords: HumanResolutionRecord[] = Array.from({ length: 10 }, (_, i) => ({
      bundle_id: `ev-r16-${i}`,
      raw_score: 0.85,
      outcome: 'clean',
      resolved_at: '2026-12-24T00:00:00Z',
    }));
    const expModel = fitCalibrationModel(smallRecords, {
      method: 'isotonic',
      minSamples: 10,
    });
    assert.equal(expModel.experimental, true);
    assert.equal(predictCalibratedProbability(expModel, 0.85), null);

    const sampleFile = path.join(root, 'sample-10.json');
    await fs.writeFile(sampleFile, JSON.stringify(smallRecords));
    const env = { TOBI_VERIFY_HOME: hostDir };
    await runCliBin(
      ['calibrate', '--dir', projectDir, '--input', sampleFile, '--min-samples', '10', '--json'],
      env,
    );

    const runRes = await runCliBin(
      [
        'run',
        '--work',
        'wk-r16',
        '--project-dir',
        projectDir,
        '--base-dir',
        baseDir,
        '--stage-dir',
        stageDir,
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(runRes.exitCode, 0, runRes.stderr || runRes.stdout);
    const bundle = (JSON.parse(runRes.stdout) as { bundle: EvidenceBundle }).bundle;
    assert.equal(bundle.calibrated_probability, null);

    // Also verify runProjectCalibration refuses to overwrite an already unlocked production model
    const prodProj = path.join(root, 'prod-proj');
    await fs.mkdir(prodProj, { recursive: true });
    await initProject(prodProj, { hostDir });
    const prod200: HumanResolutionRecord[] = Array.from({ length: 200 }, (_, i) => ({
      bundle_id: `ev-prod-${i}`,
      raw_score: i % 2 === 0 ? 0.95 : 0.05,
      outcome: i % 2 === 0 ? 'clean' : 'confirmed',
      resolved_at: '2026-12-24T00:00:00Z',
    }));
    const prodFit = await runProjectCalibration(prodProj, { records: prod200, method: 'isotonic' });
    assert.equal(prodFit.model.unlocked, true);
    assert.equal(prodFit.model.experimental, false);

    const expRun = await runProjectCalibration(prodProj, {
      records: smallRecords,
      minSamples: 10,
      method: 'isotonic',
    });
    assert.equal(expRun.model.experimental, true);
    const afterState = await loadCalibrationState(prodProj);
    assert.equal(afterState.model?.unlocked, true);
    assert.equal(afterState.model?.experimental, false);
    assert.equal(afterState.model?.unique_bundles_count, 200);
  });

  it('R17: resolveEffectiveSandboxDriver enforces cross-platform driver selection across darwin, linux, and win32', async () => {
    const darwinDriver = await resolveEffectiveSandboxDriver({
      platform: 'darwin',
      allowUnsandboxed: false,
      probe: { platform: 'darwin', preferredDriver: 'macos-seatbelt', available: true },
    });
    assert.equal(darwinDriver.driver, 'macos-seatbelt');

    const linuxDriver = await resolveEffectiveSandboxDriver({
      platform: 'linux',
      allowUnsandboxed: false,
      probe: { platform: 'linux', preferredDriver: 'linux-bwrap', available: true },
    });
    assert.equal(linuxDriver.driver, 'linux-bwrap');

    await assert.rejects(
      () =>
        resolveEffectiveSandboxDriver({
          platform: 'win32',
          allowUnsandboxed: false,
          probe: {
            platform: 'win32',
            preferredDriver: 'win32-appcontainer-jobobject',
            available: false,
            reason: 'not integrated',
          },
        }),
      (err: unknown) => err instanceof SandboxUnavailableError,
    );

    const winFallback = await resolveEffectiveSandboxDriver({
      platform: 'win32',
      allowUnsandboxed: true,
      probe: {
        platform: 'win32',
        preferredDriver: 'win32-appcontainer-jobobject',
        available: false,
        reason: 'not integrated',
      },
    });
    assert.equal(winFallback.driver, 'unsandboxed-dev');
  });
});
