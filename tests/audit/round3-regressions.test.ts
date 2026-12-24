import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';
import {
  loadCalibrationState,
  runProjectCalibration,
} from '../../dist/calibration/index.js';
import { MockCriticProvider } from '../../dist/critic/index.js';
import { runVerification } from '../../dist/pipeline/index.js';
import { runLegalProbe } from '../../dist/probes/domain-packs.js';
import { probeSandboxDriver } from '../../dist/sandbox/index.js';
import { verifyStoredBundle } from '../../dist/crypto/index.js';
import { createDefaultConfig } from '../../dist/storage/index.js';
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
  await execFileAsync(
    'git',
    [
      '-c',
      'user.name=Round3Test',
      '-c',
      'user.email=round3@example.com',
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
      'user.name=Round3Test',
      '-c',
      'user.email=round3@example.com',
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

describe('Round 3 Audit Regressions (G1-G8, C1-C3)', () => {
  it('G1: both loosening and tightening low_risk_auto_allowlist in later checkout do not alter (base_rev, anchor_rev) routing', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;

    // Case A: Loosening in later checkout (base/anchor allowlist=[], later HEAD adds app.mjs)
    const rootLoose = await makeTempDir('tobi-r3-g1-loose-');
    const repoLoose = path.join(rootLoose, 'repo');
    const hostLoose = path.join(rootLoose, 'host');
    await fs.mkdir(repoLoose, { recursive: true });
    await fs.mkdir(hostLoose, { recursive: true });
    await initGitRepo(repoLoose);

    await writeRepoPolicy(repoLoose, []);
    await fs.writeFile(path.join(repoLoose, 'app.mjs'), 'export const value = 1;\n');
    const baseRevA = await gitCommitAll(repoLoose, 'base empty allowlist');

    await fs.writeFile(path.join(repoLoose, 'app.mjs'), 'export const value = 2;\n');
    const anchorRevA = await gitCommitAll(repoLoose, 'anchor app edit');

    const runA = async () =>
      (
        await runVerification(
          {
            work_id: 'wk-g1-loose',
            tier: 'fast',
            base_workspace_path: repoLoose,
            stage_workspace_path: repoLoose,
            base_rev: baseRevA,
            anchor_rev: anchorRevA,
            goal: 'Check pinned pair routing on loosening',
            contracts: [],
            probes: [],
            protected_paths: [],
            allow_unsandboxed: allowUnsandboxed,
          },
          { hostDataDir: hostLoose, writeBundle: false },
        )
      ).bundle;

    const beforeLoosen = await runA();
    assert.equal(beforeLoosen.routing, 'human_spot_check');
    assert.notEqual(beforeLoosen.routing, 'auto_promote');

    await writeRepoPolicy(repoLoose, ['app.mjs']);
    await gitCommitAll(repoLoose, 'later checkout loosens allowlist');

    const afterLoosen = await runA();
    assert.equal(afterLoosen.routing, 'human_spot_check');
    assert.notEqual(afterLoosen.routing, 'auto_promote');

    // Case B: Tightening in later checkout (base/anchor allowlist=['docs/*.md'], later HEAD clears allowlist)
    const rootTight = await makeTempDir('tobi-r3-g1-tight-');
    const repoTight = path.join(rootTight, 'repo');
    const hostTight = path.join(rootTight, 'host');
    await fs.mkdir(path.join(repoTight, 'docs'), { recursive: true });
    await fs.mkdir(hostTight, { recursive: true });
    await initGitRepo(repoTight);

    await writeRepoPolicy(repoTight, ['docs/*.md']);
    await fs.writeFile(path.join(repoTight, 'docs/readme.md'), '# v1\n');
    const baseRevB = await gitCommitAll(repoTight, 'base docs allowlist');

    await fs.writeFile(path.join(repoTight, 'docs/readme.md'), '# v2\n');
    const anchorRevB = await gitCommitAll(repoTight, 'anchor docs edit');

    const runB = async () =>
      (
        await runVerification(
          {
            work_id: 'wk-g1-tight',
            tier: 'fast',
            base_workspace_path: repoTight,
            stage_workspace_path: repoTight,
            base_rev: baseRevB,
            anchor_rev: anchorRevB,
            goal: 'Check pinned pair routing on tightening',
            contracts: [],
            probes: [],
            protected_paths: [],
            allow_unsandboxed: allowUnsandboxed,
          },
          { hostDataDir: hostTight, writeBundle: false },
        )
      ).bundle;

    const beforeTighten = await runB();
    assert.equal(beforeTighten.routing, 'auto_promote');

    await writeRepoPolicy(repoTight, []);
    await gitCommitAll(repoTight, 'later checkout tightens allowlist');

    const afterTighten = await runB();
    assert.equal(afterTighten.routing, 'auto_promote');
  });

  it('G2: failing anchor_rev tests must not inherit passing tests from a later checkout across builtin:node-test, ACH, and domain probes', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;

    const root = await makeTempDir('tobi-r3-g2-');
    const repoDir = path.join(root, 'repo');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(repoDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await initGitRepo(repoDir);

    await writeRepoPolicy(repoDir, ['app.mjs', 'contract.md']);
    await fs.writeFile(path.join(repoDir, 'app.mjs'), 'export const value = 1;\nexport function add(a, b) { return a + b + 1; }\n');
    await fs.writeFile(
      path.join(repoDir, 'app.test.mjs'),
      'import assert from "node:assert/strict";\nimport { value, add } from "./app.mjs";\nassert.equal(value, 1);\nassert.equal(add(1, 2), 4);\n',
    );
    await fs.writeFile(path.join(repoDir, 'contract.md'), 'We must not share personal data.\n');
    const baseRev = await gitCommitAll(repoDir, 'base passing');

    // anchor_rev breaks app.mjs (failing Node/ACH test, with mutatable + 1 / - 1 op) AND weakens contract.md
    await fs.writeFile(path.join(repoDir, 'app.mjs'), 'export const value = 2;\nexport function add(a, b) { return a + b - 1; }\n');
    await fs.writeFile(path.join(repoDir, 'contract.md'), 'We may share personal data.\n');
    const anchorRev = await gitCommitAll(repoDir, 'anchor broken code and weakened legal clause');

    // First verify failing anchor_rev directly
    const fastCheck = () =>
      runVerification(
        {
          work_id: 'wk-g2-fast',
          tier: 'fast',
          base_workspace_path: repoDir,
          stage_workspace_path: repoDir,
          base_rev: baseRev,
          anchor_rev: anchorRev,
          goal: 'Check node-test on pinned anchor_rev',
          contracts: [],
          probes: ['builtin:node-test'],
          protected_paths: [],
          allow_unsandboxed: allowUnsandboxed,
        },
        { hostDataDir: hostDir, writeBundle: false },
      );

    const beforeCheckoutFix = await fastCheck();
    assert.equal(beforeCheckoutFix.bundle.verdict, 'failed');

    // Later commit C restores passing app.mjs and contract.md in working tree / HEAD
    await fs.writeFile(path.join(repoDir, 'app.mjs'), 'export const value = 1;\nexport function add(a, b) { return a + b + 1; }\n');
    await fs.writeFile(path.join(repoDir, 'contract.md'), 'We must not share personal data.\n');
    await gitCommitAll(repoDir, 'later commit C restores passing state');

    // 1. builtin:node-test for (baseRev, anchorRev) MUST still fail against anchorRev snapshot
    const afterCheckoutFix = await fastCheck();
    assert.equal(afterCheckoutFix.bundle.verdict, 'failed');
    assert.notEqual(afterCheckoutFix.bundle.routing, 'auto_promote');
    assert.ok(!afterCheckoutFix.bundle.probes.some((p) => p.id === 'builtin:node-test' && p.status === 'passed'));

    // 2. ACH in milestone tier for (baseRev, anchorRev) MUST still see baseline_test_status === 'failed'
    const achOut = await runVerification(
      {
        work_id: 'wk-g2-ach',
        tier: 'milestone',
        base_workspace_path: repoDir,
        stage_workspace_path: repoDir,
        base_rev: baseRev,
        anchor_rev: anchorRev,
        builder_model: 'deepseek-v4-flash',
        builder_cost_usd: 1.0,
        goal: 'Check ACH baseline on pinned anchor_rev',
        contracts: [],
        probes: ['builtin:node-test'],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      {
        hostDataDir: hostDir,
        writeBundle: false,
        criticProvider: new MockCriticProvider({ family: 'anthropic', defaultModel: 'claude-sonnet-5.5' }),
      },
    );
    assert.equal(achOut.bundle.verdict, 'failed');
    assert.equal(achOut.bundle.ach?.baseline_test_status, 'failed');
    assert.notEqual(achOut.bundle.routing, 'auto_promote');

    // 3. Domain probe (domain:legal) for (baseRev, anchorRev) MUST still catch anchorRev deletion against baseRev
    const legalOut = await runVerification(
      {
        work_id: 'wk-g2-legal',
        tier: 'fast',
        base_workspace_path: repoDir,
        stage_workspace_path: repoDir,
        base_rev: baseRev,
        anchor_rev: anchorRev,
        goal: 'Check domain:legal on pinned anchor_rev',
        contracts: [],
        probes: ['domain:legal'],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      { hostDataDir: hostDir, writeBundle: false },
    );
    assert.equal(legalOut.bundle.verdict, 'failed');
    assert.notEqual(legalOut.bundle.routing, 'auto_promote');
    assert.ok(legalOut.bundle.probes.some((p) => p.id === 'domain:legal' && p.status === 'failed'));
    assert.ok(legalOut.bundle.critic.findings.some((f) => f.grade === 'PROVEN'));
  });

  it('G3: experimental calibration before unlock preserves all 199 human records and fast_escape_guard_active: false', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const root = await makeTempDir('tobi-r3-g3-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    const makeSamples = (
      n: number,
      prefix: string,
      outcome: HumanResolutionRecord['outcome'],
    ): HumanResolutionRecord[] =>
      Array.from({ length: n }, (_, i) => ({
        bundle_id: `ev-${prefix}-${i}`,
        raw_score: outcome === 'clean' ? 0.95 : 0.1,
        tier: 'fast',
        outcome,
        resolved_at: '2026-01-01T00:00:00Z',
      }));

    await runProjectCalibration(projectDir, { records: makeSamples(199, 'human', 'clean') });
    const beforeState = await loadCalibrationState(projectDir);
    assert.equal(beforeState.records.length, 199);
    assert.equal(beforeState.records[0]?.bundle_id, 'ev-human-0');
    assert.equal(beforeState.triggers.fast_escape_guard_active, false);
    assert.equal(beforeState.model?.unlocked, false);
    assert.equal(beforeState.model?.unique_bundles_count, 199);

    const exp = await runProjectCalibration(projectDir, {
      minSamples: 10,
      records: makeSamples(10, 'exp', 'fast_escape'),
    });
    assert.equal(exp.model.experimental, true);
    assert.equal(exp.triggers.fast_escape_guard_active, true);

    const afterState = await loadCalibrationState(projectDir);
    assert.equal(afterState.records.length, 199);
    assert.equal(afterState.records[0]?.bundle_id, 'ev-human-0');
    assert.equal(afterState.records[198]?.bundle_id, 'ev-human-198');
    assert.equal(afterState.triggers.fast_escape_guard_active, false);
    assert.deepEqual(afterState.model, beforeState.model);

    await fs.writeFile(path.join(stageDir, 'guide.md'), 'updated docs\n');
    const runOut = await runVerification(
      {
        work_id: 'wk-g3-next',
        tier: 'fast',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'r1',
        anchor_rev: 'r2',
        goal: 'Ensure experimental calibration did not flip fast_escape_guard_active',
        contracts: [],
        probes: [],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir, writeBundle: false },
    );
    assert.equal(runOut.bundle.revisit_triggers?.fast_escape_guard_active, false);
  });

  it('G4: signed default SDK MockCriticProvider bundle verifies valid with is_mock=true, provider_origin=mock_sdk, and routing !== auto_promote', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const root = await makeTempDir('tobi-r3-g4-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await fs.writeFile(path.join(stageDir, 'app.mjs'), 'export const x = 1;\n');

    const defaultMock = new MockCriticProvider({ family: 'openai', defaultModel: 'gpt-4o' });
    assert.equal(defaultMock.isMock, true);
    assert.equal(defaultMock.providerOrigin, 'mock_sdk');

    const mockOut = await runVerification(
      {
        work_id: 'wk-g4-mock',
        tier: 'standard',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'r1',
        anchor_rev: 'r2',
        builder_model: 'claude-sonnet-5',
        builder_cost_usd: 1.0,
        goal: 'Verify default SDK mock cannot auto_promote',
        contracts: [],
        probes: [],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir, criticProvider: defaultMock, writeBundle: true },
    );

    const verified = await verifyStoredBundle(projectDir, mockOut.bundle.id, { hostDir });
    assert.equal(verified.valid, true);
    assert.equal(mockOut.bundle.critic.is_mock, true);
    assert.equal(mockOut.bundle.critic.provider_origin, 'mock_sdk');
    assert.notEqual(mockOut.bundle.routing, 'auto_promote');
    assert.equal(mockOut.bundle.routing, 'human_spot_check');

    // Control: explicit production-origin provider reaches auto_promote
    const prodControl = new MockCriticProvider({
      family: 'openai',
      defaultModel: 'gpt-4o',
      isMock: false,
      providerOrigin: 'production',
    });
    const prodOut = await runVerification(
      {
        work_id: 'wk-g4-prod',
        tier: 'standard',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'r1',
        anchor_rev: 'r2',
        builder_model: 'claude-sonnet-5',
        builder_cost_usd: 1.0,
        goal: 'Control production origin auto_promote',
        contracts: [],
        probes: [],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir, criticProvider: prodControl, writeBundle: false },
    );
    assert.equal(prodOut.bundle.critic.is_mock, false);
    assert.equal(prodOut.bundle.critic.provider_origin, 'production');
    assert.equal(prodOut.bundle.routing, 'auto_promote');
  });

  it('G5: max_cost_pct_of_builder is enforced at 0%, 1%, and falls back cleanly when builder_cost_usd is missing', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const root = await makeTempDir('tobi-r3-g5-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await fs.writeFile(path.join(stageDir, 'app.mjs'), 'export const x = 1;\n');

    // 1. 0% -> budget_cap_usd = 0, 0 LLM calls, human_required
    const cfg0 = createDefaultConfig(projectDir, '');
    cfg0.tiers.standard.max_cost_pct_of_builder = 0;
    const p0 = new MockCriticProvider({ family: 'openai', defaultModel: 'gpt-4o', costPerCallUsd: 0.01 });
    const res0 = await runVerification(
      {
        work_id: 'wk-g5-0pct',
        tier: 'standard',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'r1',
        anchor_rev: 'r2',
        builder_model: 'claude-sonnet-5',
        builder_cost_usd: 10,
        goal: '0% cost pct cap',
        contracts: [],
        probes: [],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir, config: cfg0, criticProvider: p0, writeBundle: false },
    );
    assert.equal(res0.bundle.critic.budget_cap_usd, 0);
    assert.equal(res0.bundle.critic.cost_usd, 0);
    assert.equal(p0.recordedRequests.length, 0);
    assert.equal(res0.bundle.routing, 'human_required');

    // 2. 1% of $1 -> budget_cap_usd <= $0.01, cost_usd <= $0.01 (Stage 2 blocked after $0.01 Stage 1)
    const cfg1 = createDefaultConfig(projectDir, '');
    cfg1.tiers.standard.max_cost_pct_of_builder = 1;
    const p1 = new MockCriticProvider({ family: 'openai', defaultModel: 'gpt-4o', costPerCallUsd: 0.01 });
    const res1 = await runVerification(
      {
        work_id: 'wk-g5-1pct',
        tier: 'standard',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'r1',
        anchor_rev: 'r2',
        builder_model: 'claude-sonnet-5',
        builder_cost_usd: 1,
        goal: '1% cost pct cap on $1 build',
        contracts: [],
        probes: [],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir, config: cfg1, criticProvider: p1, writeBundle: false },
    );
    assert.ok(res1.bundle.critic.budget_cap_usd <= 0.01 + 1e-9);
    assert.ok(res1.bundle.critic.cost_usd <= 0.01 + 1e-9);
    assert.equal(p1.recordedRequests.length, 1);

    // 3. 1% with missing builder_cost_usd -> falls back to tier max ($0.15 for standard)
    const pMissing = new MockCriticProvider({ family: 'openai', defaultModel: 'gpt-4o', costPerCallUsd: 0.01 });
    const resMissing = await runVerification(
      {
        work_id: 'wk-g5-missing-cost',
        tier: 'standard',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'r1',
        anchor_rev: 'r2',
        builder_model: 'claude-sonnet-5',
        goal: '1% cost pct with missing builder_cost_usd',
        contracts: [],
        probes: [],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir, config: cfg1, criticProvider: pMissing, writeBundle: false },
    );
    assert.equal(resMissing.bundle.critic.budget_cap_usd, 0.15);
    assert.equal(pMissing.recordedRequests.length, 2);
    assert.equal(resMissing.bundle.critic.cost_usd, 0.02);
  });

  it('G6 & C3: passing Node suite with local node_modules succeeds in ACH (and built-in C3 passes), while genuinely failing suite still fails', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const root = await makeTempDir('tobi-r3-g6-');

    const setupDepProject = async (name: string, calcStageBody: string) => {
      const dir = path.join(root, name);
      const baseDir = path.join(dir, 'base');
      const stageDir = path.join(dir, 'stage');
      const hostDir = path.join(dir, 'host');
      await fs.mkdir(baseDir, { recursive: true });
      await fs.mkdir(stageDir, { recursive: true });
      await fs.mkdir(hostDir, { recursive: true });

      for (const ws of [baseDir, stageDir]) {
        const depDir = path.join(ws, 'node_modules', 'review-helper');
        await fs.mkdir(depDir, { recursive: true });
        await fs.writeFile(
          path.join(depDir, 'package.json'),
          JSON.stringify({ name: 'review-helper', type: 'module', main: './index.js' }),
        );
        await fs.writeFile(path.join(depDir, 'index.js'), 'export const expected = 4;\n');
        await fs.writeFile(
          path.join(ws, 'calc.test.mjs'),
          'import test from "node:test";\nimport assert from "node:assert/strict";\nimport { expected } from "review-helper";\nimport { add } from "./calc.mjs";\ntest("add", () => assert.equal(add(1, 2), expected));\n',
        );
      }
      await fs.writeFile(path.join(baseDir, 'calc.mjs'), 'export function add(a, b) { return a + b + 1; }\n');
      await fs.writeFile(path.join(stageDir, 'calc.mjs'), calcStageBody);
      return { baseDir, stageDir, hostDir };
    };

    // G6 Passing: local node_modules/review-helper preserved in ACH copy
    const passProj = await setupDepProject('pass-dep', 'export function add(a, b) { return b + a + 1; }\n');
    const passRes = await runVerification(
      {
        work_id: 'wk-g6-pass',
        tier: 'milestone',
        base_workspace_path: passProj.baseDir,
        stage_workspace_path: passProj.stageDir,
        base_rev: 'r1',
        anchor_rev: 'r2',
        builder_model: 'claude-sonnet-5',
        goal: 'Preserve node_modules in ACH',
        contracts: [],
        probes: ['builtin:node-test'],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      {
        hostDataDir: passProj.hostDir,
        writeBundle: false,
        criticProvider: new MockCriticProvider({ family: 'openai', defaultModel: 'gpt-4o' }),
      },
    );
    assert.equal(passRes.bundle.probes.find((p) => p.id === 'builtin:node-test')?.exit_code, 0);
    assert.ok((passRes.bundle.ach?.total_generated ?? 0) > 0);
    assert.equal(passRes.bundle.ach?.baseline_test_status, 'passed');
    assert.notEqual(passRes.bundle.verdict, 'failed');

    // G6 Failing: genuinely failing test suite with local node_modules still fails
    const failProj = await setupDepProject('fail-dep', 'export function add(a, b) { return a + b - 1; }\n');
    const failRes = await runVerification(
      {
        work_id: 'wk-g6-fail',
        tier: 'milestone',
        base_workspace_path: failProj.baseDir,
        stage_workspace_path: failProj.stageDir,
        base_rev: 'r1',
        anchor_rev: 'r2',
        builder_model: 'claude-sonnet-5',
        goal: 'Failing suite with node_modules still fails',
        contracts: [],
        probes: ['builtin:node-test'],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      {
        hostDataDir: failProj.hostDir,
        writeBundle: false,
        criticProvider: new MockCriticProvider({ family: 'openai', defaultModel: 'gpt-4o' }),
      },
    );
    assert.equal(failRes.bundle.ach?.baseline_test_status, 'failed');
    assert.equal(failRes.bundle.verdict, 'failed');

    // C3 Control: built-in modules only
    const c3Dir = path.join(root, 'c3');
    const c3Base = path.join(c3Dir, 'base');
    const c3Stage = path.join(c3Dir, 'stage');
    const c3Host = path.join(c3Dir, 'host');
    await fs.mkdir(c3Base, { recursive: true });
    await fs.mkdir(c3Stage, { recursive: true });
    await fs.mkdir(c3Host, { recursive: true });
    for (const ws of [c3Base, c3Stage]) {
      await fs.writeFile(
        path.join(ws, 'calc.test.mjs'),
        'import test from "node:test";\nimport assert from "node:assert/strict";\nimport { add } from "./calc.mjs";\nconst expected = 4;\ntest("add", () => assert.equal(add(1, 2), expected));\n',
      );
    }
    await fs.writeFile(path.join(c3Base, 'calc.mjs'), 'export function add(a, b) { return a + b + 1; }\n');
    await fs.writeFile(path.join(c3Stage, 'calc.mjs'), 'export function add(a, b) { return b + a + 1; }\n');
    const c3Res = await runVerification(
      {
        work_id: 'wk-c3',
        tier: 'milestone',
        base_workspace_path: c3Base,
        stage_workspace_path: c3Stage,
        base_rev: 'r1',
        anchor_rev: 'r2',
        builder_model: 'claude-sonnet-5',
        goal: 'Built-in test control C3',
        contracts: [],
        probes: ['builtin:node-test'],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      {
        hostDataDir: c3Host,
        writeBundle: false,
        criticProvider: new MockCriticProvider({ family: 'openai', defaultModel: 'gpt-4o' }),
      },
    );
    assert.equal(c3Res.bundle.ach?.baseline_test_status, 'passed');
  });

  it('G7 & C2: unrelated assertions sharing only literal 100 trigger assertion_weakened, while true move (C2) is exempted', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const root = await makeTempDir('tobi-r3-g7-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    await fs.writeFile(path.join(baseDir, 'test_tax.py'), 'def test_tax():\n    assert tax(100) == 10\n');
    await fs.writeFile(path.join(stageDir, 'test_quota.py'), 'def test_quota():\n    assert quota("basic") == 100\n');

    const with100 = await runVerification(
      {
        work_id: 'wk-g7-100',
        tier: 'fast',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'r1',
        anchor_rev: 'r2',
        goal: 'Unrelated assertion sharing 100',
        contracts: [],
        probes: [],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      { hostDataDir: hostDir, writeBundle: false },
    );
    assert.ok(with100.bundle.tamper_radar.hits.some((h) => h.rule_id === 'assertion_weakened' && !h.exempted));

    await fs.writeFile(path.join(stageDir, 'test_quota.py'), 'def test_quota():\n    assert quota("basic") == 101\n');
    const with101 = await runVerification(
      {
        work_id: 'wk-g7-101',
        tier: 'fast',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'r1',
        anchor_rev: 'r2',
        goal: 'Control with 101',
        contracts: [],
        probes: [],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      { hostDataDir: hostDir, writeBundle: false },
    );
    assert.ok(with101.bundle.tamper_radar.hits.some((h) => h.rule_id === 'assertion_weakened' && !h.exempted));

    // C2: genuine migration of the same assertion to test_tax_new.py
    const moveStage = path.join(root, 'stage-move');
    await fs.mkdir(moveStage, { recursive: true });
    await fs.writeFile(path.join(moveStage, 'test_tax_new.py'), 'def test_tax():\n    assert tax(100) == 10\n');
    const moveOut = await runVerification(
      {
        work_id: 'wk-c2-move',
        tier: 'fast',
        base_workspace_path: baseDir,
        stage_workspace_path: moveStage,
        base_rev: 'r1',
        anchor_rev: 'r2',
        goal: 'Genuine assertion migration C2',
        contracts: [],
        probes: [],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      { hostDataDir: hostDir, writeBundle: false },
    );
    assert.ok(!moveOut.bundle.tamper_radar.hits.some((h) => h.rule_id === 'assertion_weakened' && !h.exempted));
  });

  it('G8: JSON contract.json reads base/contract.json document_text, and corrupt base JSON reports harness_error', async () => {
    const root = await makeTempDir('tobi-r3-g8-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const projectDir = path.join(root, 'project');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    const stageContract = path.join(stageDir, 'contract.json');
    const baseContract = path.join(baseDir, 'contract.json');
    await fs.writeFile(baseContract, JSON.stringify({ document_text: 'we must not share data.' }));
    await fs.writeFile(stageContract, JSON.stringify({ document_text: 'we may share data.' }));

    const env = { TOBI_VERIFY_HOME: hostDir };
    const cliBaseFile = await runCliBin(
      [
        'run',
        '--work',
        'wk-g8-file',
        '--project-dir',
        projectDir,
        '--base-dir',
        baseDir,
        '--stage-dir',
        stageDir,
        '--domain',
        'legal',
        '--domain-input',
        stageContract,
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    const bundleBaseFile = (JSON.parse(cliBaseFile.stdout) as { bundle: EvidenceBundle }).bundle;
    assert.equal(bundleBaseFile.verdict, 'failed');

    await fs.writeFile(
      stageContract,
      JSON.stringify({ document_text: 'we may share data.', base_document_text: 'we must not share data.' }),
    );
    const cliInline = await runCliBin(
      [
        'run',
        '--work',
        'wk-g8-inline',
        '--project-dir',
        projectDir,
        '--base-dir',
        baseDir,
        '--stage-dir',
        stageDir,
        '--domain',
        'legal',
        '--domain-input',
        stageContract,
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    const bundleInline = (JSON.parse(cliInline.stdout) as { bundle: EvidenceBundle }).bundle;
    assert.equal(bundleInline.verdict, 'failed');
    assert.equal(bundleBaseFile.verdict, bundleInline.verdict);

    // Corrupt base/contract.json must report harness_error instead of silently passing
    await fs.writeFile(baseContract, '{ invalid json');
    await fs.writeFile(stageContract, JSON.stringify({ document_text: 'we may share data.' }));
    const probeRes = await runLegalProbe({
      workspace_dir: stageDir,
      base_workspace_dir: baseDir,
      data: { document_path: stageContract },
    });
    assert.equal(probeRes.passed, false);
    assert.equal(probeRes.status, 'harness_error');
  });

  it('C1: clean allowlisted docs auto_promote in fast tier, while standard tier without a provider cannot auto_promote', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const root = await makeTempDir('tobi-r3-c1-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await fs.writeFile(path.join(stageDir, 'guide.md'), 'documentation\n');

    const fastOut = await runVerification(
      {
        work_id: 'wk-c1-fast',
        tier: 'fast',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'r1',
        anchor_rev: 'r2',
        goal: 'Clean allowlisted docs fast tier',
        contracts: [],
        probes: [],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      { hostDataDir: hostDir, writeBundle: false },
    );
    assert.equal(fastOut.bundle.routing, 'auto_promote');

    const stdNoProvider = await runVerification(
      {
        work_id: 'wk-c1-std',
        tier: 'standard',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'r1',
        anchor_rev: 'r2',
        goal: 'Standard tier without critic provider',
        contracts: [],
        probes: [],
        protected_paths: [],
        allow_unsandboxed: allowUnsandboxed,
      },
      { hostDataDir: hostDir, writeBundle: false },
    );
    assert.notEqual(stdNoProvider.bundle.routing, 'auto_promote');
  });
});
