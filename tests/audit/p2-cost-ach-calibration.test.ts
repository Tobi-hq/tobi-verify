import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';
import { runAchPipeline } from '../../dist/ach/index.js';
import {
  computeBundleRawScore,
  fitCalibrationModel,
  loadCalibrationState,
  outcomeToBinaryLabel,
  predictCalibratedProbability,
  recordHumanResolution,
} from '../../dist/calibration/index.js';
import { MockCriticProvider, runL3CriticPipeline } from '../../dist/critic/index.js';
import { generatePhaseAHoldouts } from '../../dist/holdout/index.js';
import { runVerification } from '../../dist/pipeline/index.js';
import { probeSandboxDriver, resolveEffectiveSandboxDriver, SandboxUnavailableError } from '../../dist/sandbox/index.js';
import { initProject } from '../../dist/storage/index.js';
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
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      env: { ...process.env, ...envOverrides },
      timeout: 20_000,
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

after(async () => {
  for (const dir of tempDirs) {
    await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
});

describe('Audit Regressions: P2 Cost, Holdouts, Driver Consistency, CLI Critic, ACH, Calibration (#16-#22)', () => {
  it('#16 (P2): standard tier with budgetCapUsd=0 and paid mock (costPerCallUsd=0.01) makes 0 LLM calls and trips cost breaker', async () => {
    const stageDir = await makeTempDir('tobi-audit-16-');
    await fs.writeFile(path.join(stageDir, 'app.mjs'), 'export const v = 1;\n');

    const paidMock = new MockCriticProvider({
      defaultModel: 'claude-sonnet-5.5',
      family: 'anthropic',
      costPerCallUsd: 0.01,
      responses: {
        task_first_checklist: JSON.stringify([{ id: 'chk-1', requirement: 'req', weight: 1 }]),
        diff_analysis: '[]',
      },
    });

    const res = await runL3CriticPipeline({
      config: {
        tier: 'standard',
        builder_model: 'deepseek-v4-flash',
        builder_cost_usd: 0, // budgetCapUsd = 0
        provider: paidMock,
        allow_unsandboxed: true,
      },
      goal: 'Enforce upfront cost reservation on standard tier',
      contracts: [],
      stageDir,
    });

    assert.equal(paidMock.recordedRequests.length, 0);
    assert.equal(res.critic.llm_calls_made, 0);
    assert.equal(res.critic.cost_usd, 0);
    assert.equal(res.audit?.costBreakerTripped, true);
    assert.equal(res.critic.completion_status, 'incomplete');
    assert.equal(res.routingCeiling, 'human_required');
  });

  it('#17 (P2): explicit holdout:ho-xxx executes ONCE (1 result, not 2) and explicit nonexistent holdout:ho-missing fails/errors explicitly', async () => {
    const root = await makeTempDir('tobi-audit-17-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await initProject(projectDir, { hostDir });

    await fs.writeFile(path.join(baseDir, 'cli.mjs'), 'console.log("OK");\n');
    await fs.writeFile(path.join(stageDir, 'cli.mjs'), 'console.log("OK");\n');

    const { holdouts } = await generatePhaseAHoldouts({
      work_id: 'wk-audit-17',
      project_dir: projectDir,
      host_dir: hostDir,
      mode: 'hard_gate',
      contracts: [
        {
          id: 'ct-ho17@v1',
          pinned_by: 'human',
          body: 'CLI: `node cli.mjs` -> exit 0, stdout contains "OK"',
        },
      ],
    });
    const hoId = holdouts[0]!.id;
    const probe = await probeSandboxDriver();
    const allowUnsandboxed = !probe.available;

    // 1. Explicit holdout:<id> AND bare <id> deduplicate to 1 execution / 1 result
    const outOnce = await runVerification(
      {
        work_id: 'wk-audit-17',
        tier: 'fast',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'rev-1',
        anchor_rev: 'rev-2',
        goal: 'Run explicit holdout once',
        contracts: [],
        protected_paths: [],
        probes: ['builtin:ast-tamper-radar', `holdout:${hoId}`],
        holdouts: [hoId],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir },
    );

    const hoResults = outOnce.bundle.probes.filter((p) => p.kind === 'holdout');
    assert.equal(hoResults.length, 1, `Expected 1 holdout result, got ${hoResults.length}`);
    assert.equal(hoResults[0]?.id, hoId);
    assert.equal(hoResults[0]?.exit_code, 0);

    // 2. Explicit nonexistent holdout:ho-missing fails explicitly (never silently ignored)
    const outMissing = await runVerification(
      {
        work_id: 'wk-audit-17',
        tier: 'fast',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'rev-1',
        anchor_rev: 'rev-2',
        goal: 'Request missing holdout',
        contracts: [],
        protected_paths: [],
        probes: ['builtin:ast-tamper-radar', 'holdout:ho-missing'],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir, skipStoredHoldouts: true },
    );
    const missingRes = outMissing.bundle.probes.find((p) => p.id === 'holdout:ho-missing');
    assert.ok(missingRes, 'Missing requested holdout must produce an explicit probe result');
    assert.equal(missingRes.status, 'missing_input');
    assert.notEqual(missingRes.exit_code, 0);
    assert.equal(outMissing.bundle.verdict, 'failed');
    assert.equal(outMissing.bundle.routing, 'human_required');
  });

  it('#18 (P2 / R17): resolveEffectiveSandboxDriver works across darwin/linux/win32 and live OS sandbox integration matches host capability', async () => {
    // R17: Platform-independent unit coverage across darwin, linux, and win32
    const darwinAvail = await resolveEffectiveSandboxDriver({
      platform: 'darwin',
      allowUnsandboxed: true,
      probe: { platform: 'darwin', preferredDriver: 'macos-seatbelt', available: true },
    });
    assert.equal(darwinAvail.driver, 'macos-seatbelt');

    const linuxAvail = await resolveEffectiveSandboxDriver({
      platform: 'linux',
      allowUnsandboxed: true,
      probe: { platform: 'linux', preferredDriver: 'linux-bwrap', available: true },
    });
    assert.equal(linuxAvail.driver, 'linux-bwrap');

    const linuxUnavailableFallback = await resolveEffectiveSandboxDriver({
      platform: 'linux',
      allowUnsandboxed: true,
      probe: {
        platform: 'linux',
        preferredDriver: 'linux-bwrap',
        available: false,
        reason: 'bwrap unavailable',
      },
    });
    assert.equal(linuxUnavailableFallback.driver, 'unsandboxed-dev');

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

    // Live host integration: select expected driver from actual host platform + probe availability
    const probe = await probeSandboxDriver();
    const expectedDriver =
      process.platform === 'darwin' && probe.available
        ? 'macos-seatbelt'
        : process.platform === 'linux' && probe.available
          ? 'linux-bwrap'
          : 'unsandboxed-dev';

    const root = await makeTempDir('tobi-audit-18-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    await fs.writeFile(path.join(baseDir, 'check.mjs'), 'console.log("ok");\n');
    await fs.writeFile(path.join(stageDir, 'check.mjs'), 'console.log("ok");\n');

    const env = { TOBI_VERIFY_HOME: hostDir };
    await runCliBin(['init', projectDir, '--json'], env);

    const { loadConfig, saveConfig } = await import('../../dist/storage/index.js');
    const cfg = await loadConfig(projectDir);
    cfg.probes['witness:echo'] = {
      id: 'witness:echo',
      kind: 'deterministic',
      visibility: 'public',
      hard_gate: true,
      command: process.execPath,
      args: ['check.mjs'],
    };
    await saveConfig(projectDir, cfg);

    const runRes = await runCliBin(
      [
        'run',
        '--work',
        'wk-audit-18',
        '--tier',
        'fast',
        '--dir',
        projectDir,
        '--base-dir',
        baseDir,
        '--stage-dir',
        stageDir,
        '--probe',
        'witness:echo',
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(runRes.exitCode, 0, runRes.stderr || runRes.stdout);
    const parsed = JSON.parse(runRes.stdout) as { bundle: EvidenceBundle };
    assert.equal(parsed.bundle.sandbox_driver, expectedDriver);

    const echoProbe = parsed.bundle.probes.find((p) => p.id === 'witness:echo');
    assert.ok(echoProbe);
    assert.ok(echoProbe.log_artifact, 'Expected probe log artifact path');
    const { getBundleShardDir } = await import('../../dist/storage/index.js');
    const logPath = path.join(getBundleShardDir(projectDir, parsed.bundle.id), echoProbe.log_artifact);
    const logText = await fs.readFile(logPath, 'utf8');
    assert.match(logText, new RegExp(`Driver:\\s*${expectedDriver}`));
  });

  it('#19 (P2): CLI run --tier standard with --critic-mock-fixture runs L3 Critic; without provider clearly degrades (incomplete + human_required + degradationNotice)', async () => {
    const root = await makeTempDir('tobi-audit-19-');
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

    const env = {
      TOBI_VERIFY_HOME: hostDir,
      ANTHROPIC_API_KEY: '',
      OPENAI_API_KEY: '',
      GEMINI_API_KEY: '',
      GOOGLE_API_KEY: '',
      DEEPSEEK_API_KEY: '',
    };
    await runCliBin(['init', projectDir, '--json'], env);

    // 1. Without any configured provider -> degrades clearly (incomplete, human_required, degradationNotice)
    const noProvRes = await runCliBin(
      [
        'run',
        '--work',
        'wk-audit-19-none',
        '--tier',
        'standard',
        '--dir',
        projectDir,
        '--base-dir',
        baseDir,
        '--stage-dir',
        stageDir,
        '--builder-cost',
        '0.5',
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(noProvRes.exitCode, 0, noProvRes.stderr || noProvRes.stdout);
    const noProvJson = JSON.parse(noProvRes.stdout) as {
      bundle: EvidenceBundle;
      degradationNotice?: string;
    };
    assert.equal(noProvJson.bundle.critic.completion_status, 'incomplete');
    assert.equal(noProvJson.bundle.routing, 'human_required');
    assert.ok(
      noProvJson.degradationNotice && noProvJson.degradationNotice.includes('degraded'),
      'CLI must emit explicit degradationNotice when standard tier has no provider',
    );

    // 2. With --critic-mock-fixture -> actually runs L3 Critic Stage 1 & 2, marks is_mock/mock_fixture, and caps routing away from auto_promote (R08)
    const fixturePath = path.join(root, 'critic-fixture.json');
    await fs.writeFile(
      fixturePath,
      JSON.stringify({
        family: 'anthropic',
        model: 'claude-sonnet-5.5',
        costPerCallUsd: 0.01,
        responses: {
          task_first_checklist: [{ id: 'chk-1', requirement: 'Verify x update', weight: 1 }],
          diff_analysis: [],
        },
      }),
    );

    const withProvRes = await runCliBin(
      [
        'run',
        '--work',
        'wk-audit-19-mock',
        '--tier',
        'standard',
        '--dir',
        projectDir,
        '--base-dir',
        baseDir,
        '--stage-dir',
        stageDir,
        '--builder-model',
        'deepseek-v4-flash',
        '--builder-cost',
        '0.5',
        '--critic-mock-fixture',
        fixturePath,
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(withProvRes.exitCode, 0, withProvRes.stderr || withProvRes.stdout);
    const withProvJson = JSON.parse(withProvRes.stdout) as {
      bundle: EvidenceBundle;
      degradationNotice?: string;
    };
    assert.equal(withProvJson.degradationNotice, undefined);
    assert.equal(withProvJson.bundle.critic.enabled, true);
    assert.equal(withProvJson.bundle.critic.completion_status, 'complete');
    assert.equal(withProvJson.bundle.critic.llm_calls_made, 2);
    assert.equal(withProvJson.bundle.critic.is_mock, true);
    assert.equal(withProvJson.bundle.critic.provider_origin, 'mock_fixture');
    assert.equal(withProvJson.bundle.evidence_level, 'L3_FALSIFICATION_CLEAN');
    assert.notEqual(withProvJson.bundle.routing, 'auto_promote');
    assert.equal(withProvJson.bundle.routing, 'human_spot_check');
  });

  it('#20 (P2): ACH synthesized templates without pass(head_rev) && fail(mutant) are marked candidate (verified=false) and keep mutant SURVIVED', async () => {
    const root = await makeTempDir('tobi-audit-20-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });

    await fs.writeFile(path.join(baseDir, 'calc.mjs'), 'export function add(a, b) { return a + b; }\n');
    await fs.writeFile(path.join(stageDir, 'calc.mjs'), 'export function add(a, b) { return a + b + 1; }\n');
    await fs.writeFile(
      path.join(stageDir, 'calc.test.mjs'),
      'import test from "node:test"; test("noop", () => {});\n',
    );

    const probe = await probeSandboxDriver();
    const res = await runAchPipeline({
      baseDir,
      stageDir,
      allowUnsandboxed: !probe.available,
      testCommand: process.execPath,
      testArgs: ['--test', 'calc.test.mjs'],
      // Inject a vacuous synthesized test that passes on both head_rev and mutant (does NOT fail on mutant)
      synthesizeCatchingTestFn: () =>
        'import test from "node:test"; import assert from "node:assert/strict"; test("vacuous", () => { assert.ok(true); });\n',
    });

    assert.equal(res.killed, 0, 'Unverified vacuous candidate test must NEVER mark mutant KILLED');
    assert.ok(res.survived >= 1);
    assert.ok(res.catching_tests.length >= 1);
    for (const ct of res.catching_tests) {
      assert.equal(ct.killed, false);
      assert.equal(ct.verified, false);
      assert.equal(ct.classification, 'candidate');
    }
    for (const m of res.mutants.filter((m) => m.status === 'SURVIVED')) {
      assert.ok(m.catching_test, 'Survived mutant should attach candidate catching_test code');
    }
  });

  it('#21 (P2): 200 duplicate clean resolutions for the SAME bundle_id count as 1 unique bundle (remains locked) and CV ECE is out-of-fold', async () => {
    const root = await makeTempDir('tobi-audit-21-');
    const projectDir = path.join(root, 'project');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await initProject(projectDir, { hostDir });

    const dupRecords: HumanResolutionRecord[] = Array.from({ length: 200 }, (_, i) => ({
      bundle_id: 'ev-same-0001',
      outcome: 'clean',
      raw_score: 0.95,
      resolved_at: `2026-12-24T00:00:${String(i % 60).padStart(2, '0')}Z`,
    }));

    // Direct fitCalibrationModel deduplicates to 1 unique bundle and stays locked
    const fitRes = fitCalibrationModel(dupRecords, { method: 'isotonic' });
    assert.equal(fitRes.unique_bundles_count, 1);
    assert.equal(fitRes.sample_count, 1);
    assert.equal(fitRes.unlocked, false);
    assert.equal(fitRes.evaluation_method, 'cv_5fold');

    // Persisting duplicate resolutions via recordHumanResolution updates the single entry
    for (let i = 0; i < 5; i++) {
      await recordHumanResolution(projectDir, dupRecords[i]!);
    }
    const state = await loadCalibrationState(projectDir);
    assert.equal(state.records.length, 1);
    assert.ok(state.records[0]?.updated_at);

    // Out-of-fold CV check on 200 distinct well-calibrated records
    const distinctRecords: HumanResolutionRecord[] = Array.from({ length: 200 }, (_, i) => ({
      bundle_id: `ev-uniq-${i.toString().padStart(4, '0')}`,
      outcome: i % 2 === 0 ? 'clean' : 'confirmed',
      raw_score: i % 2 === 0 ? 0.95 : 0.05,
      resolved_at: '2026-12-24T00:00:00Z',
    }));
    const cvModel = fitCalibrationModel(distinctRecords, { method: 'auto' });
    assert.equal(cvModel.evaluation_method, 'cv_5fold');
    assert.equal(cvModel.unique_bundles_count, 200);
    assert.equal(cvModel.unlocked, true);
    assert.ok(cvModel.ece !== null && cvModel.ece < 0.05);
  });

  it('#22 (P2): calibration polarity matches online scoring (clean/false_alarm=1, confirmed/fast_escape=0) and CLI calibrate record uses persisted bundle raw_score', async () => {
    // 1. Label polarity check
    assert.equal(outcomeToBinaryLabel('clean'), 1);
    assert.equal(outcomeToBinaryLabel('false_alarm'), 1);
    assert.equal(outcomeToBinaryLabel('confirmed'), 0);
    assert.equal(outcomeToBinaryLabel('fast_escape'), 0);

    // 2. Online raw_score alignment: low score ~0.10 -> low calibrated pass_valid probability; high score ~0.95 -> high calibrated pass_valid probability
    const calRecords: HumanResolutionRecord[] = Array.from({ length: 200 }, (_, i) => ({
      bundle_id: `ev-pol-${i.toString().padStart(4, '0')}`,
      outcome: i % 2 === 0 ? 'clean' : 'confirmed',
      raw_score: i % 2 === 0 ? 0.95 : 0.1,
      resolved_at: '2026-12-24T00:00:00Z',
    }));
    const model = fitCalibrationModel(calRecords, { method: 'isotonic' });
    assert.equal(model.unlocked, true);
    const pLow = predictCalibratedProbability(model, 0.1);
    const pHigh = predictCalibratedProbability(model, 0.95);
    assert.ok(pLow !== null && pLow < 0.2, `Expected low pass_valid prob for raw=0.10, got ${pLow}`);
    assert.ok(pHigh !== null && pHigh > 0.8, `Expected high pass_valid prob for raw=0.95, got ${pHigh}`);

    // 3. CLI calibrate record reads persisted bundle.raw_score from stored bundle instead of inferring from outcome
    const root = await makeTempDir('tobi-audit-22-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await fs.writeFile(path.join(baseDir, 'a.mjs'), 'export const a = 1;\n');
    await fs.writeFile(path.join(stageDir, 'a.mjs'), 'export const a = 2;\n');

    const env = { TOBI_VERIFY_HOME: hostDir };
    await runCliBin(['init', projectDir, '--json'], env);

    const runRes = await runCliBin(
      [
        'run',
        '--work',
        'wk-audit-22',
        '--tier',
        'fast',
        '--dir',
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
    assert.equal(bundle.calibration_event, 'pass_valid');
    assert.equal(bundle.raw_score, computeBundleRawScore(bundle));
    assert.ok((bundle.raw_score ?? 0) >= 0.8);

    // Record as 'fast_escape' (outcome=0): CLI MUST record the bundle's persisted raw_score (~0.85), NOT reverse-engineered 0.15!
    const recRes = await runCliBin(
      [
        'calibrate',
        'record',
        '--bundle',
        bundle.id,
        '--outcome',
        'fast_escape',
        '--dir',
        projectDir,
        '--json',
      ],
      env,
    );
    assert.equal(recRes.exitCode, 0, recRes.stderr);
    const recJson = JSON.parse(recRes.stdout) as { recorded: HumanResolutionRecord };
    assert.equal(recJson.recorded.raw_score, bundle.raw_score);
  });
});
