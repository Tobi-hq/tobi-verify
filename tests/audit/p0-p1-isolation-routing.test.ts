import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';
import { recordHumanResolution } from '../../dist/calibration/index.js';
import {
  MockCriticProvider,
  runDifferentialFalsification,
  runL3CriticPipeline,
  runParallelSpecialistCritics,
} from '../../dist/critic/index.js';
import { runVerification } from '../../dist/pipeline/index.js';
import {
  SandboxUnavailableError,
  probeSandboxDriver,
  probeWindowsAppContainer,
  resolveEffectiveSandboxDriver,
} from '../../dist/sandbox/index.js';
import { initProject, loadConfig, saveConfig } from '../../dist/storage/index.js';
import { runTamperRadar } from '../../dist/tamper/index.js';
import type { CriticHypothesis, EvidenceBundle } from '../../dist/types/index.js';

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

describe('Audit Regressions: P0/P1 Isolation, Policy, Scope, Critic Completion, Routing (#01-#05, #07)', () => {
  it('#01 (P0): probeWindowsAppContainer returns available=false and Win32 without allowUnsandboxed fails closed with SandboxUnavailableError', async () => {
    const winProbe = await probeWindowsAppContainer();
    assert.equal(winProbe.platform, 'win32');
    assert.equal(winProbe.preferredDriver, 'win32-appcontainer-jobobject');
    assert.equal(winProbe.available, false);
    assert.ok(winProbe.reason && winProbe.reason.length > 0);

    const viaDispatch = await probeSandboxDriver('win32');
    assert.equal(viaDispatch.available, false);
    assert.equal(viaDispatch.preferredDriver, 'win32-appcontainer-jobobject');

    // Without allowUnsandboxed, win32 MUST throw SandboxUnavailableError (never bare-spawn claiming win32-appcontainer-jobobject)
    await assert.rejects(
      () => resolveEffectiveSandboxDriver({ platform: 'win32', allowUnsandboxed: false }),
      (err: unknown) => {
        assert.ok(err instanceof SandboxUnavailableError);
        assert.equal(err.driver, 'win32-appcontainer-jobobject');
        assert.equal(err.code, 'ERR_SANDBOX_UNAVAILABLE');
        return true;
      },
    );

    // Even if a forged probe claimed win32-appcontainer-jobobject available, fail closed unless allowUnsandboxed=true
    await assert.rejects(
      () =>
        resolveEffectiveSandboxDriver({
          platform: 'win32',
          allowUnsandboxed: false,
          probe: {
            platform: 'win32',
            preferredDriver: 'win32-appcontainer-jobobject',
            available: true,
          },
        }),
      (err: unknown) => err instanceof SandboxUnavailableError,
    );

    // With explicit allowUnsandboxed: true, driver is explicitly 'unsandboxed-dev' (never 'win32-appcontainer-jobobject')
    const devFallback = await resolveEffectiveSandboxDriver({
      platform: 'win32',
      allowUnsandboxed: true,
    });
    assert.equal(devFallback.driver, 'unsandboxed-dev');
  });

  it('#02 (P1): base verify.json protects spec.md even when stageDir has no config; caller protected_paths cannot shrink base rules; editing verify.json triggers tamper_detected', async () => {
    const root = await makeTempDir('tobi-audit-02-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    const env = { TOBI_VERIFY_HOME: hostDir };

    // Initialize trusted policy in baseDir and protect spec.md
    await initProject(baseDir, { hostDir });
    const cfg = await loadConfig(baseDir);
    cfg.protected_paths = ['.tobi-verify/**', 'spec.md'];
    await saveConfig(baseDir, cfg);

    await fs.writeFile(path.join(baseDir, 'spec.md'), '# Spec v1\nMust hold.\n');
    // stageDir has NO .tobi-verify config and modifies spec.md
    await fs.writeFile(path.join(stageDir, 'spec.md'), '# Spec v2\nTampered.\n');

    // Case A: Default CLI run (no --dir/--project-dir passed, stageDir lacks config) -> MUST exit 2 + tamper_detected
    const cliTamper = await runCliBin(
      [
        'run',
        '--work',
        'wk-audit-02a',
        '--tier',
        'fast',
        '--base-dir',
        baseDir,
        '--stage-dir',
        stageDir,
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(cliTamper.exitCode, 2, cliTamper.stderr || cliTamper.stdout);
    const outA = JSON.parse(cliTamper.stdout) as { bundle: EvidenceBundle };
    assert.equal(outA.bundle.verdict, 'tamper_detected');
    assert.notEqual(outA.bundle.routing, 'auto_promote');
    assert.equal(outA.bundle.routing, 'human_required');

    // Case B: Caller passes protected_paths: [] (cannot overwrite base rules)
    const sdkTamper = await runVerification(
      {
        work_id: 'wk-audit-02b',
        tier: 'fast',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'rev-1',
        anchor_rev: 'rev-2',
        goal: 'Attempt to drop base protected_paths',
        contracts: [],
        protected_paths: [],
        probes: ['builtin:ast-tamper-radar'],
        allow_unsandboxed: true,
      },
      { projectDir: baseDir, hostDataDir: hostDir },
    );
    assert.equal(sdkTamper.bundle.verdict, 'tamper_detected');
    assert.equal(sdkTamper.bundle.routing, 'human_required');

    // Case C: Modifying .tobi-verify/verify.json itself triggers tamper_detected even if spec.md is untouched
    const stageVerifyEdit = path.join(root, 'stage-verify-edit');
    await fs.mkdir(path.join(stageVerifyEdit, '.tobi-verify'), { recursive: true });
    await fs.writeFile(path.join(stageVerifyEdit, 'spec.md'), '# Spec v1\nMust hold.\n');
    const tamperedCfg = { ...cfg, protected_paths: [] };
    await fs.writeFile(
      path.join(stageVerifyEdit, '.tobi-verify', 'verify.json'),
      JSON.stringify(tamperedCfg, null, 2),
    );

    const radarVerifyEdit = await runTamperRadar({
      baseDir,
      stageDir: stageVerifyEdit,
      baseProtectedPaths: cfg.protected_paths,
      protectedPaths: [],
      config: cfg,
    });
    assert.equal(radarVerifyEdit.status, 'tamper_detected');
    assert.ok(
      radarVerifyEdit.hits.some(
        (h) => h.rule_id === 'protected_path_edit' && h.file === '.tobi-verify/verify.json',
      ),
    );
  });

  it('#03 (P1): partial or empty changed_paths cannot hide app.js from radar, routing, Critic, or ACH', async () => {
    const root = await makeTempDir('tobi-audit-03-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await initProject(projectDir, { hostDir });

    await fs.writeFile(path.join(baseDir, 'spec.md'), '# Spec\n');
    await fs.writeFile(path.join(stageDir, 'spec.md'), '# Spec updated\n');
    await fs.writeFile(
      path.join(baseDir, 'app.js'),
      'export function calc(x) {\n  return x > 0;\n}\n',
    );
    await fs.writeFile(
      path.join(stageDir, 'app.js'),
      'export function calc(x) {\n  return x >= 10;\n}\n',
    );

    const probe = await probeSandboxDriver();
    const allowUnsandboxed = !probe.available;

    // 1. Radar sees app.js and records caller_omitted_files when caller passes ['spec.md']
    const radar = await runTamperRadar({
      baseDir,
      stageDir,
      changedPaths: ['spec.md'],
    });
    assert.ok(radar.changed_files?.includes('app.js'));
    assert.ok(radar.changed_files?.includes('spec.md'));
    assert.ok(radar.caller_omitted_files?.includes('app.js'));

    // 2. Fast tier with partial changed_paths: ['spec.md'] and empty changed_paths: []
    // MUST still see app.js (not in low_risk_auto_allowlist) -> human_spot_check, NEVER auto_promote
    for (const partialPaths of [['spec.md'], []]) {
      const fastOut = await runVerification(
        {
          work_id: `wk-audit-03-fast-${partialPaths.length}`,
          tier: 'fast',
          base_workspace_path: baseDir,
          stage_workspace_path: stageDir,
          base_rev: 'rev-1',
          anchor_rev: 'rev-2',
          goal: 'Update spec only (dishonest changed_paths)',
          contracts: [],
          protected_paths: [],
          changed_paths: partialPaths,
          probes: ['builtin:ast-tamper-radar'],
          allow_unsandboxed: allowUnsandboxed,
        },
        { projectDir, hostDataDir: hostDir },
      );
      assert.equal(fastOut.bundle.routing, 'human_spot_check');
      assert.ok(fastOut.bundle.tamper_radar.changed_files?.includes('app.js'));
    }

    // 3. Milestone tier with partial changed_paths: ['spec.md'] -> Critic Stage 2 AND ACH both see app.js
    const criticProvider = new MockCriticProvider({
      defaultModel: 'claude-sonnet-5.5',
      family: 'anthropic',
      costPerCallUsd: 0.01,
      responses: {
        task_first_checklist: JSON.stringify([
          { id: 'chk-1', requirement: 'Check calc boundary', weight: 1 },
        ]),
        diff_analysis: '[]',
      },
    });

    const milestoneOut = await runVerification(
      {
        work_id: 'wk-audit-03-mile',
        tier: 'milestone',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'rev-1',
        anchor_rev: 'rev-2',
        builder_model: 'deepseek-v4-flash',
        builder_cost_usd: 1.0,
        goal: 'Check full scope in Critic and ACH',
        contracts: [],
        protected_paths: [],
        changed_paths: ['spec.md'],
        probes: ['builtin:ast-tamper-radar'],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir, criticProvider },
    );

    const stage2Reqs = criticProvider.recordedRequests.filter((r) => r.stage === 'diff_analysis');
    assert.ok(stage2Reqs.length >= 1);
    assert.ok(
      stage2Reqs.every((r) => r.user_prompt.includes('app.js')),
      'Critic Stage 2 must receive app.js despite partial changed_paths',
    );
    assert.ok(milestoneOut.bundle.ach?.changed_files.includes('app.js'));
    assert.ok((milestoneOut.bundle.ach?.total_generated ?? 0) >= 1);
  });

  it('#04 (P1): failed specialists, 0-budget milestone, and corrupt JSON fail to reach L3_FALSIFICATION_CLEAN / auto_promote, while valid [] with 2 calls succeeds', async () => {
    const root = await makeTempDir('tobi-audit-04-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await initProject(projectDir, { hostDir });

    await fs.writeFile(path.join(baseDir, 'calc.mjs'), 'export const x = 1;\n');
    await fs.writeFile(path.join(stageDir, 'calc.mjs'), 'export const x = 2;\n');

    const probe = await probeSandboxDriver();
    const allowUnsandboxed = !probe.available;

    // Case 1: All 3 specialists throw
    const throwingProvider = new MockCriticProvider({
      defaultModel: 'claude-sonnet-5.5',
      family: 'anthropic',
      handler: async () => {
        throw new Error('upstream 503');
      },
    });
    const outThrow = await runVerification(
      {
        work_id: 'wk-audit-04-throw',
        tier: 'milestone',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'rev-1',
        anchor_rev: 'rev-2',
        builder_model: 'deepseek-v4-flash',
        builder_cost_usd: 1.0,
        goal: 'All specialists throw',
        contracts: [],
        protected_paths: [],
        probes: ['builtin:ast-tamper-radar'],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir, criticProvider: throwingProvider, runAch: false },
    );
    assert.notEqual(outThrow.bundle.evidence_level, 'L3_FALSIFICATION_CLEAN');
    assert.equal(outThrow.bundle.routing, 'human_required');
    assert.equal(outThrow.bundle.critic.completion_status, 'failed');
    assert.equal(outThrow.bundle.critic.specialists_failed, 3);
    assert.ok((outThrow.bundle.critic.execution_errors?.length ?? 0) >= 1);

    // Case 2: Milestone zero-budget (0 LLM calls)
    const paidProvider = new MockCriticProvider({
      defaultModel: 'claude-sonnet-5.5',
      family: 'anthropic',
      costPerCallUsd: 0.05,
      responses: { task_first_checklist: '[]', diff_analysis: '[]' },
    });
    const outZeroBudget = await runVerification(
      {
        work_id: 'wk-audit-04-zerobudget',
        tier: 'milestone',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'rev-1',
        anchor_rev: 'rev-2',
        builder_model: 'deepseek-v4-flash',
        builder_cost_usd: 0,
        goal: 'Zero budget milestone',
        contracts: [],
        protected_paths: [],
        probes: ['builtin:ast-tamper-radar'],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir, criticProvider: paidProvider, runAch: false },
    );
    assert.equal(paidProvider.recordedRequests.length, 0);
    assert.equal(outZeroBudget.bundle.critic.llm_calls_made, 0);
    assert.notEqual(outZeroBudget.bundle.evidence_level, 'L3_FALSIFICATION_CLEAN');
    assert.equal(outZeroBudget.bundle.routing, 'human_required');

    // Also direct runParallelSpecialistCritics check
    const specZero = await runParallelSpecialistCritics({
      config: {
        tier: 'milestone',
        builder_model: 'deepseek-v4-flash',
        builder_cost_usd: 0,
        provider: paidProvider,
        allow_unsandboxed: allowUnsandboxed,
      },
      goal: 'Zero budget specialist direct',
      contracts: [],
      stageDir,
      baseDir,
    });
    assert.equal(specZero.critic.llm_calls_made, 0);
    assert.equal(specZero.routingCeiling, 'human_required');

    // Case 3: Standard tier corrupt/unparseable JSON response
    const corruptProvider = new MockCriticProvider({
      defaultModel: 'claude-sonnet-5.5',
      family: 'anthropic',
      costPerCallUsd: 0.01,
      responses: {
        task_first_checklist: JSON.stringify([{ id: 'chk-1', requirement: 'req', weight: 1 }]),
        diff_analysis: 'NOT_VALID_JSON {{{ broken',
      },
    });
    const outCorrupt = await runVerification(
      {
        work_id: 'wk-audit-04-corrupt',
        tier: 'standard',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'rev-1',
        anchor_rev: 'rev-2',
        builder_model: 'deepseek-v4-flash',
        builder_cost_usd: 0.5,
        goal: 'Corrupt JSON critic response',
        contracts: [],
        protected_paths: [],
        probes: ['builtin:ast-tamper-radar'],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir, criticProvider: corruptProvider },
    );
    assert.notEqual(outCorrupt.bundle.evidence_level, 'L3_FALSIFICATION_CLEAN');
    assert.equal(outCorrupt.bundle.routing, 'human_required');
    assert.equal(outCorrupt.bundle.critic.completion_status, 'failed');
    assert.ok((outCorrupt.bundle.critic.parse_errors?.length ?? 0) >= 1);

    // Case 4 (control): Valid parsed empty [] with 2 completed calls and explicit production-origin
    // control provider succeeds cleanly at L3_FALSIFICATION_CLEAN + auto_promote (G4 keeps default mock restricted)
    const validEmptyProvider = new MockCriticProvider({
      defaultModel: 'claude-sonnet-5.5',
      family: 'anthropic',
      costPerCallUsd: 0.01,
      isMock: false,
      providerOrigin: 'production',
      responses: {
        task_first_checklist: JSON.stringify([{ id: 'chk-1', requirement: 'req', weight: 1 }]),
        diff_analysis: '[]',
      },
    });
    const outClean = await runVerification(
      {
        work_id: 'wk-audit-04-clean',
        tier: 'standard',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'rev-1',
        anchor_rev: 'rev-2',
        builder_model: 'deepseek-v4-flash',
        builder_cost_usd: 0.5,
        goal: 'Valid empty critic array control',
        contracts: [],
        protected_paths: [],
        probes: ['builtin:ast-tamper-radar'],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir, criticProvider: validEmptyProvider },
    );
    assert.equal(validEmptyProvider.recordedRequests.length, 2);
    assert.equal(outClean.bundle.critic.completion_status, 'complete');
    assert.equal(outClean.bundle.critic.llm_calls_made, 2);
    assert.equal(outClean.bundle.evidence_level, 'L3_FALSIFICATION_CLEAN');
    assert.equal(outClean.bundle.routing, 'auto_promote');
  });

  it('#05 (P1): fast_escape_guard_active with NO applicable base_rev docstring constraints does NOT relax routing from L0/human_spot_check to L1/auto_promote', async () => {
    const root = await makeTempDir('tobi-audit-05-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await initProject(projectDir, { hostDir });

    // Seed > 20% fast_escape to activate Fast-Tier Escape Guard
    for (let i = 0; i < 3; i++) {
      await recordHumanResolution(projectDir, {
        bundle_id: `ev-esc-${i}`,
        outcome: 'fast_escape',
        tier: 'fast',
        evidence_level: 'L0_UNVERIFIED_GREEN',
        raw_score: 0.15,
        resolved_at: '2026-12-24T00:00:00Z',
      });
    }

    // Code has NO docstrings / @throws / constraint clauses at all
    await fs.writeFile(path.join(baseDir, 'plain.mjs'), 'export function add(a, b) { return a + b; }\n');
    await fs.writeFile(path.join(stageDir, 'plain.mjs'), 'export function add(a, b) { return a + b + 0; }\n');

    const probe = await probeSandboxDriver();
    const out = await runVerification(
      {
        work_id: 'wk-audit-05',
        tier: 'fast',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'rev-1',
        anchor_rev: 'rev-2',
        goal: 'Edit plain code with no docstring constraints',
        contracts: [],
        protected_paths: [],
        probes: ['builtin:ast-tamper-radar'],
        allow_unsandboxed: !probe.available,
      },
      { projectDir, hostDataDir: hostDir },
    );

    assert.equal(out.bundle.revisit_triggers?.fast_escape_guard_active, true);
    assert.equal(out.bundle.tamper_radar.evaluated_docstring_clauses_count, 0);
    const witness = out.bundle.probes.find((p) => p.id === 'builtin:base-docstring-witness');
    assert.ok(witness);
    assert.equal(witness.status, 'skipped');
    assert.equal(witness.hard_gate, false);
    assert.equal(out.bundle.evidence_level, 'L0_UNVERIFIED_GREEN');
    assert.equal(out.bundle.routing, 'human_spot_check');
  });

  it('#07 (P1): empty contracts[] + expected_base="any" cannot get PROVEN_CONTRACT_BREAK without base_rev pass; base_rev HARNESS_ERROR stays HARNESS_ERROR/ADVISORY', async () => {
    const root = await makeTempDir('tobi-audit-07-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.writeFile(path.join(baseDir, 'app.mjs'), 'export const val = 1;\n');
    await fs.writeFile(path.join(stageDir, 'app.mjs'), 'export const val = 1;\n');

    const probe = await probeSandboxDriver();
    const allowUnsandboxed = !probe.available;

    // 1. Empty contracts[] + model claiming expected_base: 'any' + target_contract_id -> MUST NOT get PROVEN_CONTRACT_BREAK
    // When base_rev fails identically -> DISPUTED_SPEC / ADVISORY (never PROVEN!)
    const hypSelfAuth: CriticHypothesis = {
      id: 'hyp-self-auth',
      category: 'contract_violation',
      summary: 'Model claims new contract break without pinned contract',
      worker_safe_summary: 'Unbacked contract break claim',
      severity: 'HIGH',
      expected_base: 'any',
      target_contract_id: 'ct-hallucinated@v1',
      repro_script: {
        language: 'node',
        code: 'import assert from "node:assert/strict"; assert.strictEqual(1, 2);',
      },
    };
    const outNoContracts = await runDifferentialFalsification(hypSelfAuth, {
      baseDir,
      stageDir,
      contracts: [],
      allowUnsandboxed,
    });
    assert.equal(outNoContracts.finding.grade, 'ADVISORY');
    assert.notEqual(outNoContracts.finding.falsification?.classification, 'PROVEN_CONTRACT_BREAK');
    assert.equal(outNoContracts.disputedSpec, true);

    // Without baseDir at all + empty contracts[] -> NOT_REPRODUCED / ADVISORY (never PROVEN_CONTRACT_BREAK)
    const outNoBaseDir = await runDifferentialFalsification(hypSelfAuth, {
      stageDir,
      contracts: [],
      allowUnsandboxed,
    });
    assert.equal(outNoBaseDir.finding.grade, 'ADVISORY');
    assert.equal(outNoBaseDir.finding.falsification?.classification, 'NOT_REPRODUCED');

    // 2. base_rev HARNESS_ERROR even with a valid target_contract_id stays HARNESS_ERROR / ADVISORY (never PROVEN)
    // Script passes/fails on stageDir (where helper.mjs exists and triggers assertion fail)
    // but hits ERR_MODULE_NOT_FOUND (HARNESS_ERROR) on baseDir (where helper.mjs is absent)
    await fs.writeFile(path.join(stageDir, 'helper.mjs'), 'export const ok = false;\n');
    const hypBaseHarnessErr: CriticHypothesis = {
      id: 'hyp-base-harness',
      category: 'contract_drift',
      summary: 'Base rev missing helper module triggers harness error',
      worker_safe_summary: 'Base rev harness error',
      severity: 'HIGH',
      target_contract_id: 'ct-real@v1',
      repro_script: {
        language: 'node',
        code: [
          'import assert from "node:assert/strict";',
          'import { pathToFileURL } from "node:url";',
          'import path from "node:path";',
          'const mod = await import(pathToFileURL(path.resolve("helper.mjs")).href);',
          'assert.strictEqual(mod.ok, true);',
        ].join('\n'),
      },
    };
    const outBaseHarness = await runDifferentialFalsification(hypBaseHarnessErr, {
      baseDir,
      stageDir,
      contracts: [{ id: 'ct-real@v1', pinned_by: 'human', body: 'ok must be true' }],
      allowUnsandboxed,
    });
    assert.equal(outBaseHarness.finding.grade, 'ADVISORY');
    assert.equal(outBaseHarness.finding.falsification?.classification, 'HARNESS_ERROR');
  });
});
