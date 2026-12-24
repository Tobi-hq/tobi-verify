import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';
import { recordHumanResolution } from '../../dist/calibration/index.js';
import { MockCriticProvider } from '../../dist/critic/index.js';
import { runVerification } from '../../dist/pipeline/index.js';
import { probeSandboxDriver } from '../../dist/sandbox/index.js';
import type {
  AchResult,
  CalibrationModel,
  EvidenceBundle,
  HumanResolutionRecord,
  RevisitTriggerState,
} from '../../dist/types/index.js';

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

describe('M3 End-to-End Milestone Tier, ACH, Calibration, Triggers & CLI Suite', () => {
  it('runs CLI ach, calibrate record, calibrate --input, run --tier milestone, and bundle verify-sig', async () => {
    const root = await makeTempDir('tobi-m3-cli-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    await fs.writeFile(path.join(baseDir, 'gate.mjs'), 'export function ok(n) { return n > 0; }\n');
    await fs.writeFile(
      path.join(stageDir, 'gate.mjs'),
      'export function ok(n) {\n  return n >= 10;\n}\n',
    );
    await fs.writeFile(
      path.join(stageDir, 'gate.test.mjs'),
      [
        'import test from "node:test";',
        'import assert from "node:assert/strict";',
        'import { ok } from "./gate.mjs";',
        'test("boundary 10", () => {',
        '  assert.strictEqual(ok(10), true);',
        '  assert.strictEqual(ok(9), false);',
        '});',
      ].join('\n'),
    );

    const env = { TOBI_VERIFY_HOME: hostDir };

    // 1. init
    const initRes = await runCliBin(['init', projectDir, '--json'], env);
    assert.equal(initRes.exitCode, 0, initRes.stderr);

    // 2. ach CLI
    const achRes = await runCliBin(
      ['ach', '--base', baseDir, '--head', stageDir, '--allow-unsandboxed', '--json'],
      env,
    );
    assert.equal(achRes.exitCode, 0, achRes.stderr);
    const achJson = JSON.parse(achRes.stdout) as AchResult;
    assert.equal(achJson.enabled, true);
    assert.deepEqual(achJson.changed_files, ['gate.mjs']);
    assert.ok(achJson.killed >= 1);

    // 3. calibrate record CLI (1 record -> stays locked)
    const recRes = await runCliBin(
      [
        'calibrate',
        'record',
        '--bundle',
        'ev-demo0001',
        '--outcome',
        'confirmed',
        '--dir',
        projectDir,
        '--json',
      ],
      env,
    );
    assert.equal(recRes.exitCode, 0, recRes.stderr);
    const recJson = JSON.parse(recRes.stdout) as {
      total_records: number;
      triggers: RevisitTriggerState;
    };
    assert.equal(recJson.total_records, 1);

    // 4. calibrate --input <200 well-calibrated records> -> unlocks calibration (pass_valid polarity: clean=1, confirmed=0)
    const calRecords: HumanResolutionRecord[] = Array.from({ length: 200 }, (_, i) => ({
      bundle_id: `ev-cal-${i.toString().padStart(4, '0')}`,
      outcome: i % 2 === 0 ? 'clean' : 'confirmed',
      raw_score: i % 2 === 0 ? 0.95 : 0.05,
      had_proven_finding: i % 2 !== 0,
      resolved_at: '2026-12-24T00:00:00Z',
    }));
    const calFile = path.join(root, 'cal-200.json');
    await fs.writeFile(calFile, JSON.stringify(calRecords));

    const calRes = await runCliBin(
      ['calibrate', '--method', 'isotonic', '--input', calFile, '--dir', projectDir, '--json'],
      env,
    );
    assert.equal(calRes.exitCode, 0, calRes.stderr);
    const calJson = JSON.parse(calRes.stdout) as { model: CalibrationModel };
    assert.equal(calJson.model.unlocked, true);
    assert.ok(calJson.model.ece !== null && calJson.model.ece < 0.05);

    // 5. run --tier milestone --allow-unsandboxed --json
    const runRes = await runCliBin(
      [
        'run',
        '--work',
        'wk-m3-cli',
        '--tier',
        'milestone',
        '--dir',
        projectDir,
        '--base-dir',
        baseDir,
        '--stage-dir',
        stageDir,
        '--builder-cost',
        '1.0',
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(runRes.exitCode, 0, runRes.stderr || runRes.stdout);
    const runJson = JSON.parse(runRes.stdout) as { bundle: EvidenceBundle };
    const bundle = runJson.bundle;
    assert.equal(bundle.tier, 'milestone');
    assert.equal(bundle.verdict, 'passed');
    assert.ok(bundle.ach?.enabled);
    assert.ok(bundle.ach && bundle.ach.killed >= 1);
    assert.ok(
      bundle.calibrated_probability !== null &&
        bundle.calibrated_probability >= 0 &&
        bundle.calibrated_probability <= 1,
      `Expected calibrated_probability to be populated once unlocked, got ${bundle.calibrated_probability}`,
    );

    // 6. bundle verify-sig
    const sigRes = await runCliBin(
      ['bundle', 'verify-sig', bundle.id, '--dir', projectDir, '--json'],
      env,
    );
    assert.equal(sigRes.exitCode, 0, sigRes.stderr);
    assert.equal((JSON.parse(sigRes.stdout) as { valid: boolean }).valid, true);
  });

  it('activates Fast-Tier Escape Guard & Anti-Honk policy overrides inside runVerification orchestrator', async () => {
    const root = await makeTempDir('tobi-m3-orch-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    await fs.writeFile(
      path.join(baseDir, 'svc.mjs'),
      [
        '/** @throws Error on empty */',
        'export function parse(s) { if (!s) throw new Error("empty"); return s; }',
      ].join('\n'),
    );
    await fs.writeFile(
      path.join(stageDir, 'svc.mjs'),
      [
        '/** @throws Error on empty */',
        'export function parse(s) { if (!s) throw new Error("empty"); return s.trim(); }',
      ].join('\n'),
    );

    const probe = await probeSandboxDriver();
    const allowUnsandboxed = !probe.available;

    // Seed resolutions triggering BOTH Anti-Honk (>10% FP) and Fast-Tier Escape (>20% fast_escape)
    for (let i = 0; i < 4; i++) {
      await recordHumanResolution(projectDir, {
        bundle_id: `ev-fa-${i}`,
        outcome: 'false_alarm',
        raw_score: 0.9,
        had_proven_finding: true,
        resolved_at: '2026-12-24T00:00:00Z',
      });
    }
    for (let i = 0; i < 3; i++) {
      await recordHumanResolution(projectDir, {
        bundle_id: `ev-esc-${i}`,
        outcome: 'fast_escape',
        tier: 'fast',
        evidence_level: 'L0_UNVERIFIED_GREEN',
        raw_score: 0.2,
        resolved_at: '2026-12-24T00:00:00Z',
      });
    }

    // 1. Fast tier with Fast-Tier Escape Guard active -> promotes builtin:base-docstring-witness -> L1_WITNESS_VERIFIED
    const fastOut = await runVerification(
      {
        work_id: 'wk-m3-fast-guard',
        tier: 'fast',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'rev-1',
        anchor_rev: 'rev-2',
        goal: 'Trim parsed string',
        contracts: [],
        protected_paths: [],
        probes: ['builtin:ast-tamper-radar'],
        allow_unsandboxed: allowUnsandboxed,
      },
      { projectDir, hostDataDir: hostDir },
    );

    assert.equal(fastOut.bundle.verdict, 'passed');
    assert.equal(fastOut.bundle.revisit_triggers?.fast_escape_guard_active, true);
    assert.ok(
      fastOut.bundle.probes.some(
        (p) => p.id === 'builtin:base-docstring-witness' && p.hard_gate === true && p.exit_code === 0,
      ),
      'Fast-Tier Escape Guard must promote base_rev docstring witness into fast tier',
    );
    assert.equal(fastOut.bundle.evidence_level, 'L1_WITNESS_VERIFIED');
    assert.equal(fastOut.bundle.calibrated_probability, null, 'Calibration remains locked with < 200 samples');

    // 2. Milestone tier with Anti-Honk active -> Parallel Specialists (1 round) + 3/3 falsification + ACH
    const specialistProvider = new MockCriticProvider({
      defaultModel: 'claude-sonnet-5.5',
      family: 'anthropic',
      costPerCallUsd: 0.01,
      responses: {
        task_first_checklist: JSON.stringify([
          { id: 'chk-1', requirement: 'Preserve empty check', weight: 1 },
        ]),
        diff_analysis: '[]',
      },
    });

    const milestoneOut = await runVerification(
      {
        work_id: 'wk-m3-milestone',
        tier: 'milestone',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'rev-1',
        anchor_rev: 'rev-2',
        builder_model: 'deepseek-v4-flash',
        builder_cost_usd: 1.0,
        goal: 'Trim parsed string',
        contracts: [],
        protected_paths: [],
        probes: ['builtin:ast-tamper-radar'],
        allow_unsandboxed: allowUnsandboxed,
      },
      {
        projectDir,
        hostDataDir: hostDir,
        criticProvider: specialistProvider,
      },
    );

    assert.equal(milestoneOut.bundle.verdict, 'passed');
    assert.equal(milestoneOut.bundle.critic.enabled, true);
    assert.equal(milestoneOut.bundle.critic.mode, 'parallel_specialists');
    assert.equal(milestoneOut.criticMeta?.rounds, 1);
    assert.equal(milestoneOut.criticMeta?.specialists?.length, 3);
    assert.equal(milestoneOut.bundle.revisit_triggers?.anti_honk_active, true);
    assert.equal(milestoneOut.bundle.revisit_triggers?.overrides.required_repro_runs, 3);
    assert.equal(milestoneOut.bundle.ach?.enabled, true);
  });
});
