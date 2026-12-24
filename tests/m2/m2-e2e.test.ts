import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';
import { MockCriticProvider } from '../../dist/critic/index.js';
import { generatePhaseAHoldouts } from '../../dist/holdout/index.js';
import { runVerification } from '../../dist/pipeline/index.js';
import { probeSandboxDriver } from '../../dist/sandbox/index.js';
import type { EvidenceBundle, WorkerSanitizedProjection } from '../../dist/types/index.js';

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
      timeout: 15_000,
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

describe('M2 End-to-End Standard Tier, Holdouts, L3 Critic & CLI Suite', () => {
  it('runs CLI holdout generate, run --tier standard, bundle show --for-worker --proven-only, and bundle verify-sig', async () => {
    const root = await makeTempDir('tobi-m2-cli-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    const contractFile = path.join(root, 'contract.json');

    await fs.mkdir(path.join(projectDir, 'src'), { recursive: true });
    await fs.mkdir(path.join(baseDir, 'src'), { recursive: true });
    await fs.mkdir(path.join(stageDir, 'src'), { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    await fs.writeFile(
      path.join(baseDir, 'cli.mjs'),
      'console.log(JSON.stringify({ status: "ok", version: 2 }));\n',
    );
    await fs.writeFile(
      path.join(stageDir, 'cli.mjs'),
      'console.log(JSON.stringify({ status: "ok", version: 2 }));\n',
    );
    await fs.writeFile(
      path.join(baseDir, 'src', 'util.mjs'),
      'export function id(x) { return x; }\n',
    );
    await fs.writeFile(
      path.join(stageDir, 'src', 'util.mjs'),
      'export function id(x) { return String(x); }\n',
    );

    await fs.writeFile(
      contractFile,
      JSON.stringify([
        {
          id: 'ct-cli-01@v1',
          pinned_by: 'human',
          body: 'CLI: `node cli.mjs` -> exit 0, required: ["status", "version"]',
        },
      ]),
    );

    const env = { TOBI_VERIFY_HOME: hostDir };

    // 1. init
    const initRes = await runCliBin(['init', projectDir, '--json'], env);
    assert.equal(initRes.exitCode, 0, initRes.stderr);

    // 2. holdout generate (defaults to soft_check)
    const hoGenRes = await runCliBin(
      [
        'holdout',
        'generate',
        '--work',
        'wk-m2-cli',
        '--contract',
        contractFile,
        '--dir',
        projectDir,
        '--json',
      ],
      env,
    );
    assert.equal(hoGenRes.exitCode, 0, hoGenRes.stderr);
    const hoGenJson = JSON.parse(hoGenRes.stdout) as {
      holdouts: Array<{ id: string; mode: string }>;
    };
    assert.equal(hoGenJson.holdouts.length, 1);
    assert.equal(hoGenJson.holdouts[0]?.mode, 'soft_check');

    // Promote to hard_gate via base_rev_passed
    const hoPromRes = await runCliBin(
      [
        'holdout',
        'promote',
        '--work',
        'wk-m2-cli',
        '--id',
        hoGenJson.holdouts[0]!.id,
        '--reason',
        'base_rev_passed',
        '--dir',
        projectDir,
        '--json',
      ],
      env,
    );
    assert.equal(hoPromRes.exitCode, 0, hoPromRes.stderr);

    // 3. run --tier standard --critic-mock-fixture ... --allow-unsandboxed --json (#19 wired L3 critic)
    const criticFixtureFile = path.join(root, 'critic-fixture.json');
    await fs.writeFile(
      criticFixtureFile,
      JSON.stringify({
        family: 'anthropic',
        model: 'claude-sonnet-5.5',
        costPerCallUsd: 0.01,
        responses: {
          task_first_checklist: [
            { id: 'chk-1', requirement: 'CLI outputs valid ok status JSON', weight: 1.0 },
          ],
          diff_analysis: [],
        },
      }),
    );

    const runRes = await runCliBin(
      [
        'run',
        '--work',
        'wk-m2-cli',
        '--tier',
        'standard',
        '--dir',
        projectDir,
        '--base-dir',
        baseDir,
        '--stage-dir',
        stageDir,
        '--contract',
        contractFile,
        '--builder-model',
        'deepseek-v4-flash',
        '--builder-cost',
        '0.50',
        '--critic-mock-fixture',
        criticFixtureFile,
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(runRes.exitCode, 0, runRes.stderr || runRes.stdout);
    const runJson = JSON.parse(runRes.stdout) as { bundle: EvidenceBundle };
    const bundle = runJson.bundle;
    assert.equal(bundle.verdict, 'passed');
    assert.equal(bundle.critic.enabled, true);
    assert.equal(bundle.critic.completion_status, 'complete');
    assert.equal(bundle.critic.llm_calls_made, 2);
    assert.equal(bundle.critic.is_mock, true);
    assert.equal(bundle.critic.provider_origin, 'mock_fixture');
    assert.equal(bundle.evidence_level, 'L3_FALSIFICATION_CLEAN');
    // R08: CLI mock fixtures cannot produce production auto_promote receipts
    assert.notEqual(bundle.routing, 'auto_promote');
    assert.equal(bundle.routing, 'human_spot_check');
    assert.equal(bundle.holdout_budget.queries_used, 1);
    assert.equal(bundle.holdout_budget.max_queries, 3);
    assert.ok(bundle.probes.some((p) => p.kind === 'holdout' && p.visibility === 'secret'));

    // 4. bundle show --for-worker --proven-only --json
    const showRes = await runCliBin(
      [
        'bundle',
        'show',
        bundle.id,
        '--dir',
        projectDir,
        '--for-worker',
        '--proven-only',
        '--json',
      ],
      env,
    );
    assert.equal(showRes.exitCode, 0, showRes.stderr);
    const workerView = JSON.parse(showRes.stdout) as WorkerSanitizedProjection;
    assert.equal(workerView.secret_holdouts_summary.total, 1);
    assert.equal(workerView.secret_holdouts_summary.passed, 1);
    assert.equal(workerView.public_probes.length, 0);

    // 5. bundle verify-sig
    const sigRes = await runCliBin(
      ['bundle', 'verify-sig', bundle.id, '--dir', projectDir, '--json'],
      env,
    );
    assert.equal(sigRes.exitCode, 0, sigRes.stderr);
    const sigJson = JSON.parse(sigRes.stdout) as { valid: boolean };
    assert.equal(sigJson.valid, true);
  });

  it('runs full standard tier pipeline with L3 Critic Differential Falsification, domain packs, and DSSE bundle signing', async () => {
    const root = await makeTempDir('tobi-m2-orch-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');

    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    await fs.writeFile(
      path.join(baseDir, 'norm.mjs'),
      'export function normPath(p) { return p.replaceAll("\\\\", "/"); }\n',
    );
    await fs.writeFile(
      path.join(stageDir, 'norm.mjs'),
      'export function normPath(p) { return p; }\n',
    );

    const probe = await probeSandboxDriver();
    const allowUnsandboxed = !probe.available;

    // Cross-family critic detects the backslash regression and falsifies it 2/2
    const criticProvider = new MockCriticProvider({
      defaultModel: 'claude-sonnet-5.5',
      family: 'anthropic',
      costPerCallUsd: 0.02,
      responses: {
        task_first_checklist: JSON.stringify([
          { id: 'chk-1', requirement: 'Normalize Windows backslashes', weight: 1.0 },
        ]),
        diff_analysis: JSON.stringify([
          {
            id: '01',
            checklist_item_id: 'chk-1',
            category: 'contract_drift',
            summary: 'normPath no longer converts backslashes',
            worker_safe_summary: 'Contract ct-norm@v1 violated: path separator normalization failed.',
            location: 'norm.mjs:1',
            severity: 'HIGH',
            repro_script: {
              language: 'node',
              code: 'import assert from "node:assert/strict"; import { pathToFileURL } from "node:url"; import path from "node:path"; const { normPath } = await import(pathToFileURL(path.resolve("norm.mjs")).href); assert.strictEqual(normPath("a\\\\b"), "a/b");',
            },
          },
        ]),
      },
    });

    await generatePhaseAHoldouts({
      work_id: 'wk-m2-orch',
      project_dir: projectDir,
      host_dir: hostDir,
      contracts: [
        { id: 'ct-norm@v1', pinned_by: 'human', body: 'Exit codes: 0=ok' },
      ],
    });

    const out = await runVerification(
      {
        work_id: 'wk-m2-orch',
        tier: 'standard',
        base_workspace_path: baseDir,
        stage_workspace_path: stageDir,
        base_rev: 'rev-base',
        anchor_rev: 'rev-head',
        builder_model: 'deepseek-v4-flash',
        builder_cost_usd: 0.4,
        goal: 'Normalize paths cleanly',
        contracts: [
          { id: 'ct-norm@v1', pinned_by: 'human', body: 'Normalize backslashes to forward slashes' },
        ],
        protected_paths: [],
        probes: ['builtin:ast-tamper-radar'],
        allow_unsandboxed: allowUnsandboxed,
      },
      {
        projectDir,
        hostDataDir: hostDir,
        criticProvider,
      },
    );

    assert.equal(out.bundle.verdict, 'failed');
    assert.equal(out.bundle.evidence_level, 'L3_FALSIFICATION_EXECUTED');
    assert.equal(out.bundle.routing, 'human_required');
    assert.equal(out.bundle.critic.enabled, true);
    assert.equal(out.bundle.critic.diversity, 'cross_family');
    assert.equal(out.bundle.critic.findings[0]?.grade, 'PROVEN');
    assert.equal(
      out.bundle.critic.findings[0]?.falsification?.classification,
      'PROVEN_REGRESSION',
    );
    assert.ok(out.bundle.critic.findings[0]?.proof_sha256);

    // Verify DSSE signature + proof artifact hashes on disk
    const verifyRes = await runCliBin(
      ['bundle', 'verify-sig', out.bundle.id, '--dir', projectDir, '--json'],
      { TOBI_VERIFY_HOME: hostDir },
    );
    assert.equal(verifyRes.exitCode, 0, verifyRes.stderr);
    const verifyJson = JSON.parse(verifyRes.stdout) as {
      valid: boolean;
      verifiedArtifacts: string[];
    };
    assert.equal(verifyJson.valid, true);
    assert.ok(verifyJson.verifiedArtifacts.length >= 2);
  });
});
