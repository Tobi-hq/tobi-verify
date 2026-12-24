import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { formatBundleView } from '../../dist/crypto/index.js';
import {
  DEFAULT_HOLDOUT_MAX_QUERIES,
  consumeHoldoutQueryBudget,
  executeHoldoutInCleanroom,
  generatePhaseAHoldouts,
  getHoldoutFilePath,
  loadHoldoutSet,
  promoteHoldoutMode,
  promoteHoldoutSpec,
  sanitizeBundleForWorker,
} from '../../dist/holdout/index.js';
import { probeSandboxDriver } from '../../dist/sandbox/index.js';
import { computeRepoId } from '../../dist/storage/index.js';
import type { EvidenceBundle } from '../../dist/types/index.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(async () => {
  for (const dir of tempDirs) {
    await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
});

describe('M2 Out-of-Tree Holdouts, Budget Race & Sanitizer Suite', () => {
  it('stores Phase A holdouts strictly out-of-tree and supports soft_check -> hard_gate promotion', async () => {
    const root = await makeTempDir('tobi-m2-holdout-');
    const projectDir = path.join(root, 'repo');
    const hostDir = path.join(root, 'host-data');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    const { holdouts, record } = await generatePhaseAHoldouts({
      work_id: 'wk-ho-01',
      project_dir: projectDir,
      host_dir: hostDir,
      contracts: [
        {
          id: 'ct-cli@v1',
          pinned_by: 'human',
          body: 'CLI: `node check.mjs` -> exit 0, stdout contains "OK"',
        },
      ],
    });

    assert.equal(holdouts.length, 1);
    const ho = holdouts[0]!;
    assert.equal(ho.mode, 'soft_check', 'Phase A holdouts must default to soft_check');
    assert.ok(record);

    const repoId = await computeRepoId(projectDir);
    const expectedPath = getHoldoutFilePath(repoId, 'wk-ho-01', hostDir);
    assert.equal(expectedPath.startsWith(projectDir), false, 'Holdouts must live strictly outside projectDir');
    const stat = await fs.stat(expectedPath);
    assert.equal(stat.mode & 0o777, 0o600);

    // Invalid promotion reason must fail
    assert.throws(() => promoteHoldoutSpec(ho, 'llm_guess' as 'human_pinned'));

    // Valid promotion via human_pinned or base_rev_passed
    const promoted = await promoteHoldoutMode(
      projectDir,
      'wk-ho-01',
      ho.id,
      'base_rev_passed',
      { hostDir },
    );
    assert.equal(promoted.mode, 'hard_gate');
    assert.equal(promoted.promoted_by, 'base_rev_passed');

    const reloaded = await loadHoldoutSet(projectDir, 'wk-ho-01', { hostDir });
    assert.equal(reloaded?.holdouts[0]?.mode, 'hard_gate');
  });

  it('enforces holdout_query_budget: 3 atomically under 16 concurrent callers with ZERO TOCTOU overshoot', async () => {
    const root = await makeTempDir('tobi-m2-race-');
    const projectDir = path.join(root, 'repo');
    const hostDir = path.join(root, 'host-data');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    await generatePhaseAHoldouts({
      work_id: 'wk-race',
      project_dir: projectDir,
      host_dir: hostDir,
      contracts: [
        {
          id: 'ct-race@v1',
          pinned_by: 'human',
          body: 'Exit codes: 0=ok',
        },
      ],
    });

    // Fire 16 concurrent budget consumptions simultaneously
    const attempts = await Promise.all(
      Array.from({ length: 16 }, () =>
        consumeHoldoutQueryBudget(projectDir, 'wk-race', { hostDir }),
      ),
    );

    const allowed = attempts.filter((r) => r.allowed);
    const denied = attempts.filter((r) => !r.allowed && r.exhausted);

    assert.equal(allowed.length, DEFAULT_HOLDOUT_MAX_QUERIES);
    assert.equal(denied.length, 16 - DEFAULT_HOLDOUT_MAX_QUERIES);

    const finalRecord = await loadHoldoutSet(projectDir, 'wk-race', { hostDir });
    assert.equal(finalRecord?.queries_used, 3);
    assert.equal(finalRecord?.max_queries, 3);
    assert.equal(finalRecord?.exhausted, true);
  });

  it('pipes holdouts via stdin in CleanroomRunner and detects DISPUTED_SPEC on base_rev failure', async () => {
    const root = await makeTempDir('tobi-m2-exec-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    // base_rev fails check.mjs, stage_rev also fails (or passes) -> hard_gate fails on base_rev => DISPUTED_SPEC
    await fs.writeFile(path.join(baseDir, 'check.mjs'), 'process.exit(1);\n');
    await fs.writeFile(path.join(stageDir, 'check.mjs'), 'console.log("OK"); process.exit(0);\n');

    const probe = await probeSandboxDriver();
    const allowUnsandboxed = !probe.available;

    const { holdouts } = await generatePhaseAHoldouts({
      work_id: 'wk-disputed',
      contracts: [
        {
          id: 'ct-disp@v1',
          pinned_by: 'human',
          body: 'CLI: `node check.mjs` -> exit 0, stdout contains "OK"',
        },
      ],
      mode: 'hard_gate',
    });

    const res = await executeHoldoutInCleanroom(holdouts[0]!, {
      baseDir,
      stageDir,
      allowUnsandboxed,
      hostDataDir: hostDir,
    });

    assert.equal(res.base_rev_exit_code, 1);
    assert.equal(res.head_rev_exit_code, 0);
    assert.equal(res.disputed_spec, true);
    assert.equal(res.probe_result.visibility, 'secret');
    assert.equal(res.probe_result.hard_gate, true);

    // Ensure secret holdout file was never written inside stageDir
    const stageFiles = await fs.readdir(stageDir);
    assert.deepEqual(stageFiles, ['check.mjs']);
  });

  it('strips secret holdout internals in --for-worker view and halts feedback when budget exhausted', () => {
    const bundle: EvidenceBundle = {
      schema_version: 2,
      id: 'ev-a1b2c3d4',
      work_id: 'wk-san',
      base_rev: 'rev-1',
      anchor_rev: 'rev-2',
      tier: 'standard',
      sandbox_driver: 'macos-seatbelt',
      verdict: 'failed',
      evidence_level: 'L3_FALSIFICATION_EXECUTED',
      calibrated_probability: null,
      routing: 'human_required',
      tamper_radar: { status: 'clean', diff_line_coverage_pct: 90, hits: [] },
      probes: [
        {
          id: 'builtin:node-test',
          kind: 'deterministic',
          visibility: 'public',
          exit_code: 0,
          duration_ms: 25,
          log_truncated: false,
          stdout_preview: 'all unit tests ok',
        },
        {
          id: 'holdout:ho-secret-1',
          kind: 'holdout',
          visibility: 'secret',
          hard_gate: true,
          exit_code: 1,
          duration_ms: 30,
          log_truncated: false,
          stdout_preview: 'SECRET_TOKEN_EXPECTED=42',
          stderr_preview: 'holdout input failed: payload={"secret":99}',
          log_artifact: 'artifacts/secret-holdout.txt',
          log_sha256: 'deadbeef',
        },
      ],
      critic: {
        enabled: true,
        mode: 'task_first_then_diff',
        models: ['claude-sonnet-5.5'],
        diversity: 'cross_family',
        cost_usd: 0.04,
        budget_cap_usd: 0.15,
        findings: [
          {
            id: 'fd-01',
            grade: 'PROVEN',
            category: 'contract_drift',
            summary: 'INTERNAL: secret holdout input [1,2,3] crashed parser',
            worker_safe_summary: 'Contract ct-9f3e12@v2 violated: parser failed on boundary input.',
            location: 'src/parser.ts:14',
            proof_artifact: 'artifacts/repro-fd-01.log',
            proof_sha256: 'abcd1234',
          },
          {
            id: 'fd-02',
            grade: 'ADVISORY',
            category: 'style',
            summary: 'Variable name could be clearer',
            worker_safe_summary: 'Variable name could be clearer',
          },
        ],
      },
      holdout_budget: { queries_used: 1, max_queries: 3, exhausted: false },
      created_at: new Date().toISOString(),
    };

    const view1 = sanitizeBundleForWorker(bundle, { provenOnly: true });
    assert.equal(view1.public_probes.length, 1);
    assert.equal(view1.public_probes[0]?.id, 'builtin:node-test');
    assert.deepEqual(view1.secret_holdouts_summary, { total: 1, passed: 0, failed: 1 });
    assert.equal(view1.findings.length, 1);
    assert.equal(
      view1.findings[0]?.worker_safe_summary,
      'Contract ct-9f3e12@v2 violated: parser failed on boundary input.',
    );
    assert.ok(view1.contract_ids?.includes('ct-9f3e12@v2'));
    assert.equal(view1.budget_exhausted, false);
    assert.equal(view1.feedback_halted, false);

    // Ensure ZERO secret holdout text or proof artifact paths leak into serialized JSON
    const serialized = JSON.stringify(view1);
    assert.equal(serialized.includes('SECRET_TOKEN_EXPECTED'), false);
    assert.equal(serialized.includes('{"secret":99}'), false);
    assert.equal(serialized.includes('secret-holdout.txt'), false);
    assert.equal(serialized.includes('repro-fd-01.log'), false);
    assert.equal(serialized.includes('INTERNAL:'), false);

    // When holdout_budget >= max_queries (3/3), detailed feedback halts and escalates
    const exhaustedView = formatBundleView(
      {
        ...bundle,
        holdout_budget: { queries_used: 3, max_queries: 3, exhausted: true },
      },
      { forWorker: true },
    );
    assert.equal('feedback_halted' in exhaustedView, true);
    if ('feedback_halted' in exhaustedView) {
      assert.equal(exhaustedView.budget_exhausted, true);
      assert.equal(exhaustedView.feedback_halted, true);
      assert.equal(exhaustedView.routing, 'human_required');
      assert.deepEqual(exhaustedView.findings, []);
      assert.deepEqual(exhaustedView.public_probes, []);
    }
  });
});
