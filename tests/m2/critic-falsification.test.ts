import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it, mock } from 'node:test';
import {
  CostCircuitBreaker,
  MockCriticProvider,
  ReadOnlyWorkspaceInspector,
  computeCriticBudgetCap,
  runDifferentialFalsification,
  runL3CriticPipeline,
  runTaskFirstCritic,
  selectCriticExecutionPlan,
} from '../../dist/critic/index.js';
import {
  CleanroomRunner,
  WorkspaceSecurityError,
  probeSandboxDriver,
} from '../../dist/sandbox/index.js';
import type { CleanroomExecOptions, CriticHypothesis } from '../../dist/types/index.js';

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

describe('M2 L3 Critic, Read-Only Inspector & Differential Falsification Suite', () => {
  it('enforces Stage 1 Task-first diff-blindness, zero builder CoT, and ReadOnlyWorkspaceInspector confinement', async () => {
    const root = await makeTempDir('tobi-m2-taskfirst-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const projectConfigDir = path.join(stageDir, '.tobi-verify');
    const hostDataDir = path.join(root, 'host-data');
    const outsideSecret = path.join(root, 'outside-secret.txt');

    await fs.mkdir(path.join(baseDir, 'src'), { recursive: true });
    await fs.mkdir(path.join(stageDir, 'src'), { recursive: true });
    await fs.mkdir(projectConfigDir, { recursive: true });
    await fs.mkdir(hostDataDir, { recursive: true });
    await fs.writeFile(outsideSecret, 'TOP_SECRET');
    await fs.writeFile(path.join(projectConfigDir, 'verify.json'), '{}');

    // Changed file: src/store.mjs
    await fs.writeFile(
      path.join(baseDir, 'src', 'store.mjs'),
      'export function getItem(k) { return k.trim(); }\n',
    );
    await fs.writeFile(
      path.join(stageDir, 'src', 'store.mjs'),
      'export function getItem(k) { return k.toLowerCase(); /* UNIQUE_DIFF_MARKER_991 */ }\n',
    );
    // Unchanged caller file: src/handler.mjs
    await fs.writeFile(
      path.join(stageDir, 'src', 'handler.mjs'),
      'import { getItem } from "./store.js";\nexport function handle() { return getItem("A"); }\n',
    );
    // Escaping symlink inside stageDir
    await fs.symlink(outsideSecret, path.join(stageDir, 'escape-link.txt'));

    const mockProvider = new MockCriticProvider({
      defaultModel: 'claude-sonnet-5.5',
      responses: {
        task_first_checklist: JSON.stringify([
          { id: 'chk-1', requirement: 'Preserve whitespace trimming in getItem', weight: 1.0 },
        ]),
        diff_analysis: JSON.stringify([
          {
            id: 'hyp-1',
            checklist_item_id: 'chk-1',
            category: 'contract_drift',
            summary: 'getItem stopped trimming whitespace',
            worker_safe_summary: 'getItem fails to trim leading/trailing whitespace',
            location: 'src/store.mjs:1',
            severity: 'HIGH',
          },
        ]),
      },
    });

    const res = await runTaskFirstCritic({
      goal: 'Keep getItem whitespace-safe',
      contracts: [
        { id: 'ct-trim@v1', pinned_by: 'human', body: 'getItem must trim input' },
      ],
      stageDir,
      baseDir,
      changedPaths: ['src/store.mjs'],
      probeSummaries: [
        {
          id: 'builtin:node-test',
          kind: 'deterministic',
          visibility: 'public',
          exit_code: 0,
          duration_ms: 10,
          log_truncated: false,
        },
      ],
      provider: mockProvider,
      projectConfigDir,
      hostDataDir,
    });

    // Verify Stage 1 received ONLY goal + contracts, ZERO diff/changedPaths/probes/CoT
    assert.equal(mockProvider.recordedRequests.length, 2);
    const stage1Req = mockProvider.recordedRequests[0]!;
    const stage2Req = mockProvider.recordedRequests[1]!;
    assert.equal(stage1Req.stage, 'task_first_checklist');
    assert.equal(stage2Req.stage, 'diff_analysis');
    assert.equal(stage1Req.user_prompt.includes('UNIQUE_DIFF_MARKER_991'), false);
    assert.equal(stage1Req.user_prompt.includes('builtin:node-test'), false);
    assert.equal(stage1Req.user_prompt.includes('scratchpad'), false);
    assert.equal(res.audit.stage1SawDiff, false);
    assert.equal(res.audit.builderCotIncluded, false);
    assert.ok(res.audit.unchangedCallerHits >= 1, 'Stage 2 should inspect unchanged callers');

    // Stage 2 received unchanged caller context
    assert.equal(stage2Req.user_prompt.includes('src/handler.mjs'), true);

    // ReadOnlyWorkspaceInspector blocks traversal, .tobi-verify, host data dir, and escaping symlinks
    const inspector = new ReadOnlyWorkspaceInspector(stageDir, {
      projectConfigDir,
      hostDataDir,
    });
    const listed = await inspector.listFiles();
    assert.equal(listed.includes('escape-link.txt'), false);
    assert.equal(listed.some((p) => p.includes('.tobi-verify')), false);

    await assert.rejects(
      () => inspector.readFile('../outside-secret.txt'),
      (err: unknown) => err instanceof WorkspaceSecurityError,
    );
    await assert.rejects(
      () => inspector.readFile('.tobi-verify/verify.json'),
      (err: unknown) => err instanceof WorkspaceSecurityError,
    );
    await assert.rejects(
      () => inspector.readFile('escape-link.txt'),
      (err: unknown) => err instanceof WorkspaceSecurityError,
    );
  });

  it('enforces single-family BYOK human_spot_check ceiling and <= 15% cost circuit breaker', async () => {
    const stageDir = await makeTempDir('tobi-m2-byok-');
    await fs.writeFile(path.join(stageDir, 'app.mjs'), 'export const v = 1;\n');

    // 1-Key BYOK: builder and critic both Anthropic -> same_family + human_spot_check ceiling
    const sameFamilyPlan = selectCriticExecutionPlan({
      builderModel: 'claude-opus-4',
      providers: [new MockCriticProvider({ defaultModel: 'claude-sonnet-5.5', family: 'anthropic' })],
      hasHardGateWitness: false,
    });
    assert.equal(sameFamilyPlan.diversity, 'same_family');
    assert.equal(sameFamilyPlan.routingCeiling, 'human_spot_check');
    assert.equal(sameFamilyPlan.singleProviderFallback, true);
    assert.equal(sameFamilyPlan.selectedModel, 'claude-sonnet-5.5');

    // With hard_gate witness and production-origin provider, same_family can reach auto_promote (G4 keeps default mock restricted)
    const withWitnessPlan = selectCriticExecutionPlan({
      builderModel: 'claude-opus-4',
      providers: [
        new MockCriticProvider({
          defaultModel: 'claude-sonnet-5.5',
          family: 'anthropic',
          isMock: false,
          providerOrigin: 'production',
        }),
      ],
      hasHardGateWitness: true,
    });
    assert.equal(withWitnessPlan.routingCeiling, 'auto_promote');

    // Cost cap: standard = min(0.40 * 0.15, 0.15) = 0.06
    const cap = computeCriticBudgetCap('standard', 0.4);
    assert.ok(Math.abs(cap - 0.06) < 1e-9);

    // Cost breaker trips when Stage 2 tries to exceed $0.06 cap ($0.04 + $0.04 > $0.06), halting Stage 2 (#16 upfront reservation)
    const expensiveProvider = new MockCriticProvider({
      defaultModel: 'claude-sonnet-5.5',
      family: 'anthropic',
      costPerCallUsd: 0.04,
      responses: {
        task_first_checklist: JSON.stringify([{ id: 'chk-1', requirement: 'req', weight: 1 }]),
        diff_analysis: JSON.stringify([{ id: 'hyp-x', summary: 'should not run', worker_safe_summary: 'x', severity: 'HIGH' }]),
      },
    });

    const pipelineRes = await runL3CriticPipeline({
      config: {
        tier: 'standard',
        builder_model: 'claude-sonnet-5',
        builder_cost_usd: 0.4,
        provider: expensiveProvider,
        allow_unsandboxed: true,
      },
      goal: 'Check budget breaker',
      contracts: [],
      stageDir,
    });

    assert.equal(expensiveProvider.recordedRequests.length, 1, 'Stage 2 must be skipped once budget breaker trips');
    assert.equal(pipelineRes.audit?.costBreakerTripped, true);
    assert.equal(pipelineRes.routingCeiling, 'human_required');
    assert.equal(pipelineRes.critic.diversity, 'same_family');
    assert.equal(new CostCircuitBreaker(0.06).canSpend(0.05), true);
  });

  it('classifies Differential Falsification outcomes: PROVEN_REGRESSION, PROVEN_CONTRACT_BREAK, HARNESS_ERROR+repair->ADVISORY, FLAKY, DISPUTED_SPEC', async () => {
    const root = await makeTempDir('tobi-m2-falsify-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });

    await fs.writeFile(path.join(baseDir, 'norm.mjs'), 'export function norm(p) { return p.replaceAll("\\\\", "/"); }\n');
    await fs.writeFile(path.join(stageDir, 'norm.mjs'), 'export function norm(p) { return p; }\n');

    const probe = await probeSandboxDriver();
    const allowUnsandboxed = !probe.available;

    // 1. PROVEN_REGRESSION: pass(base_rev) && 2/2 fail(anchor_rev)
    const hypReg: CriticHypothesis = {
      id: 'reg-1',
      category: 'contract_drift',
      summary: 'Backslash normalization regressed',
      worker_safe_summary: 'Path separator normalization failed',
      severity: 'HIGH',
      repro_script: {
        language: 'node',
        code: 'import assert from "node:assert/strict"; import { pathToFileURL } from "node:url"; import path from "node:path"; const { norm } = await import(pathToFileURL(path.resolve("norm.mjs")).href); assert.strictEqual(norm("a\\\\b"), "a/b");',
      },
    };
    const outReg = await runDifferentialFalsification(hypReg, {
      baseDir,
      stageDir,
      allowUnsandboxed,
    });
    assert.equal(outReg.finding.grade, 'PROVEN');
    assert.equal(outReg.finding.falsification?.classification, 'PROVEN_REGRESSION');
    assert.equal(outReg.finding.falsification?.repeat_runs.head_failures, 2);
    assert.equal(outReg.disputedSpec, false);

    // 2. PROVEN_CONTRACT_BREAK: pinned contract failure with expected_base: 'any'
    const hypContract: CriticHypothesis = {
      id: 'ct-1',
      category: 'contract_violation',
      summary: 'New contract invariant failed',
      worker_safe_summary: 'Contract invariant failed',
      severity: 'HIGH',
      expected_base: 'any',
      target_contract_id: 'ct-new@v1',
      repro_script: {
        language: 'node',
        code: 'import assert from "node:assert/strict"; assert.strictEqual(1, 2);',
      },
    };
    const outContract = await runDifferentialFalsification(hypContract, {
      baseDir,
      stageDir,
      allowUnsandboxed,
      contracts: [
        {
          id: 'ct-new@v1',
          pinned_by: 'human',
          body: 'New contract invariant must hold',
        },
      ],
    });
    assert.equal(outContract.finding.grade, 'PROVEN');
    assert.equal(outContract.finding.falsification?.classification, 'PROVEN_CONTRACT_BREAK');

    // 3. HARNESS_ERROR -> 1 repair retry -> still broken -> downgraded to ADVISORY (never PROVEN)
    let repairCalls = 0;
    const hypHarness: CriticHypothesis = {
      id: 'harn-1',
      category: 'logic_defect',
      summary: 'Broken syntax repro',
      worker_safe_summary: 'Broken syntax repro',
      severity: 'HIGH',
      repro_script: {
        language: 'node',
        code: 'const x = {{{ broken syntax;',
      },
    };
    const outHarness = await runDifferentialFalsification(hypHarness, {
      baseDir,
      stageDir,
      allowUnsandboxed,
      repairRepro: async () => {
        repairCalls += 1;
        return {
          language: 'node',
          code: 'import { missing } from "./nonexistent-module.mjs";',
        };
      },
    });
    assert.equal(repairCalls, 1);
    assert.equal(outHarness.finding.grade, 'ADVISORY');
    assert.equal(outHarness.finding.falsification?.classification, 'HARNESS_ERROR');

    // 4. FLAKY: inconsistent across 2 consecutive runs inside live sandbox -> ADVISORY
    const hypFlaky: CriticHypothesis = {
      id: 'flaky-1',
      category: 'concurrency',
      summary: 'Intermittent timing check',
      worker_safe_summary: 'Intermittent timing check',
      severity: 'MEDIUM',
      repro_script: {
        language: 'node',
        code: [
          'const n = Number(process.env.RUN_ATTEMPT_INDEX ?? "0");',
          'if (n === 1) { console.error("AssertionError: transient fail"); process.exit(1); }',
          'process.exit(0);',
        ].join('\n'),
      },
    };
    let flakyCallCount = 0;
    const origExec = CleanroomRunner.exec.bind(CleanroomRunner);
    const execMock = mock.method(CleanroomRunner, 'exec', (execOpts: CleanroomExecOptions) => {
      flakyCallCount += 1;
      return origExec({
        ...execOpts,
        extraEnvAllowlist: {
          ...execOpts.extraEnvAllowlist,
          RUN_ATTEMPT_INDEX: String(flakyCallCount),
        },
      });
    });
    let outFlaky;
    try {
      outFlaky = await runDifferentialFalsification(hypFlaky, {
        baseDir,
        stageDir,
        allowUnsandboxed,
      });
    } finally {
      execMock.mock.restore();
    }
    assert.equal(outFlaky.finding.grade, 'ADVISORY');
    assert.equal(outFlaky.finding.falsification?.classification, 'FLAKY');

    // 5. DISPUTED_SPEC: fails on BOTH base_rev and anchor_rev
    const hypDisputed: CriticHypothesis = {
      id: 'disp-1',
      category: 'contract_drift',
      summary: 'Fails on both base and head',
      worker_safe_summary: 'Fails on both base and head',
      severity: 'HIGH',
      repro_script: {
        language: 'node',
        code: 'import assert from "node:assert/strict"; assert.strictEqual(1, 2);',
      },
    };
    const outDisputed = await runDifferentialFalsification(hypDisputed, {
      baseDir,
      stageDir,
      allowUnsandboxed,
    });
    assert.equal(outDisputed.finding.grade, 'ADVISORY');
    assert.equal(outDisputed.disputedSpec, true);
  });
});
