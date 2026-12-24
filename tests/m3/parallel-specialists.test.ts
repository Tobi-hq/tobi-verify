import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it, mock } from 'node:test';
import {
  CostCircuitBreaker,
  MockCriticProvider,
  deduplicateHypotheses,
  runDifferentialFalsification,
  runParallelSpecialistCritics,
} from '../../dist/critic/index.js';
import { CleanroomRunner, probeSandboxDriver } from '../../dist/sandbox/index.js';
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

describe('M3 Parallel Specialist Critics, Concurrency-Safe Budget & Anti-Honk 3/3 Falsification Suite', () => {
  it('runs Logic, Security, and Domain/Visual specialists concurrently in 1 consolidated round and deduplicates hypotheses', async () => {
    const root = await makeTempDir('tobi-m3-spec-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });

    await fs.writeFile(
      path.join(baseDir, 'calc.mjs'),
      'export function divide(a, b) { if (b === 0) throw new Error("div0"); return a / b; }\n',
    );
    await fs.writeFile(
      path.join(stageDir, 'calc.mjs'),
      'export function divide(a, b) { return a / b; }\n',
    );

    let inFlight = 0;
    let maxConcurrent = 0;
    const sharedRepro = {
      language: 'node' as const,
      code: 'import assert from "node:assert/strict"; import { pathToFileURL } from "node:url"; import path from "node:path"; const { divide } = await import(pathToFileURL(path.resolve("calc.mjs")).href); assert.throws(() => divide(1, 0));',
    };

    const concurrentProvider = new MockCriticProvider({
      defaultModel: 'claude-sonnet-5.5',
      family: 'anthropic',
      costPerCallUsd: 0.02,
      handler: async (req) => {
        inFlight++;
        if (inFlight > maxConcurrent) maxConcurrent = inFlight;
        await new Promise((r) => setTimeout(r, 25));
        inFlight--;

        if (req.stage === 'task_first_checklist') {
          return JSON.stringify([{ id: 'chk-1', requirement: 'Throw on division by zero', weight: 1 }]);
        }
        // Two specialists emit identical duplicate hypothesis; third emits empty
        const role = req.metadata?.specialistRole;
        if (role === 'logic' || role === 'security') {
          return JSON.stringify([
            {
              id: `hyp-${String(role)}`,
              category: 'contract_drift',
              summary: 'divide no longer throws on zero divisor',
              worker_safe_summary: 'divide(1, 0) fails to throw',
              location: 'calc.mjs:1',
              severity: role === 'security' ? 'HIGH' : 'MEDIUM',
              repro_script: sharedRepro,
            },
          ]);
        }
        return '[]';
      },
    });

    const probe = await probeSandboxDriver();
    const res = await runParallelSpecialistCritics({
      config: {
        tier: 'milestone',
        builder_model: 'deepseek-v4-flash',
        builder_cost_usd: 1.0, // cap = min(0.25, 0.50) = $0.25
        provider: concurrentProvider,
        allow_unsandboxed: !probe.available,
      },
      goal: 'Preserve division by zero error',
      contracts: [{ id: 'ct-div0@v1', pinned_by: 'human', body: 'divide(a, 0) must throw' }],
      stageDir,
      baseDir,
    });

    assert.equal(res.rounds, 1);
    assert.equal(res.specialists.length, 3);
    assert.ok(maxConcurrent >= 2, `Expected parallel specialist execution (maxConcurrent=${maxConcurrent})`);
    assert.ok(res.specialists.every((s) => s.stage1_saw_diff === false));
    assert.equal(res.deduplicatedCount, 1, 'Duplicate logic+security hypotheses must be deduplicated');
    assert.equal(res.mergedHypotheses.length, 1);
    assert.equal(res.mergedHypotheses[0]?.severity, 'HIGH');
    assert.equal(res.critic.mode, 'parallel_specialists');
    assert.equal(res.critic.findings.length, 1);
    assert.equal(res.critic.findings[0]?.grade, 'PROVEN');
    assert.equal(res.critic.findings[0]?.falsification?.classification, 'PROVEN_REGRESSION');
  });

  it('enforces concurrency-safe CostCircuitBreaker (<= 25% cap) without overshoot under parallel specialists', async () => {
    const stageDir = await makeTempDir('tobi-m3-cap-');
    await fs.writeFile(path.join(stageDir, 'app.mjs'), 'export const ok = true;\n');

    // Unit check on CostCircuitBreaker.reserve/settle
    const cb = new CostCircuitBreaker(0.1);
    const r1 = cb.reserve(0.06);
    const r2 = cb.reserve(0.06);
    assert.equal(r1.granted, true);
    assert.equal(r2.granted, false, 'Second concurrent reservation exceeding cap must be rejected');
    cb.settle(r1.reservationId, 0.05);
    assert.equal(cb.reservedUsd, 0);
    assert.ok(Math.abs(cb.spentUsd - 0.05) < 1e-9);

    // Parallel specialists with tight $0.10 cap ($0.40 * 0.25 = $0.10) and $0.04 per call
    const provider = new MockCriticProvider({
      defaultModel: 'claude-sonnet-5.5',
      family: 'anthropic',
      costPerCallUsd: 0.04,
      handler: async (req) => {
        await new Promise((r) => setTimeout(r, 15));
        if (req.stage === 'task_first_checklist') {
          return JSON.stringify([{ id: 'chk-1', requirement: 'req', weight: 1 }]);
        }
        return '[]';
      },
    });

    const res = await runParallelSpecialistCritics({
      config: {
        tier: 'milestone',
        builder_model: 'deepseek-v4-flash',
        builder_cost_usd: 0.4, // cap = $0.10
        provider,
        allow_unsandboxed: true,
      },
      goal: 'Stay under 25% cap',
      contracts: [],
      stageDir,
      estimatedCallCostUsd: 0.04,
    });

    assert.ok(
      res.critic.cost_usd <= 0.100001,
      `Parallel critic spent ${res.critic.cost_usd}, exceeding $0.10 cap`,
    );
    assert.ok(
      res.critic.budget_cap_usd <= 0.100001,
      `Budget cap was ${res.critic.budget_cap_usd}`,
    );

    const dedup = deduplicateHypotheses([
      { id: '1', category: 'sec', summary: 'Issue A', worker_safe_summary: 'A', severity: 'LOW' },
      { id: '2', category: 'sec', summary: 'issue a', worker_safe_summary: 'A', severity: 'HIGH' },
    ]);
    assert.equal(dedup.merged.length, 1);
    assert.equal(dedup.merged[0]?.severity, 'HIGH');
  });

  it('enforces Anti-Honk 3/3 consecutive reproduction + mandatory base_rev differential pass', async () => {
    const root = await makeTempDir('tobi-m3-antihonk-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.writeFile(path.join(baseDir, 'fn.mjs'), 'export const ok = true;\n');
    await fs.writeFile(path.join(stageDir, 'fn.mjs'), 'export const ok = false;\n');

    // 1. Fails runs 1 & 2, passes run 3 -> 2/3 would have been PROVEN normally, but Anti-Honk 3/3 rejects as FLAKY!
    const flaky2of3: CriticHypothesis = {
      id: 'flaky-2of3',
      category: 'logic_defect',
      summary: 'Fails twice then passes on 3rd run',
      worker_safe_summary: 'Flaky check',
      severity: 'HIGH',
      repro_script: {
        language: 'node',
        code: [
          'const n = Number(process.env.RUN_ATTEMPT_INDEX ?? "0");',
          'if (n <= 2) { console.error("AssertionError: failed run " + n); process.exit(1); }',
          'process.exit(0);',
        ].join('\n'),
      },
    };

    let callIdx = 0;
    const origExec = CleanroomRunner.exec.bind(CleanroomRunner);
    const execMock = mock.method(CleanroomRunner, 'exec', (execOpts: CleanroomExecOptions) => {
      callIdx += 1;
      return origExec({
        ...execOpts,
        extraEnvAllowlist: {
          ...execOpts.extraEnvAllowlist,
          RUN_ATTEMPT_INDEX: String(callIdx),
        },
      });
    });
    let antiHonkFlaky;
    try {
      antiHonkFlaky = await runDifferentialFalsification(flaky2of3, {
        baseDir,
        stageDir,
        allowUnsandboxed: true,
        requiredConsecutiveRuns: 3,
        requireBaseRevPass: true,
      });
    } finally {
      execMock.mock.restore();
    }
    assert.equal(antiHonkFlaky.finding.grade, 'ADVISORY');
    assert.equal(antiHonkFlaky.finding.falsification?.classification, 'FLAKY');

    // 2. expected_base: 'any' without base_rev differential pass is rejected when requireBaseRevPass=true
    const noBasePass = await runDifferentialFalsification(
      {
        id: 'no-base',
        category: 'contract',
        summary: 'No base_dir provided',
        worker_safe_summary: 'No base_dir provided',
        severity: 'HIGH',
        expected_base: 'any',
        repro_script: {
          language: 'node',
          code: 'import assert from "node:assert/strict"; assert.strictEqual(1, 2);',
        },
      },
      {
        stageDir,
        allowUnsandboxed: true,
        requiredConsecutiveRuns: 3,
        requireBaseRevPass: true,
      },
    );
    assert.equal(noBasePass.finding.grade, 'ADVISORY');

    // 3. Deterministic 3/3 fail on anchor_rev + clean pass on base_rev -> PROVEN_REGRESSION
    const trueRegression: CriticHypothesis = {
      id: 'reg-3of3',
      category: 'contract_drift',
      summary: 'Deterministic 3/3 regression',
      worker_safe_summary: 'Deterministic 3/3 regression',
      severity: 'HIGH',
      repro_script: {
        language: 'node',
        code: 'import assert from "node:assert/strict"; import { pathToFileURL } from "node:url"; import path from "node:path"; const { ok } = await import(pathToFileURL(path.resolve("fn.mjs")).href); assert.strictEqual(ok, true);',
      },
    };

    const out3 = await runDifferentialFalsification(trueRegression, {
      baseDir,
      stageDir,
      allowUnsandboxed: true,
      requiredConsecutiveRuns: 3,
      requireBaseRevPass: true,
    });
    assert.equal(out3.finding.grade, 'PROVEN');
    assert.equal(out3.finding.falsification?.classification, 'PROVEN_REGRESSION');
    assert.equal(out3.finding.falsification?.repeat_runs.attempts, 3);
    assert.equal(out3.finding.falsification?.repeat_runs.head_failures, 3);
    assert.equal(out3.finding.falsification?.base_rev_result, 'pass');
  });
});
