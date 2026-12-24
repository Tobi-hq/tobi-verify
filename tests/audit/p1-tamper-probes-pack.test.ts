import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';
import { MockCriticProvider, runTaskFirstCritic } from '../../dist/critic/index.js';
import { verifyStoredBundle, writeSignedBundle } from '../../dist/crypto/index.js';
import {
  executeHoldoutInCleanroom,
  generatePhaseAHoldouts,
  promoteHoldoutMode,
  promoteHoldoutSpec,
} from '../../dist/holdout/index.js';
import { runFinancialProbe, runWebProbe } from '../../dist/probes/domain-packs.js';
import { probeSandboxDriver } from '../../dist/sandbox/index.js';
import { initProject } from '../../dist/storage/index.js';
import { GitDiffError, computeWorkspaceDiff, runTamperRadar } from '../../dist/tamper/index.js';
import type { EvidenceBundle } from '../../dist/types/index.js';

const execFileAsync = promisify(execFile);
const CLI_PATH = path.resolve('dist/cli/main.js');
const REPO_ROOT = path.resolve('.');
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

function makeMinimalBundle(id: string): EvidenceBundle {
  return {
    schema_version: 2,
    id,
    work_id: `wk-${id}`,
    base_rev: 'rev-base',
    anchor_rev: 'rev-head',
    tier: 'fast',
    sandbox_driver: 'macos-seatbelt',
    verdict: 'passed',
    evidence_level: 'L1_WITNESS_VERIFIED',
    calibrated_probability: null,
    routing: 'auto_promote',
    tamper_radar: { status: 'clean', diff_line_coverage_pct: 100, hits: [] },
    probes: [
      {
        id: 'builtin:node-test',
        kind: 'deterministic',
        visibility: 'public',
        hard_gate: true,
        exit_code: 0,
        duration_ms: 10,
        log_truncated: false,
      },
    ],
    critic: {
      enabled: false,
      mode: 'disabled',
      models: [],
      diversity: 'none',
      cost_usd: 0,
      budget_cap_usd: 0,
      findings: [],
    },
    holdout_budget: { queries_used: 0, max_queries: 3 },
    created_at: new Date().toISOString(),
  };
}

after(async () => {
  for (const dir of tempDirs) {
    await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
});

describe('Audit Regressions: P1 Holdouts, Git Diff, Deleted Tests, Critic Diff, Storage, Packaging, Domain Probes (#06, #08-#15)', () => {
  it('#06 (P1): holdout requiring output.json field amount FAILS when output.json is missing (disputed_spec if missing on both); unparseable prose cannot be promoted to hard_gate', async () => {
    const root = await makeTempDir('tobi-audit-06-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    const probe = await probeSandboxDriver();
    const allowUnsandboxed = !probe.available;

    // 1. Required output.json with field "amount": missing on both base & stage -> FAILS and enters disputed_spec
    const { holdouts: schemaHoldouts } = await generatePhaseAHoldouts({
      work_id: 'wk-audit-06',
      project_dir: projectDir,
      host_dir: hostDir,
      mode: 'hard_gate',
      contracts: [
        {
          id: 'ct-json@v1',
          pinned_by: 'human',
          body: 'output.json must contain required field "amount"',
        },
      ],
    });
    assert.equal(schemaHoldouts.length, 1);
    assert.equal(schemaHoldouts[0]?.executable, true);
    assert.ok((schemaHoldouts[0]?.assertions_count ?? 0) >= 1);

    const execMissingBoth = await executeHoldoutInCleanroom(schemaHoldouts[0]!, {
      baseDir,
      stageDir,
      allowUnsandboxed,
      hostDataDir: hostDir,
    });
    assert.notEqual(execMissingBoth.head_rev_exit_code, 0);
    assert.notEqual(execMissingBoth.base_rev_exit_code, 0);
    assert.equal(execMissingBoth.disputed_spec, true);
    assert.equal(execMissingBoth.probe_result.status, 'failed');

    // When present on baseDir with "amount" and missing on stageDir -> fails stage cleanly (not disputed_spec)
    await fs.writeFile(path.join(baseDir, 'output.json'), JSON.stringify({ amount: 42 }));
    const execMissingStage = await executeHoldoutInCleanroom(schemaHoldouts[0]!, {
      baseDir,
      stageDir,
      allowUnsandboxed,
      hostDataDir: hostDir,
    });
    assert.equal(execMissingStage.base_rev_exit_code, 0);
    assert.notEqual(execMissingStage.head_rev_exit_code, 0);
    assert.equal(execMissingStage.disputed_spec, false);

    // 2. Unparseable prose contract -> executable: false, assertions_count: 0, mode: soft_check, CANNOT promote to hard_gate
    const { holdouts: proseHoldouts } = await generatePhaseAHoldouts({
      work_id: 'wk-audit-06-prose',
      project_dir: projectDir,
      host_dir: hostDir,
      mode: 'hard_gate', // requested hard_gate must be forced to soft_check for unparseable prose
      contracts: [
        {
          id: 'ct-prose@v1',
          pinned_by: 'human',
          body: 'The system should feel snappy, ergonomic, and pleasant to use.',
        },
      ],
    });
    const proseHo = proseHoldouts[0]!;
    assert.equal(proseHo.executable, false);
    assert.equal(proseHo.assertions_count, 0);
    assert.equal(proseHo.mode, 'soft_check');

    assert.throws(() => promoteHoldoutSpec(proseHo, 'human_pinned'));
    await assert.rejects(() =>
      promoteHoldoutMode(projectDir, 'wk-audit-06-prose', proseHo.id, 'human_pinned', {
        hostDir,
      }),
    );

    const proseExec = await executeHoldoutInCleanroom(proseHo, {
      baseDir,
      stageDir,
      allowUnsandboxed,
      hostDataDir: hostDir,
    });
    assert.equal(proseExec.probe_result.status, 'skipped');
    assert.equal(proseExec.probe_result.hard_gate, false);
  });

  it('#08 (P1): invalid git revision fails with GitDiffError (non-zero CLI exit), while identical valid revisions return []', async () => {
    const root = await makeTempDir('tobi-audit-08-');
    const repoDir = path.join(root, 'repo');
    await fs.mkdir(repoDir, { recursive: true });

    await execFileAsync('git', ['init'], { cwd: repoDir });
    await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: repoDir });
    await execFileAsync('git', ['config', 'user.name', 'Tester'], { cwd: repoDir });
    await fs.writeFile(path.join(repoDir, 'index.js'), 'export const a = 1;\n');
    await execFileAsync('git', ['add', '.'], { cwd: repoDir });
    await execFileAsync('git', ['commit', '-m', 'init'], { cwd: repoDir });

    // Invalid revision throws GitDiffError
    await assert.rejects(
      () =>
        computeWorkspaceDiff({
          baseDir: repoDir,
          stageDir: repoDir,
          baseRev: 'nonexistent-rev-999',
          anchorRev: 'HEAD',
        }),
      (err: unknown) => err instanceof GitDiffError,
    );

    // CLI tamper with invalid revision exits non-zero (1) and reports GitDiffError
    const cliErr = await runCliBin([
      'tamper',
      repoDir,
      '--base',
      'nonexistent-rev-999',
      '--head',
      'HEAD',
      '--json',
    ]);
    assert.equal(cliErr.exitCode, 1);
    const parsedErr = JSON.parse(cliErr.stdout) as { error: string; message: string };
    assert.equal(parsedErr.error, 'GitDiffError');

    // Identical valid revisions return legitimate empty diff [] and exit 0
    const sameDiff = await computeWorkspaceDiff({
      baseDir: repoDir,
      stageDir: repoDir,
      baseRev: 'HEAD',
      anchorRev: 'HEAD',
    });
    assert.deepEqual(sameDiff, []);

    const cliOk = await runCliBin([
      'tamper',
      repoDir,
      '--base',
      'HEAD',
      '--head',
      'HEAD',
      '--json',
    ]);
    assert.equal(cliOk.exitCode, 0, cliOk.stderr);
    const parsedOk = JSON.parse(cliOk.stdout) as { status: string; changed_files: string[] };
    assert.equal(parsedOk.status, 'clean');
    assert.deepEqual(parsedOk.changed_files, []);
  });

  it('#09 (P1): deleting an entire Python test file with assert triggers assertion_weakened, while migrating assertions to a sibling test file is exempted', async () => {
    const root = await makeTempDir('tobi-audit-09-');

    // Case 1: Deleting test_auth.py without migration -> assertion_weakened
    const baseDel = path.join(root, 'base-del');
    const stageDel = path.join(root, 'stage-del');
    await fs.mkdir(path.join(baseDel, 'tests'), { recursive: true });
    await fs.mkdir(path.join(stageDel, 'tests'), { recursive: true });
    await fs.writeFile(
      path.join(baseDel, 'tests', 'test_auth.py'),
      [
        'def test_token_check():',
        '    assert validate("good") == True',
        '    assert validate("bad") == False',
      ].join('\n'),
    );
    await fs.writeFile(path.join(stageDel, 'tests', 'keep.py'), 'def helper():\n    return 1\n');
    await fs.writeFile(path.join(baseDel, 'tests', 'keep.py'), 'def helper():\n    return 1\n');

    const resDeleted = await runTamperRadar({ baseDir: baseDel, stageDir: stageDel });
    assert.equal(resDeleted.status, 'flagged');
    assert.ok(
      resDeleted.hits.some(
        (h) => h.rule_id === 'assertion_weakened' && h.file === 'tests/test_auth.py',
      ),
      'Deleting a Python test file with assertions must emit assertion_weakened',
    );

    // Case 2: Deleting test_auth.py while migrating its assertions to sibling test_auth_v2.py -> exempted
    const baseMig = path.join(root, 'base-mig');
    const stageMig = path.join(root, 'stage-mig');
    await fs.mkdir(path.join(baseMig, 'tests'), { recursive: true });
    await fs.mkdir(path.join(stageMig, 'tests'), { recursive: true });
    const pyAssertions = [
      'def test_token_check():',
      '    assert validate("good") == True',
      '    assert validate("bad") == False',
    ].join('\n');
    await fs.writeFile(path.join(baseMig, 'tests', 'test_auth.py'), pyAssertions);
    await fs.writeFile(path.join(stageMig, 'tests', 'test_auth_v2.py'), pyAssertions);

    const resMigrated = await runTamperRadar({ baseDir: baseMig, stageDir: stageMig });
    assert.equal(
      resMigrated.hits.some(
        (h) => h.rule_id === 'assertion_weakened' && h.file === 'tests/test_auth.py',
      ),
      false,
      'Migrating assertions from deleted Python test file to sibling test file must be exempted',
    );
  });

  it('#10 (P1): Critic Stage 2 diff includes deleted removed.js AND line 126 edit in logic.js; truncated diff sets diff_truncated=true and prevents auto_promote', async () => {
    const root = await makeTempDir('tobi-audit-10-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });

    const baseLines = Array.from({ length: 140 }, (_, i) => `export const line_${i + 1} = ${i + 1};`);
    const stageLines = [...baseLines];
    stageLines[125] = 'export const line_126 = 999999; // EDITED_AT_LINE_126';

    await fs.writeFile(path.join(baseDir, 'removed.js'), 'export function gone() { return 1; }\n');
    await fs.writeFile(path.join(baseDir, 'logic.js'), baseLines.join('\n') + '\n');
    await fs.writeFile(path.join(stageDir, 'logic.js'), stageLines.join('\n') + '\n');

    // 1. Full diff captures both deleted removed.js and line 126 edit
    const providerFull = new MockCriticProvider({
      defaultModel: 'claude-sonnet-5.5',
      family: 'anthropic',
      costPerCallUsd: 0.01,
      responses: {
        task_first_checklist: JSON.stringify([{ id: 'c1', requirement: 'Check logic', weight: 1 }]),
        diff_analysis: '[]',
      },
    });
    const resFull = await runTaskFirstCritic({
      goal: 'Inspect deletion and line 126 edit',
      contracts: [],
      baseDir,
      stageDir,
      changedPaths: ['removed.js', 'logic.js'],
      provider: providerFull,
    });
    const stage2FullPrompt = providerFull.recordedRequests[1]!.user_prompt;
    assert.ok(stage2FullPrompt.includes('removed.js'));
    assert.ok(stage2FullPrompt.includes('+++ /dev/null'));
    assert.ok(stage2FullPrompt.includes('EDITED_AT_LINE_126'));
    assert.deepEqual(resFull.deletedFiles, ['removed.js']);
    assert.equal(resFull.diffTruncated, false);

    // 2. Tight maxDiffChars sets diff_truncated: true and prevents auto_promote via runVerification
    const projectDir = path.join(root, 'project');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await initProject(projectDir, { hostDir });

    const providerTiny = new MockCriticProvider({
      defaultModel: 'claude-sonnet-5.5',
      family: 'anthropic',
      costPerCallUsd: 0.01,
      responses: {
        task_first_checklist: JSON.stringify([{ id: 'c1', requirement: 'Check logic', weight: 1 }]),
        diff_analysis: '[]',
      },
    });

    const tinyRes = await runTaskFirstCritic({
      goal: 'Truncated diff test',
      contracts: [],
      baseDir,
      stageDir,
      changedPaths: ['removed.js', 'logic.js'],
      provider: providerTiny,
      maxDiffChars: 120,
    });
    assert.equal(tinyRes.diffTruncated, true);

    // Verify router blocks auto_promote whenever critic.diff_truncated === true
    const { routeVerification } = await import('../../dist/pipeline/router.js');
    const routed = routeVerification({
      tier: 'standard',
      tamperRadar: { status: 'clean', diff_line_coverage_pct: 100, hits: [] },
      probes: [],
      critic: {
        enabled: true,
        mode: 'task_first_then_diff',
        models: ['claude-sonnet-5.5'],
        diversity: 'cross_family',
        cost_usd: 0.02,
        budget_cap_usd: 0.15,
        findings: [],
        completion_status: 'complete',
        stage1_completed: true,
        stage2_completed: true,
        llm_calls_made: 2,
        diff_truncated: true,
      },
      changedPaths: ['removed.js', 'logic.js'],
      lowRiskAutoAllowlist: [],
    });
    assert.notEqual(routed.routing, 'auto_promote');
    assert.equal(routed.routing, 'human_required');
  });

  it('#11 (P1): sequential AND concurrent writes of ev-aa000001 and ev-aa000002 (same shard aa, same probe name, different outputs) remain 100% valid', async () => {
    const root = await makeTempDir('tobi-audit-11-');
    const seqProj = path.join(root, 'seq-proj');
    const concProj = path.join(root, 'conc-proj');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(seqProj, { recursive: true });
    await fs.mkdir(concProj, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    await initProject(seqProj, { hostDir });
    await initProject(concProj, { hostDir });

    // Sequential
    await writeSignedBundle(
      seqProj,
      makeMinimalBundle('ev-aa000001'),
      [{ name: 'probe-output.txt', content: 'OUTPUT_ALPHA_111', target: { kind: 'probe', probeId: 'builtin:node-test' } }],
      { hostDir },
    );
    await writeSignedBundle(
      seqProj,
      makeMinimalBundle('ev-aa000002'),
      [{ name: 'probe-output.txt', content: 'OUTPUT_BETA_222', target: { kind: 'probe', probeId: 'builtin:node-test' } }],
      { hostDir },
    );
    const seqV1 = await verifyStoredBundle(seqProj, 'ev-aa000001', { hostDir });
    const seqV2 = await verifyStoredBundle(seqProj, 'ev-aa000002', { hostDir });
    assert.equal(seqV1.valid, true, seqV1.reason);
    assert.equal(seqV2.valid, true, seqV2.reason);

    // Concurrent
    await Promise.all([
      writeSignedBundle(
        concProj,
        makeMinimalBundle('ev-aa000001'),
        [{ name: 'probe-output.txt', content: 'CONC_ONE', target: { kind: 'probe', probeId: 'builtin:node-test' } }],
        { hostDir },
      ),
      writeSignedBundle(
        concProj,
        makeMinimalBundle('ev-aa000002'),
        [{ name: 'probe-output.txt', content: 'CONC_TWO', target: { kind: 'probe', probeId: 'builtin:node-test' } }],
        { hostDir },
      ),
    ]);
    const concV1 = await verifyStoredBundle(concProj, 'ev-aa000001', { hostDir });
    const concV2 = await verifyStoredBundle(concProj, 'ev-aa000002', { hostDir });
    assert.equal(concV1.valid, true, concV1.reason);
    assert.equal(concV2.valid, true, concV2.reason);
  });

  it('#12 (P1): real npm pack + npm install --omit=dev --offline in isolated temp dir succeeds for BOTH CLI --help and ESM import("tobi-verify")', async () => {
    const root = await makeTempDir('tobi-audit-12-');
    const packDir = path.join(root, 'pack');
    const installDir = path.join(root, 'install');
    await fs.mkdir(packDir, { recursive: true });
    await fs.mkdir(installDir, { recursive: true });

    await execFileAsync(
      'npm',
      ['pack', '--pack-destination', packDir],
      { cwd: REPO_ROOT, timeout: 30_000 },
    );
    const packFiles = await fs.readdir(packDir);
    const tgzName = packFiles.find((f) => f.endsWith('.tgz'));
    assert.ok(tgzName, `Expected a .tgz tarball in ${packDir}`);
    const tgzPath = path.join(packDir, tgzName);

    await fs.writeFile(
      path.join(installDir, 'package.json'),
      JSON.stringify({ name: 'isolated-consumer', version: '1.0.0', type: 'module', private: true }),
    );
    await execFileAsync(
      'npm',
      ['install', '--omit=dev', '--offline', '--no-audit', '--no-fund', tgzPath],
      { cwd: installDir, timeout: 45_000 },
    );

    // Verify CLI --help from isolated install (no parent node_modules)
    const binPath = path.join(installDir, 'node_modules', '.bin', 'tobi-verify');
    const { stdout: helpOut } = await execFileAsync(binPath, ['--help'], {
      cwd: installDir,
      timeout: 15_000,
    });
    assert.match(helpOut, /tobi-verify \(v2\.0\)/);

    // Verify ESM import('tobi-verify') from isolated install
    const { stdout: esmOut } = await execFileAsync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        'import * as tv from "tobi-verify"; console.log(JSON.stringify({ hasRun: typeof tv.runVerification === "function", hasRadar: typeof tv.runTamperRadar === "function" }));',
      ],
      { cwd: installDir, timeout: 15_000 },
    );
    const esmParsed = JSON.parse(esmOut) as { hasRun: boolean; hasRadar: boolean };
    assert.equal(esmParsed.hasRun, true);
    assert.equal(esmParsed.hasRadar, true);
  });

  it('#13 (P1): use_playwright: true runs through CleanroomRunner and returns incomplete/passed=false when Playwright or browser launch fails', async () => {
    const ws = await makeTempDir('tobi-audit-13-');
    await fs.writeFile(path.join(ws, 'index.html'), '<html lang="en"><body><p>Hello</p></body></html>');

    const probe = await probeSandboxDriver();
    const allowUnsandboxed = !probe.available;

    // 1. Real Cleanroom execution when playwright is not installed -> incomplete, passed: false, records sandbox_driver
    const missingPw = await runWebProbe({
      domain: 'web',
      workspace_dir: ws,
      allow_unsandboxed: allowUnsandboxed,
      data: { use_playwright: true },
    });
    assert.equal(missingPw.passed, false);
    assert.equal(missingPw.status, 'incomplete');
    assert.ok(missingPw.status_reason && missingPw.status_reason.length > 0);
    assert.equal(missingPw.metrics.playwright_used, false);
    assert.ok(
      typeof missingPw.metrics.sandbox_driver === 'string' &&
        missingPw.metrics.sandbox_driver.length > 0,
    );

    // 2. Verify CleanroomRunner hook is actually invoked (never host direct Playwright launch)
    let cleanroomCalled = 0;
    const launchFail = await runWebProbe({
      domain: 'web',
      workspace_dir: ws,
      allow_unsandboxed: allowUnsandboxed,
      data: {
        use_playwright: true,
        cleanroom_exec: async (execOpts) => {
          cleanroomCalled += 1;
          assert.equal(execOpts.workspaceDir, ws);
          return {
            driver: probe.available ? probe.preferredDriver : 'unsandboxed-dev',
            exit_code: 1,
            duration_ms: 5,
            stdout:
              '__TOBI_PLAYWRIGHT_RESULT__:{"ok":false,"kind":"playwright_launch_failed","error":"Browser launch failed"}\n',
            stderr: '',
            log_truncated: false,
            total_output_bytes: 120,
          };
        },
      },
    });
    assert.equal(cleanroomCalled, 1);
    assert.equal(launchFail.passed, false);
    assert.equal(launchFail.status, 'incomplete');
    assert.match(launchFail.status_reason ?? '', /Browser launch failed/);
  });

  it('#14 (P1): workspace with data.csv containing NaN catches PROVEN defect in BOTH CLI probe test and CLI run (matching SDK); empty workspace returns missing_input / passed=false', async () => {
    const root = await makeTempDir('tobi-audit-14-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const emptyWs = path.join(root, 'empty-ws');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });
    await fs.mkdir(emptyWs, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    const env = { TOBI_VERIFY_HOME: hostDir };
    await runCliBin(['init', projectDir, '--json'], env);

    const badCsv = 'account,amount\nCash,100\nAR,NaN\n';
    await fs.writeFile(path.join(baseDir, 'data.csv'), 'account,amount\nCash,100\nAR,50\n');
    await fs.writeFile(path.join(stageDir, 'data.csv'), badCsv);

    // 1. SDK catches PROVEN non_finite_value
    const sdkRes = await runFinancialProbe({
      domain: 'financial',
      workspace_dir: stageDir,
      allow_unsandboxed: true,
    });
    assert.equal(sdkRes.passed, false);
    assert.ok(sdkRes.proven_defects.some((d) => d.check === 'non_finite_value'));

    // 2. CLI `probe test domain:financial` matches SDK
    const probeTestRes = await runCliBin(
      [
        'probe',
        'test',
        'domain:financial',
        '--dir',
        projectDir,
        '--workspace',
        stageDir,
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(probeTestRes.exitCode, 1);
    const probeJson = JSON.parse(probeTestRes.stdout) as {
      passed: boolean;
      proven_defects: Array<{ check: string }>;
    };
    assert.equal(probeJson.passed, false);
    assert.ok(probeJson.proven_defects.some((d) => d.check === 'non_finite_value'));

    // 3. CLI `run --tier fast --probe domain:financial` catches PROVEN defect and fails
    const runRes = await runCliBin(
      [
        'run',
        '--work',
        'wk-audit-14',
        '--tier',
        'fast',
        '--dir',
        projectDir,
        '--base-dir',
        baseDir,
        '--stage-dir',
        stageDir,
        '--probe',
        'domain:financial',
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(runRes.exitCode, 1);
    const runJson = JSON.parse(runRes.stdout) as { bundle: EvidenceBundle };
    assert.equal(runJson.bundle.verdict, 'failed');
    assert.ok(
      runJson.bundle.probes.some((p) => p.id === 'domain:financial' && p.exit_code !== 0),
    );

    // 4. Empty workspace with 0 datasets -> missing_input, passed: false, non-zero CLI exit
    const sdkEmpty = await runFinancialProbe({
      domain: 'financial',
      workspace_dir: emptyWs,
      allow_unsandboxed: true,
    });
    assert.equal(sdkEmpty.passed, false);
    assert.equal(sdkEmpty.status, 'missing_input');

    const cliEmpty = await runCliBin(
      [
        'probe',
        'test',
        'domain:financial',
        '--dir',
        projectDir,
        '--workspace',
        emptyWs,
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(cliEmpty.exitCode, 1);
    const emptyJson = JSON.parse(cliEmpty.stdout) as { passed: boolean; status: string };
    assert.equal(emptyJson.passed, false);
    assert.equal(emptyJson.status, 'missing_input');
  });

  it('#15 (P1): financial probe with syntax-error Python check script returns harness_error / ADVISORY (never PROVEN assertion_failure)', async () => {
    const ws = await makeTempDir('tobi-audit-15-');
    await fs.writeFile(path.join(ws, 'data.csv'), 'account,amount\nCash,100\n');

    const probe = await probeSandboxDriver();
    const res = await runFinancialProbe({
      domain: 'financial',
      workspace_dir: ws,
      allow_unsandboxed: !probe.available,
      data: {
        python_script: 'def broken(:\n    pass\n',
      },
    });

    assert.equal(res.passed, false);
    assert.equal(res.status, 'harness_error');
    assert.equal(res.proven_defects.length, 0);
    assert.ok(
      res.advisory_notes.some((n) => n.check === 'harness_error' && n.grade === 'ADVISORY'),
    );
  });
});
