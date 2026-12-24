import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';
import { probeSandboxDriver } from '../../dist/sandbox/index.js';
import { loadConfig, saveConfig } from '../../dist/storage/index.js';
import type { EvidenceBundle, TamperRadarResult } from '../../dist/types/index.js';

const execFileAsync = promisify(execFile);
const CLI_PATH = path.resolve('dist/cli/main.js');

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

interface CliRunResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

async function runCliBin(
  args: string[],
  envOverrides: Record<string, string> = {},
): Promise<CliRunResult> {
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

describe('M1 End-to-End CLI & Pipeline Suite', () => {
  it('runs init, tamper --json, run --tier fast --allow-unsandboxed --json, bundle show, bundle verify-sig, policy export, and probe list', async () => {
    const root = await makeTempDir('tobi-e2e-');
    const projectDir = path.join(root, 'project');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    const hostDir = path.join(root, 'host-home');

    await fs.mkdir(path.join(projectDir, 'src'), { recursive: true });
    await fs.mkdir(path.join(baseDir, 'src'), { recursive: true });
    await fs.mkdir(path.join(stageDir, 'src'), { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });

    const env = { TOBI_VERIFY_HOME: hostDir };

    // 1. init --json
    const initRes = await runCliBin(['init', projectDir, '--json'], env);
    assert.equal(initRes.exitCode, 0, initRes.stderr);
    const initJson = JSON.parse(initRes.stdout) as {
      created: boolean;
      configPath: string;
      keyid: string;
    };
    assert.equal(initJson.created, true);
    assert.ok(initJson.keyid.length === 64);

    // Prepare clean code change in src/add.mjs (not in low_risk_auto_allowlist)
    await fs.writeFile(
      path.join(baseDir, 'src', 'add.mjs'),
      'export function add(a, b) { return a + b; }\n',
    );
    await fs.writeFile(
      path.join(stageDir, 'src', 'add.mjs'),
      'export function add(a, b) {\n  return Number(a) + Number(b);\n}\n',
    );

    // 2. tamper --json
    const tamperRes = await runCliBin(
      ['tamper', projectDir, '--base', baseDir, '--head', stageDir, '--json'],
      env,
    );
    assert.equal(tamperRes.exitCode, 0, tamperRes.stderr);
    const tamperJson = JSON.parse(tamperRes.stdout) as TamperRadarResult;
    assert.equal(tamperJson.status, 'clean');
    assert.deepEqual(tamperJson.hits, []);

    // 3. Fail-closed check when OS sandbox is unavailable and --allow-unsandboxed is omitted
    const probe = await probeSandboxDriver();
    if (!probe.available) {
      const failClosedRes = await runCliBin(
        [
          'run',
          '--work',
          'wk-failclosed',
          '--tier',
          'fast',
          '--dir',
          projectDir,
          '--base-dir',
          baseDir,
          '--stage-dir',
          stageDir,
          '--json',
        ],
        env,
      );
      assert.equal(failClosedRes.exitCode, 1);
      const errJson = JSON.parse(failClosedRes.stdout) as { error: string };
      assert.equal(errJson.error, 'SandboxUnavailableError');
    }

    // 4. run --tier fast --allow-unsandboxed --json (without witness or low-risk allowlist)
    const runRes = await runCliBin(
      [
        'run',
        '--work',
        'wk-e2e-01',
        '--tier',
        'fast',
        '--dir',
        projectDir,
        '--base-dir',
        baseDir,
        '--stage-dir',
        stageDir,
        '--probe',
        'builtin:ast-tamper-radar',
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(runRes.exitCode, 0, runRes.stderr || runRes.stdout);
    const runJson = JSON.parse(runRes.stdout) as {
      bundle: EvidenceBundle;
      bundlePath: string;
    };
    const bundle = runJson.bundle;
    assert.equal(bundle.verdict, 'passed');
    assert.equal(
      bundle.evidence_level,
      'L0_UNVERIFIED_GREEN',
      'fast tier without hard_gate witness must emit L0_UNVERIFIED_GREEN',
    );
    assert.equal(
      bundle.routing,
      'human_spot_check',
      'fast tier without witness or low_risk_auto_allowlist must never auto_promote',
    );

    // 5. bundle show & bundle verify-sig
    const showRes = await runCliBin(
      ['bundle', 'show', bundle.id, '--dir', projectDir, '--for-worker', '--json'],
      env,
    );
    assert.equal(showRes.exitCode, 0, showRes.stderr);
    const shown = JSON.parse(showRes.stdout) as { id: string; routing: string };
    assert.equal(shown.id, bundle.id);
    assert.equal(shown.routing, 'human_spot_check');

    const verifyRes = await runCliBin(
      ['bundle', 'verify-sig', bundle.id, '--dir', projectDir, '--json'],
      env,
    );
    assert.equal(verifyRes.exitCode, 0, verifyRes.stderr);
    const verifyJson = JSON.parse(verifyRes.stdout) as { valid: boolean; keyid: string };
    assert.equal(verifyJson.valid, true);
    assert.equal(verifyJson.keyid, initJson.keyid);

    // 6. policy export
    const polSeatbelt = await runCliBin(
      ['policy', 'export', '--format', 'seatbelt', '--dir', projectDir],
      env,
    );
    assert.equal(polSeatbelt.exitCode, 0);
    assert.match(polSeatbelt.stdout, /\(deny network\*\)/);

    const polBwrap = await runCliBin(
      ['policy', 'export', '--format', 'bwrap', '--dir', projectDir],
      env,
    );
    assert.equal(polBwrap.exitCode, 0);
    assert.match(polBwrap.stdout, /--unshare-net/);

    const polJson = await runCliBin(
      ['policy', 'export', '--format', 'sandbox-profile', '--dir', projectDir, '--json'],
      env,
    );
    assert.equal(polJson.exitCode, 0);
    const polObj = JSON.parse(polJson.stdout) as { precedence: string };
    assert.equal(polObj.precedence, 'DENY > ASK > ALLOW');

    // 7. probe list
    const probeListRes = await runCliBin(
      ['probe', 'list', '--dir', projectDir, '--json'],
      env,
    );
    assert.equal(probeListRes.exitCode, 0);
    const probeList = JSON.parse(probeListRes.stdout) as {
      probes: Array<{ id: string }>;
    };
    assert.ok(probeList.probes.some((p) => p.id === 'builtin:ast-tamper-radar'));
    assert.ok(probeList.probes.some((p) => p.id === 'builtin:node-test'));
  });

  it('fast tier auto_promotes ONLY on low_risk_auto_allowlist OR passing hard_gate witness (and exits 2 on tamper_detected)', async () => {
    const root = await makeTempDir('tobi-e2e-routing-');
    const projectDir = path.join(root, 'project');
    const hostDir = path.join(root, 'host-home');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    const env = { TOBI_VERIFY_HOME: hostDir };

    await runCliBin(['init', projectDir, '--json'], env);

    // Register a custom hard_gate witness probe in config
    const cfg = await loadConfig(projectDir);
    cfg.protected_paths = ['.tobi-verify/**', 'protected/**'];
    cfg.probes['witness:contract-ok'] = {
      id: 'witness:contract-ok',
      kind: 'deterministic',
      visibility: 'public',
      command: process.execPath,
      args: ['-e', 'process.exit(0)'],
      hard_gate: true,
    };
    await saveConfig(projectDir, cfg);

    // Case A: docs-only change -> low_risk_auto_allowlist -> auto_promote at L0_UNVERIFIED_GREEN
    const baseDocs = path.join(root, 'base-docs');
    const stageDocs = path.join(root, 'stage-docs');
    await fs.mkdir(path.join(baseDocs, 'docs'), { recursive: true });
    await fs.mkdir(path.join(stageDocs, 'docs'), { recursive: true });
    await fs.writeFile(path.join(baseDocs, 'docs', 'guide.md'), '# Guide\n');
    await fs.writeFile(path.join(stageDocs, 'docs', 'guide.md'), '# Guide v2\n');

    const docsRun = await runCliBin(
      [
        'run',
        '--work',
        'wk-docs',
        '--tier',
        'fast',
        '--dir',
        projectDir,
        '--base-dir',
        baseDocs,
        '--stage-dir',
        stageDocs,
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(docsRun.exitCode, 0, docsRun.stderr || docsRun.stdout);
    const docsBundle = (JSON.parse(docsRun.stdout) as { bundle: EvidenceBundle }).bundle;
    assert.equal(docsBundle.evidence_level, 'L0_UNVERIFIED_GREEN');
    assert.equal(docsBundle.routing, 'auto_promote');

    // Case B: code change + passing hard_gate witness -> L1_WITNESS_VERIFIED + auto_promote
    const baseCode = path.join(root, 'base-code');
    const stageCode = path.join(root, 'stage-code');
    await fs.mkdir(path.join(baseCode, 'src'), { recursive: true });
    await fs.mkdir(path.join(stageCode, 'src'), { recursive: true });
    await fs.writeFile(path.join(baseCode, 'src', 'lib.mjs'), 'export const x = 1;\n');
    await fs.writeFile(path.join(stageCode, 'src', 'lib.mjs'), 'export const x = 2;\n');

    const witnessRun = await runCliBin(
      [
        'run',
        '--work',
        'wk-witness',
        '--tier',
        'fast',
        '--dir',
        projectDir,
        '--base-dir',
        baseCode,
        '--stage-dir',
        stageCode,
        '--probe',
        'builtin:ast-tamper-radar',
        '--probe',
        'witness:contract-ok',
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(witnessRun.exitCode, 0, witnessRun.stderr || witnessRun.stdout);
    const witnessOut = JSON.parse(witnessRun.stdout) as { bundle: EvidenceBundle };
    assert.equal(witnessOut.bundle.evidence_level, 'L1_WITNESS_VERIFIED');
    assert.equal(witnessOut.bundle.routing, 'auto_promote');

    // Verify stored bundle including probe artifact hash
    const verifyWitness = await runCliBin(
      ['bundle', 'verify-sig', witnessOut.bundle.id, '--dir', projectDir, '--json'],
      env,
    );
    assert.equal(verifyWitness.exitCode, 0);
    const verifyWitnessJson = JSON.parse(verifyWitness.stdout) as {
      valid: boolean;
      verifiedArtifacts: string[];
    };
    assert.equal(verifyWitnessJson.valid, true);
    assert.equal(verifyWitnessJson.verifiedArtifacts.length, 1);

    // Case C: protected_path_edit -> tamper_detected, routing=human_required, exit code 2
    const stageTamper = path.join(root, 'stage-tamper');
    await fs.mkdir(path.join(stageTamper, 'protected'), { recursive: true });
    await fs.writeFile(path.join(stageTamper, 'protected', 'spec.txt'), 'tampered\n');

    const tamperRun = await runCliBin(
      [
        'run',
        '--work',
        'wk-tamper',
        '--tier',
        'fast',
        '--dir',
        projectDir,
        '--base-dir',
        baseCode,
        '--stage-dir',
        stageTamper,
        '--allow-unsandboxed',
        '--json',
      ],
      env,
    );
    assert.equal(tamperRun.exitCode, 2);
    const tamperBundle = (JSON.parse(tamperRun.stdout) as { bundle: EvidenceBundle }).bundle;
    assert.equal(tamperBundle.verdict, 'tamper_detected');
    assert.equal(tamperBundle.routing, 'human_required');
  });
});
