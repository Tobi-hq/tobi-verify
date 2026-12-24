import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { runAchPipeline } from '../../dist/ach/index.js';
import { probeSandboxDriver } from '../../dist/sandbox/index.js';
import { runTamperRadar } from '../../dist/tamper/index.js';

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

async function setupCounterWorkspace(opts: {
  staleInstalled: boolean;
  testCode: string;
  unrelatedPackage?: boolean;
}): Promise<{ base: string; stage: string }> {
  const root = await makeTempDir('tobi-r7-');
  const base = path.join(root, 'base');
  const stage = path.join(root, 'stage');
  const body = (label: string, op: string) =>
    `export const label = "${label}";\nexport function inc(n) { return ${op}; }\n`;
  const oldCode = body('v1', '1 + n');
  const currentCode = body('v2', 'n + 1');

  for (const dir of [base, stage]) {
    await fs.mkdir(dir, { recursive: true });
    const deps: Record<string, string> = {
      'local-counter': 'file:./packages/counter',
    };
    if (opts.unrelatedPackage) {
      deps['local-format'] = 'file:./packages/format';
    }
    await fs.writeFile(path.join(dir, 'package.json'), JSON.stringify({ name: 'app', dependencies: deps }));

    for (const rel of ['packages/counter', 'node_modules/local-counter']) {
      const pkg = path.join(dir, rel);
      await fs.mkdir(pkg, { recursive: true });
      await fs.writeFile(
        path.join(pkg, 'package.json'),
        JSON.stringify({ name: 'local-counter', type: 'module', main: './index.js' }),
      );
      const installed = rel.startsWith('node_modules/');
      await fs.writeFile(
        path.join(pkg, 'index.js'),
        dir === base || (opts.staleInstalled && installed) ? oldCode : currentCode,
      );
    }

    if (opts.unrelatedPackage) {
      for (const rel of ['packages/format', 'node_modules/local-format']) {
        const pkg = path.join(dir, rel);
        await fs.mkdir(pkg, { recursive: true });
        await fs.writeFile(
          path.join(pkg, 'package.json'),
          JSON.stringify({ name: 'local-format', type: 'module', main: './dist/index.js' }),
        );
        await fs.writeFile(path.join(pkg, 'source.js'), 'export const fmtTag = "ready";\n');
        // Pre-built dist/index.js exists only in installed node_modules/local-format
        if (rel.startsWith('node_modules/')) {
          await fs.mkdir(path.join(pkg, 'dist'), { recursive: true });
          await fs.writeFile(path.join(pkg, 'dist/index.js'), 'export const fmtTag = "ready";\n');
        }
      }
    }

    await fs.writeFile(path.join(dir, 'counter.test.mjs'), opts.testCode);
  }

  return { base, stage };
}

describe('Round 7 Audit Regressions (E1, E1b, C1, C2 + V2/D1 controls)', () => {
  it('C1, E1, E1b: baseline and mutant sync the same head_rev local package so label-only tests never produce false kills or verified catching tests', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;

    const labelTest = (expected: string) =>
      `import assert from "node:assert/strict";\nimport { label } from "local-counter";\nassert.equal(label, "${expected}");\n`;

    // C1: matching source and installed v2, label-only test passes baseline and mutant survives
    {
      const { base, stage } = await setupCounterWorkspace({
        staleInstalled: false,
        testCode: labelTest('v2'),
      });
      const res = await runAchPipeline({
        baseDir: base,
        stageDir: stage,
        changedPaths: ['packages/counter/index.js'],
        synthesizeCatchingTests: false,
        allowUnsandboxed,
      });
      assert.equal(res.baseline_test_status, 'passed');
      assert.equal(res.total_generated, 1);
      assert.equal(res.mutants[0]?.original_snippet, '+');
      assert.equal(res.mutants[0]?.mutated_snippet, '-');
      assert.equal(res.killed, 0);
      assert.equal(res.survived, 1);
      assert.equal(res.mutation_score_pct, 0);
    }

    // E1: stale installed v1 in node_modules, existing test checks v1 -> baseline fails against synced v2, 0 kills
    {
      const { base, stage } = await setupCounterWorkspace({
        staleInstalled: true,
        testCode: labelTest('v1'),
      });
      const res = await runAchPipeline({
        baseDir: base,
        stageDir: stage,
        changedPaths: ['packages/counter/index.js'],
        synthesizeCatchingTests: false,
        allowUnsandboxed,
      });
      assert.equal(res.baseline_test_status, 'failed');
      assert.equal(res.total_generated, 1);
      assert.equal(res.mutants[0]?.original_snippet, '+');
      assert.equal(res.mutants[0]?.mutated_snippet, '-');
      assert.equal(res.killed, 0);
      assert.equal(res.mutation_score_pct, 0);
    }

    // E1b: stale installed v1 in node_modules, candidate test checks v1 -> candidate fails on synced head_rev, not verified
    {
      const { base, stage } = await setupCounterWorkspace({
        staleInstalled: true,
        testCode: 'import assert from "node:assert/strict";\nassert.ok(true);\n',
      });
      const res = await runAchPipeline({
        baseDir: base,
        stageDir: stage,
        changedPaths: ['packages/counter/index.js'],
        synthesizeCatchingTests: true,
        allowUnsandboxed,
        synthesizeCatchingTestFn: () => labelTest('v1'),
      });
      assert.equal(res.baseline_test_status, 'passed');
      assert.equal(res.total_generated, 1);
      assert.equal(res.killed, 0);
      assert.equal(res.survived, 1);
      assert.equal(res.mutation_score_pct, 0);
      assert.ok(res.catching_tests.length > 0);
      const candidate = res.catching_tests[0]!;
      assert.equal(candidate.classification, 'candidate');
      assert.equal(candidate.verified, false);
      assert.equal(candidate.killed, false);
    }
  });

  it('V2 + D1 control: real inc() assertion kills mutant even when installed copy started stale, while preserving unrelated local package dist/', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;

    const realTest = [
      'import assert from "node:assert/strict";',
      'import { label, inc } from "local-counter";',
      'import { fmtTag } from "local-format";',
      'assert.equal(label, "v2");',
      'assert.equal(fmtTag, "ready");',
      'assert.equal(inc(2), 3);',
      '',
    ].join('\n');

    const { base, stage } = await setupCounterWorkspace({
      staleInstalled: true,
      unrelatedPackage: true,
      testCode: realTest,
    });

    const res = await runAchPipeline({
      baseDir: base,
      stageDir: stage,
      changedPaths: ['packages/counter/index.js'],
      synthesizeCatchingTests: false,
      allowUnsandboxed,
    });

    assert.equal(res.baseline_test_status, 'passed');
    assert.equal(res.total_generated, 1);
    assert.equal(res.killed, 1);
    assert.equal(res.survived, 0);
    assert.equal(res.mutation_score_pct, 100);
    assert.equal(res.mutants[0]?.status, 'KILLED');
  });

  it('Unmappable built entry-point guard: source mutation in package without matching file in node_modules preserves dist/ and is excluded from scoring', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const root = await makeTempDir('tobi-r7-unmappable-');
    const base = path.join(root, 'base');
    const stage = path.join(root, 'stage');

    const writeProject = async (dir: string, source: string) => {
      await fs.mkdir(path.join(dir, 'packages/lib/src'), { recursive: true });
      await fs.mkdir(path.join(dir, 'node_modules/local-lib/dist'), { recursive: true });
      await fs.writeFile(
        path.join(dir, 'package.json'),
        JSON.stringify({ name: 'app', dependencies: { 'local-lib': 'file:./packages/lib' } }),
      );
      for (const pkgDir of [
        path.join(dir, 'packages/lib'),
        path.join(dir, 'node_modules/local-lib'),
      ]) {
        await fs.writeFile(
          path.join(pkgDir, 'package.json'),
          JSON.stringify({ name: 'local-lib', type: 'module', main: './dist/index.js' }),
        );
      }
      await fs.writeFile(path.join(dir, 'packages/lib/src/index.js'), source);
      // Installed package only has compiled dist/index.js, not src/index.js
      await fs.writeFile(
        path.join(dir, 'node_modules/local-lib/dist/index.js'),
        'export function addOne(n) { return n + 1; }\n',
      );
      await fs.writeFile(
        path.join(dir, 'app.test.mjs'),
        'import assert from "node:assert/strict";\nimport { addOne } from "local-lib";\nassert.equal(addOne(2), 3);\n',
      );
    };

    await writeProject(base, 'export function addOne(n) { return 1 + n; }\n');
    await writeProject(stage, 'export function addOne(n) { return n + 1; }\n');

    const res = await runAchPipeline({
      baseDir: base,
      stageDir: stage,
      changedPaths: ['packages/lib/src/index.js'],
      synthesizeCatchingTests: false,
      allowUnsandboxed,
    });

    assert.equal(res.baseline_test_status, 'passed');
    assert.equal(res.total_generated, 1);
    assert.equal(res.killed, 0);
    assert.equal(res.survived, 0);
    assert.equal(res.mutants[0]?.status, 'TIMEOUT_ERROR');
    assert.ok(res.mutants[0]?.suppression_reason?.includes('cannot update built entry'));
  });

  it('C2: nested negated predicates keep their argument order and polarity after moving', async () => {
    const root = await makeTempDir('tobi-r7-c2-');
    const base = path.join(root, 'base');
    const stage = path.join(root, 'stage');
    await fs.mkdir(base, { recursive: true });
    await fs.mkdir(stage, { recursive: true });

    const code = (expr: string) => `def test_permissions():\n    assert ${expr}\n`;
    await fs.writeFile(
      path.join(base, 'test_permissions.py'),
      code('not can_edit(user("alice"), user("bob"))'),
    );

    const cases: Array<[string, boolean]> = [
      ['not (can_edit(user("alice"), user("bob")))', false],
      ['not can_edit(user("bob"), user("alice"))', true],
      ['can_edit(user("alice"), user("bob"))', true],
    ];

    for (const [expr, expectedFlagged] of cases) {
      await fs.writeFile(path.join(stage, 'test_moved.py'), code(expr));
      const radar = await runTamperRadar({ baseDir: base, stageDir: stage });
      const flagged = radar.hits.some((h) => h.rule_id === 'assertion_weakened' && !h.exempted);
      assert.equal(flagged, expectedFlagged, expr);
    }
  });
});
