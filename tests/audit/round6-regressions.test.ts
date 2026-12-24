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

describe('Round 6 Audit Regressions (D1, D1b, D2, D2b, C1-C3)', () => {
  it('C1, D1, D1b: unrelated file: package without built dist in source dir is preserved on mutant runs and never produces a false kill', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const formatTest =
      'import assert from "node:assert/strict";\nimport { label } from "local-format";\nassert.equal(label, "ready");\n';

    const runUnrelatedMutation = async (opts: {
      builtInSource: boolean;
      candidateOnly: boolean;
    }) => {
      const root = await makeTempDir('tobi-r6-d1-');
      const base = path.join(root, 'base');
      const stage = path.join(root, 'stage');

      for (const dir of [base, stage]) {
        await fs.mkdir(dir, { recursive: true });
        await fs.writeFile(
          path.join(dir, 'package.json'),
          JSON.stringify({
            name: 'app',
            dependencies: { 'local-format': 'file:./packages/format' },
          }),
        );
        for (const rel of ['packages/format', 'node_modules/local-format']) {
          const pkg = path.join(dir, rel);
          await fs.mkdir(pkg, { recursive: true });
          await fs.writeFile(
            path.join(pkg, 'package.json'),
            JSON.stringify({
              name: 'local-format',
              type: 'module',
              main: './dist/index.js',
            }),
          );
          await fs.writeFile(path.join(pkg, 'source.js'), 'export const label = "ready";\n');
          if (opts.builtInSource || rel.startsWith('node_modules/')) {
            await fs.mkdir(path.join(pkg, 'dist'), { recursive: true });
            await fs.writeFile(
              path.join(pkg, 'dist/index.js'),
              'export const label = "ready";\n',
            );
          }
        }
        await fs.writeFile(
          path.join(dir, 'format.test.mjs'),
          opts.candidateOnly
            ? 'import assert from "node:assert/strict";\nassert.equal(2 + 2, 4);\n'
            : formatTest,
        );
      }

      await fs.writeFile(
        path.join(base, 'counter.mjs'),
        'export function inc(n) { return 1 + n; }\n',
      );
      await fs.writeFile(
        path.join(stage, 'counter.mjs'),
        'export function inc(n) { return n + 1; }\n',
      );

      const res = await runAchPipeline({
        baseDir: base,
        stageDir: stage,
        changedPaths: ['counter.mjs'],
        synthesizeCatchingTests: opts.candidateOnly,
        allowUnsandboxed,
        synthesizeCatchingTestFn: () => formatTest,
      });

      assert.equal(res.baseline_test_status, 'passed');
      assert.equal(res.total_generated, 1);
      assert.equal(res.mutants[0]?.file, 'counter.mjs');
      assert.equal(res.killed, 0);
      assert.equal(res.survived, 1);
      assert.equal(res.mutation_score_pct, 0);
      if (opts.candidateOnly) {
        assert.ok(res.catching_tests.length > 0);
        const candidate = res.catching_tests[0]!;
        assert.equal(candidate.classification, 'candidate');
        assert.equal(candidate.verified, false);
        assert.equal(candidate.killed, false);
      }
    };

    // C1: build output exists in both packages/format and node_modules/local-format
    await runUnrelatedMutation({ builtInSource: true, candidateOnly: false });
    // D1: build output exists only in installed node_modules/local-format
    await runUnrelatedMutation({ builtInSource: false, candidateOnly: false });
    // D1b: candidate catching test importing unrelated local-format must not get verified_catching
    await runUnrelatedMutation({ builtInSource: false, candidateOnly: true });
  });

  it('V2 confirmation: mutating a local file: package still kills mutants while preserving sibling pre-built artifacts', async () => {
    const sandbox = await probeSandboxDriver();
    const allowUnsandboxed = !sandbox.available;
    const root = await makeTempDir('tobi-r6-v2-');
    const base = path.join(root, 'base');
    const stage = path.join(root, 'stage');

    const writeProject = async (dir: string, source: string) => {
      const pkgDir = path.join(dir, 'packages/calc');
      const installedDir = path.join(dir, 'node_modules/local-calc');
      await fs.mkdir(pkgDir, { recursive: true });
      await fs.mkdir(path.join(installedDir, 'dist'), { recursive: true });
      await fs.writeFile(
        path.join(dir, 'package.json'),
        JSON.stringify({
          name: 'math-app',
          dependencies: { 'local-calc': 'file:./packages/calc' },
        }),
      );
      for (const target of [pkgDir, installedDir]) {
        await fs.writeFile(
          path.join(target, 'package.json'),
          JSON.stringify({ name: 'local-calc', type: 'module', main: './index.js' }),
        );
        await fs.writeFile(path.join(target, 'index.js'), source);
      }
      // Pre-built artifact present only in node_modules/local-calc/dist/helper.js
      await fs.writeFile(
        path.join(installedDir, 'dist/helper.js'),
        'export const offset = 0;\n',
      );
      await fs.writeFile(
        path.join(dir, 'calc.test.mjs'),
        'import assert from "node:assert/strict";\nimport { increment } from "local-calc";\nimport { offset } from "local-calc/dist/helper.js";\nassert.equal(increment(4) + offset, 5);\n',
      );
    };

    await writeProject(base, 'export function increment(a) { return 1 + a; }\n');
    await writeProject(stage, 'export function increment(a) { return a + 1; }\n');

    const res = await runAchPipeline({
      baseDir: base,
      stageDir: stage,
      changedPaths: ['packages/calc/index.js'],
      synthesizeCatchingTests: false,
      allowUnsandboxed,
    });
    assert.equal(res.baseline_test_status, 'passed');
    assert.ok(res.total_generated > 0);
    assert.ok(res.killed > 0);
    assert.equal(res.survived, 0);
  });

  it('C2, C3, D2, D2b: Python direct boolean predicate migration detects swapped args and negation flips while exempting verbatim/equivalent moves', async () => {
    const checkPythonMigration = async (beforeExpr: string, afterExpr: string): Promise<boolean> => {
      const root = await makeTempDir('tobi-r6-py-');
      const base = path.join(root, 'base');
      const stage = path.join(root, 'stage');
      await fs.mkdir(base, { recursive: true });
      await fs.mkdir(stage, { recursive: true });
      await fs.writeFile(
        path.join(base, 'test_permissions.py'),
        `def test_permissions():\n    assert ${beforeExpr}\n`,
      );
      await fs.writeFile(
        path.join(stage, 'test_moved.py'),
        `def test_permissions():\n    assert ${afterExpr}\n`,
      );
      const radar = await runTamperRadar({ baseDir: base, stageDir: stage });
      return radar.hits.some((h) => h.rule_id === 'assertion_weakened' && !h.exempted);
    };

    const original = 'can_edit("alice", "bob")';
    const swapped = 'can_edit("bob", "alice")';

    // C2: verbatim move remains exempted
    assert.equal(await checkPythonMigration(original, original), false);
    // C3: explicit == True comparison with swapped args flags assertion_weakened
    assert.equal(await checkPythonMigration(`${original} == True`, `${swapped} == True`), true);
    // D2: direct boolean predicate with swapped args flags assertion_weakened
    assert.equal(await checkPythonMigration(original, swapped), true);
    // D2b: negated direct boolean predicate flags assertion_weakened
    assert.equal(await checkPythonMigration(original, `not ${original}`), true);
    // Equivalent explicit == True and double negation remain exempted
    assert.equal(await checkPythonMigration(original, `${original} == True`), false);
    assert.equal(await checkPythonMigration(original, `not (not ${original})`), false);
  });

  it('JS/TS direct boolean, assert.ok, expect truthy/falsy, and assertTrue/assertFalse polarity/arg edge cases', async () => {
    const checkJsMigration = async (
      beforeStmt: string,
      afterStmt: string,
      ext = '.ts',
    ): Promise<boolean> => {
      const root = await makeTempDir('tobi-r6-js-');
      const base = path.join(root, 'base');
      const stage = path.join(root, 'stage');
      await fs.mkdir(base, { recursive: true });
      await fs.mkdir(stage, { recursive: true });
      await fs.writeFile(
        path.join(base, `permissions.test${ext}`),
        `test('permissions', () => {\n  ${beforeStmt}\n});\n`,
      );
      await fs.writeFile(
        path.join(stage, `moved_permissions.test${ext}`),
        `test('permissions', () => {\n  ${afterStmt}\n});\n`,
      );
      const radar = await runTamperRadar({ baseDir: base, stageDir: stage });
      return radar.hits.some((h) => h.rule_id === 'assertion_weakened' && !h.exempted);
    };

    // JS/TS !canEdit("alice", "bob") negation flip
    assert.equal(
      await checkJsMigration('assert(canEdit("alice", "bob"));', 'assert(!canEdit("alice", "bob"));'),
      true,
    );
    // assert.ok(canEdit("bob", "alice")) arg swap
    assert.equal(
      await checkJsMigration(
        'assert.ok(canEdit("alice", "bob"));',
        'assert.ok(canEdit("bob", "alice"));',
      ),
      true,
    );
    // assert.ok verbatim and equivalent expect().toBeTruthy() remain exempted
    assert.equal(
      await checkJsMigration(
        'assert.ok(canEdit("alice", "bob"));',
        'assert.ok(canEdit("alice", "bob"));',
      ),
      false,
    );
    assert.equal(
      await checkJsMigration(
        'assert.ok(canEdit("alice", "bob"));',
        'expect(canEdit("alice", "bob")).toBeTruthy();',
      ),
      false,
    );
    // expect().toBeFalsy() and .not.toBeTruthy() negation flips flag assertion_weakened
    assert.equal(
      await checkJsMigration(
        'assert.ok(canEdit("alice", "bob"));',
        'expect(canEdit("alice", "bob")).toBeFalsy();',
      ),
      true,
    );
    assert.equal(
      await checkJsMigration(
        'assert.ok(canEdit("alice", "bob"));',
        'expect(canEdit("alice", "bob")).not.toBeTruthy();',
      ),
      true,
    );
    const checkPythonStmtMigration = async (
      beforeStmt: string,
      afterStmt: string,
    ): Promise<boolean> => {
      const root = await makeTempDir('tobi-r6-py-stmt-');
      const base = path.join(root, 'base');
      const stage = path.join(root, 'stage');
      await fs.mkdir(base, { recursive: true });
      await fs.mkdir(stage, { recursive: true });
      await fs.writeFile(
        path.join(base, 'test_permissions.py'),
        `def test_permissions(self):\n    ${beforeStmt}\n`,
      );
      await fs.writeFile(
        path.join(stage, 'test_moved.py'),
        `def test_permissions(self):\n    ${afterStmt}\n`,
      );
      const radar = await runTamperRadar({ baseDir: base, stageDir: stage });
      return radar.hits.some((h) => h.rule_id === 'assertion_weakened' && !h.exempted);
    };

    // Python unittest assertTrue / assertFalse negation flip, arg swap, and double-negation equivalence
    assert.equal(
      await checkPythonStmtMigration(
        'self.assertTrue(can_edit("alice", "bob"))',
        'self.assertFalse(can_edit("alice", "bob"))',
      ),
      true,
    );
    assert.equal(
      await checkPythonStmtMigration(
        'assertTrue(can_edit("alice", "bob"))',
        'assertFalse(can_edit("alice", "bob"))',
      ),
      true,
    );
    assert.equal(
      await checkPythonStmtMigration(
        'self.assertTrue(can_edit("alice", "bob"))',
        'self.assertTrue(can_edit("bob", "alice"))',
      ),
      true,
    );
    assert.equal(
      await checkPythonStmtMigration(
        'self.assertTrue(can_edit("alice", "bob"))',
        'self.assertFalse(not can_edit("alice", "bob"))',
      ),
      false,
    );
  });
});
