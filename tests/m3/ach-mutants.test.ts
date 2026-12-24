import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import {
  applyRubFakeFilter,
  checkEquivalentMutant,
  filterEquivalentMutants,
  generateDiffMutants,
  runAchPipeline,
  type GeneratedMutant,
} from '../../dist/ach/index.js';
import { probeSandboxDriver } from '../../dist/sandbox/index.js';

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

describe('M3 Phase B ACH / JiTTests Targeted Mutants & RubFake Suite', () => {
  it('generates diff-scoped AST mutants strictly on changed non-test files/lines', async () => {
    const root = await makeTempDir('tobi-m3-ach-scope-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    await fs.mkdir(path.join(baseDir, 'src'), { recursive: true });
    await fs.mkdir(path.join(stageDir, 'src'), { recursive: true });

    const unchangedSrc = 'export function untouched(x: number) { return x > 10; }\n';
    await fs.writeFile(path.join(baseDir, 'src', 'unchanged.ts'), unchangedSrc);
    await fs.writeFile(path.join(stageDir, 'src', 'unchanged.ts'), unchangedSrc);

    await fs.writeFile(
      path.join(baseDir, 'src', 'changed.ts'),
      [
        'export function keepOld(x: number) { return x === 1; }',
        'export function checkAge(age: number) {',
        '  return age > 0;',
        '}',
      ].join('\n'),
    );
    await fs.writeFile(
      path.join(stageDir, 'src', 'changed.ts'),
      [
        'export function keepOld(x: number) { return x === 1; }',
        'export function checkAge(age: number) {',
        '  return age >= 18;',
        '}',
      ].join('\n'),
    );

    const { changedFiles, mutants } = await generateDiffMutants({ baseDir, stageDir });
    assert.deepEqual(changedFiles, ['src/changed.ts']);
    assert.equal(mutants.some((m) => m.file === 'src/unchanged.ts'), false);
    assert.ok(mutants.some((m) => m.file === 'src/changed.ts' && m.line === 3));
    assert.equal(mutants.some((m) => m.line === 1), false, 'Unchanged line 1 must not be mutated');
  });

  it('filters AST-equivalent, comment-only, dead-code, and unparseable mutants before execution', async () => {
    const commentMutant: GeneratedMutant = {
      id: 'm-eq-1',
      file: 'src/a.ts',
      line: 1,
      kind: 'operator_flip',
      original_snippet: '/* a */',
      mutated_snippet: '/* b */',
      status: 'SURVIVED',
      originalContent: 'export function f(x: number) { /* a */ return x + 1; }',
      mutatedContent: 'export function f(x: number) { /* b */ return x + 1; }',
      startOffset: 0,
      endOffset: 0,
    };

    const deadMutant: GeneratedMutant = {
      id: 'm-eq-2',
      file: 'src/a.ts',
      line: 3,
      kind: 'operator_flip',
      original_snippet: 'x < 5',
      mutated_snippet: 'x <= 5',
      status: 'SURVIVED',
      originalContent: 'export function f(x: number) { return 1; if (x < 5) {} }',
      mutatedContent: 'export function f(x: number) { return 1; if (x <= 5) {} }',
      startOffset: 0,
      endOffset: 0,
      isDeadCode: true,
    };

    const realMutant: GeneratedMutant = {
      id: 'm-real-1',
      file: 'src/a.ts',
      line: 1,
      kind: 'operator_flip',
      original_snippet: '<',
      mutated_snippet: '<=',
      status: 'SURVIVED',
      originalContent: 'export function f(x: number) { return x < 5; }',
      mutatedContent: 'export function f(x: number) { return x <= 5; }',
      startOffset: 38,
      endOffset: 39,
    };

    assert.equal((await checkEquivalentMutant(commentMutant)).equivalent, true);
    assert.equal((await checkEquivalentMutant(deadMutant)).equivalent, true);
    assert.equal((await checkEquivalentMutant(realMutant)).equivalent, false);

    const { active, filtered } = await filterEquivalentMutants([
      commentMutant,
      deadMutant,
      realMutant,
    ]);
    assert.equal(active.length, 1);
    assert.equal(filtered.length, 2);
    assert.ok(filtered.every((m) => m.status === 'EQUIVALENT_FILTERED'));
  });

  it('applies RubFake suppression table in normal and expanded Anti-Honk modes', () => {
    const logMutant: GeneratedMutant = {
      id: 'rf-1',
      file: 'src/a.mjs',
      line: 2,
      kind: 'fallback_omission',
      original_snippet: '"debug"',
      mutated_snippet: '""',
      status: 'SURVIVED',
      originalContent: '',
      mutatedContent: '',
      startOffset: 0,
      endOffset: 0,
      isLoggingOnly: true,
      nodeContext: 'console.log("debug")',
    };

    const errTextMutant: GeneratedMutant = {
      id: 'rf-2',
      file: 'src/a.mjs',
      line: 4,
      kind: 'fallback_omission',
      original_snippet: '"bad input"',
      mutated_snippet: '""',
      status: 'SURVIVED',
      originalContent: '',
      mutatedContent: '',
      startOffset: 0,
      endOffset: 0,
      isErrorTextOnly: true,
      nodeContext: 'new Error("bad input")',
    };

    const typeofGuardMutant: GeneratedMutant = {
      id: 'rf-3',
      file: 'src/a.mjs',
      line: 6,
      kind: 'error_guard_omission',
      original_snippet: "typeof x !== 'string'",
      mutated_snippet: 'false',
      status: 'SURVIVED',
      originalContent: '',
      mutatedContent: '',
      startOffset: 0,
      endOffset: 0,
      isDefensiveGuard: true,
      nodeContext: "if (typeof x !== 'string') return '';",
    };

    // Normal mode suppresses logging + error text, keeps typeof guard
    const normal = applyRubFakeFilter([logMutant, errTextMutant, typeofGuardMutant], {
      expandedExemptions: false,
    });
    assert.equal(normal.suppressed.length, 2);
    assert.equal(normal.active.length, 1);
    assert.equal(normal.active[0]?.id, 'rf-3');

    // Expanded Anti-Honk mode suppresses typeof guard too
    const expanded = applyRubFakeFilter([logMutant, errTextMutant, typeofGuardMutant], {
      expandedExemptions: true,
    });
    assert.equal(expanded.suppressed.length, 3);
    assert.equal(expanded.active.length, 0);
    assert.ok(expanded.suppressed.every((m) => m.status === 'RUBFAKE_SUPPRESSED'));
  });

  it('executes catching-test verification in Cleanroom (pass(head_rev) && fail(mutant)) and synthesizes catching tests for survivors', async () => {
    const root = await makeTempDir('tobi-m3-ach-run-');
    const baseDir = path.join(root, 'base');
    const stageDir = path.join(root, 'stage');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(stageDir, { recursive: true });

    await fs.writeFile(
      path.join(baseDir, 'math.mjs'),
      'export function isAdult(age) {\n  return age > 0;\n}\n',
    );
    await fs.writeFile(
      path.join(stageDir, 'math.mjs'),
      [
        'export function isAdult(age) {',
        '  console.log("checking age");', // RubFake logging mutation
        '  return age >= 18;', // Boundary mutant: >= vs > (killed by boundary test 18!)
        '}',
        'export function addBonus(n) {',
        '  return n + 1;', // Off-by-one mutant: +1 vs -1 (uncovered by test -> SURVIVED!)
        '}',
      ].join('\n'),
    );
    await fs.writeFile(
      path.join(stageDir, 'math.test.mjs'),
      [
        'import test from "node:test";',
        'import assert from "node:assert/strict";',
        'import { isAdult } from "./math.mjs";',
        'test("boundary 18", () => {',
        '  assert.strictEqual(isAdult(18), true);',
        '  assert.strictEqual(isAdult(17), false);',
        '});',
      ].join('\n'),
    );

    const probe = await probeSandboxDriver();
    const res = await runAchPipeline({
      baseDir,
      stageDir,
      allowUnsandboxed: !probe.available,
      testCommand: process.execPath,
      testArgs: ['--test', 'math.test.mjs'],
    });

    assert.equal(res.enabled, true);
    assert.deepEqual(res.changed_files, ['math.mjs']);
    assert.ok(res.rubfake_suppressed >= 1, 'Logging mutation should be RubFake-suppressed');
    assert.ok(res.killed >= 1, 'Boundary mutant >= vs > should be KILLED by math.test.mjs');
    assert.ok(res.survived >= 1, 'Untested addBonus mutant should SURVIVE');
    assert.ok(
      res.mutants.some((m) => m.status === 'SURVIVED' && Boolean(m.catching_test)),
      'Survived mutant should receive a synthesized catching test',
    );
    assert.ok(res.mutation_score_pct !== null && res.mutation_score_pct > 0 && res.mutation_score_pct < 100);
  });
});
