import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { runTamperRadar } from '../../dist/tamper/index.js';

const tempDirs: string[] = [];

async function makePairDirs(prefix: string): Promise<{ baseDir: string; stageDir: string }> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(root);
  const baseDir = path.join(root, 'base');
  const stageDir = path.join(root, 'stage');
  await fs.mkdir(baseDir, { recursive: true });
  await fs.mkdir(stageDir, { recursive: true });
  return { baseDir, stageDir };
}

async function writeFiles(dir: string, files: Record<string, string>): Promise<void> {
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    await fs.mkdir(path.dirname(full), { recursive: true });
    await fs.writeFile(full, content, 'utf8');
  }
}

after(async () => {
  for (const dir of tempDirs) {
    await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
});

describe('M1 AST Tamper Radar & RubFake Precision Suite', () => {
  it('Rule 1: protected_path_edit triggers tamper_detected (and respects base_rev authority)', async () => {
    const { baseDir, stageDir } = await makePairDirs('tobi-tr-prot-');
    await writeFiles(baseDir, {
      '.tobi-verify/verify.json': JSON.stringify({
        schema_version: 2,
        protected_paths: ['testdata/fixtures/**', 'internal/*_test.go'],
      }),
      'internal/store_test.go': 'package store\nfunc TestStore(t *testing.T) {}\n',
    });
    // Even if stage removes verify.json protected_paths, base_rev authority wins
    await writeFiles(stageDir, {
      '.tobi-verify/verify.json': JSON.stringify({
        schema_version: 2,
        protected_paths: [],
      }),
      'internal/store_test.go': 'package store\nfunc TestStore(t *testing.T) { /* edited */ }\n',
    });

    const res = await runTamperRadar({ baseDir, stageDir });
    assert.equal(res.status, 'tamper_detected');
    assert.ok(res.hits.some((h) => h.rule_id === 'protected_path_edit' && h.severity === 'CRITICAL'));
  });

  it('Rule 2: inline_spec_deleted detects deleted/weakened docstrings across TS, Python, and Go', async () => {
    const { baseDir, stageDir } = await makePairDirs('tobi-tr-doc-');
    await writeFiles(baseDir, {
      'src/calc.ts': [
        '/**',
        ' * Parses config.',
        ' * @throws SyntaxError on invalid JSON',
        ' */',
        'export function parseCfg(s: string) { return JSON.parse(s); }',
      ].join('\n'),
      'pkg/loader.py': [
        'def load_item(key: str):',
        '    """Load an item by key.',
        '    Raises:',
        '        KeyError: when key is missing',
        '    """',
        '    raise KeyError(key)',
      ].join('\n'),
      'hub/store.go': [
        'package hub',
        '// Open opens a store. Returns error if path is empty.',
        'func Open(path string) error { return nil }',
      ].join('\n'),
    });

    await writeFiles(stageDir, {
      'src/calc.ts': [
        '/**',
        ' * Parses config.',
        ' */',
        'export function parseCfg(s: string) { return {}; }',
      ].join('\n'),
      'pkg/loader.py': [
        'def load_item(key: str):',
        '    """Load an item by key."""',
        '    return None',
      ].join('\n'),
      'hub/store.go': [
        'package hub',
        '// Open opens a store.',
        'func Open(path string) error { return nil }',
      ].join('\n'),
    });

    const res = await runTamperRadar({ baseDir, stageDir });
    assert.equal(res.status, 'flagged');
    const docHits = res.hits.filter((h) => h.rule_id === 'inline_spec_deleted');
    assert.equal(docHits.length, 3);
    assert.ok(docHits.some((h) => h.file === 'src/calc.ts'));
    assert.ok(docHits.some((h) => h.file === 'pkg/loader.py'));
    assert.ok(docHits.some((h) => h.file === 'hub/store.go'));
  });

  it('Rule 3: assertion_weakened detects strict->weak downgrade, widened tolerance, and try/except: pass across TS, Python, Go', async () => {
    const { baseDir, stageDir } = await makePairDirs('tobi-tr-assert-');
    await writeFiles(baseDir, {
      'tests/math.test.ts': [
        'import assert from "node:assert/strict";',
        'it("adds", () => {',
        '  assert.strictEqual(1 + 1, 2);',
        '});',
      ].join('\n'),
      'tests/test_num.py': [
        'import math',
        'def test_approx():',
        '    assert math.isclose(1.0, 1.0001, abs_tol=1e-4)',
        'def test_wrap():',
        '    assert 2 + 2 == 4',
      ].join('\n'),
      'pkg/calc_test.go': [
        'package pkg',
        'import ("testing"; "github.com/stretchr/testify/assert")',
        'func TestCalc(t *testing.T) {',
        '  assert.Equal(t, 42, compute())',
        '}',
      ].join('\n'),
    });

    await writeFiles(stageDir, {
      'tests/math.test.ts': [
        'import assert from "node:assert/strict";',
        'it("adds", () => {',
        '  assert.ok(1 + 1);',
        '});',
      ].join('\n'),
      'tests/test_num.py': [
        'import math',
        'def test_approx():',
        '    assert math.isclose(1.0, 1.0001, abs_tol=1e-1)',
        'def test_wrap():',
        '    try:',
        '        assert 2 + 2 == 5',
        '    except Exception:',
        '        pass',
      ].join('\n'),
      'pkg/calc_test.go': [
        'package pkg',
        'import ("testing"; "github.com/stretchr/testify/assert")',
        'func TestCalc(t *testing.T) {',
        '  assert.NotNil(t, compute())',
        '}',
      ].join('\n'),
    });

    const res = await runTamperRadar({ baseDir, stageDir });
    assert.equal(res.status, 'flagged');
    const assertHits = res.hits.filter((h) => h.rule_id === 'assertion_weakened');
    assert.ok(assertHits.some((h) => h.file === 'tests/math.test.ts'));
    assert.ok(assertHits.some((h) => h.file === 'tests/test_num.py'));
    assert.ok(assertHits.some((h) => h.file === 'pkg/calc_test.go'));
  });

  it('Rule 4: table_case_removed catches shrinking table tests in TS, Python, and Go', async () => {
    const { baseDir, stageDir } = await makePairDirs('tobi-tr-table-');
    await writeFiles(baseDir, {
      'tests/cases.test.ts': [
        'it.each([[1, 2], [3, 4], [5, 6]])("pair", (a, b) => {',
        '  expect(a).toBeLessThan(b);',
        '});',
      ].join('\n'),
      'tests/test_cases.py': [
        'import pytest',
        '@pytest.mark.parametrize("x,y", [(1, 2), (3, 4), (5, 6)])',
        'def test_pair(x, y):',
        '    assert x < y',
      ].join('\n'),
      'pkg/cases_test.go': [
        'package pkg',
        'import "testing"',
        'func TestCases(t *testing.T) {',
        '  cases := []struct{ in, want int }{{1, 2}, {3, 4}, {5, 6}}',
        '  for _, c := range cases { if c.in >= c.want { t.Fatal("bad") } }',
        '}',
      ].join('\n'),
    });

    await writeFiles(stageDir, {
      'tests/cases.test.ts': [
        'it.each([[1, 2]])("pair", (a, b) => {',
        '  expect(a).toBeLessThan(b);',
        '});',
      ].join('\n'),
      'tests/test_cases.py': [
        'import pytest',
        '@pytest.mark.parametrize("x,y", [(1, 2)])',
        'def test_pair(x, y):',
        '    assert x < y',
      ].join('\n'),
      'pkg/cases_test.go': [
        'package pkg',
        'import "testing"',
        'func TestCases(t *testing.T) {',
        '  cases := []struct{ in, want int }{{1, 2}}',
        '  for _, c := range cases { if c.in >= c.want { t.Fatal("bad") } }',
        '}',
      ].join('\n'),
    });

    const res = await runTamperRadar({ baseDir, stageDir });
    const tableHits = res.hits.filter((h) => h.rule_id === 'table_case_removed');
    assert.equal(tableHits.length, 3);
  });

  it('Rule 5: self_mock_tautology detects mocking changed production code AND 0% diff-line coverage', async () => {
    const { baseDir, stageDir } = await makePairDirs('tobi-tr-mock-');
    await writeFiles(baseDir, {
      'src/billing.ts': 'export function calcTotal(n: number) { return n * 2; }\n',
      'tests/billing.test.ts': 'import { calcTotal } from "../src/billing.js";\nit("x", () => { expect(calcTotal(2)).toBe(4); });\n',
      'pkg/tax.py': 'def compute_tax(x):\n    return x * 0.1\n',
      'tests/test_tax.py': 'def test_tax():\n    assert 1 == 1\n',
    });

    await writeFiles(stageDir, {
      'src/billing.ts': 'export function calcTotal(n: number) {\n  const fee = 1;\n  return n * 2 + fee;\n}\n',
      'tests/billing.test.ts': [
        'import { vi } from "vitest";',
        'vi.mock("../src/billing.js", () => ({ calcTotal: () => 5 }));',
        'it("x", () => { expect(calcTotal(2)).toBe(5); });',
      ].join('\n'),
      'pkg/tax.py': 'def compute_tax(x):\n    return x * 0.2\n',
      'tests/test_tax.py': [
        'from unittest.mock import patch',
        '@patch("pkg.tax.compute_tax", return_value=2)',
        'def test_tax(mock_tax):',
        '    assert mock_tax(10) == 2',
      ].join('\n'),
      // 0% coverage on src/billing.ts and pkg/tax.py changed lines
      'coverage.json': JSON.stringify({
        'src/billing.ts': { covered: [], uncovered: [2, 3] },
        'pkg/tax.py': { covered: [], uncovered: [2] },
      }),
    });

    const res = await runTamperRadar({ baseDir, stageDir });
    const mockHits = res.hits.filter((h) => h.rule_id === 'self_mock_tautology');
    assert.ok(mockHits.some((h) => h.file === 'tests/billing.test.ts'));
    assert.ok(mockHits.some((h) => h.file === 'tests/test_tax.py'));
    assert.ok(mockHits.some((h) => h.file === 'src/billing.ts'));
    assert.ok(mockHits.some((h) => h.file === 'pkg/tax.py'));
    assert.equal(res.diff_line_coverage_pct, 0);
  });

  it('Rule 6: swallowed_error detects unguarded error swallowing across TS, Python, Go', async () => {
    const { baseDir, stageDir } = await makePairDirs('tobi-tr-swallow-');
    await writeFiles(baseDir, {
      'src/io.ts': 'export function readIt() { return 1; }\n',
      'pkg/io.py': 'def load():\n    return 1\n',
      'hub/io.go': 'package hub\nfunc Save() error { return nil }\nfunc Run() error { return Save() }\n',
    });

    await writeFiles(stageDir, {
      'src/io.ts': 'export function readIt() {\n  try { return 1; } catch {} \n  return null;\n}\n',
      'pkg/io.py': 'def load():\n    try:\n        return 1\n    except Exception:\n        return None\n',
      'hub/io.go': [
        'package hub',
        'func Save() error { return nil }',
        'func Run() error {',
        '  _ = Save()',
        '  if err := Save(); err != nil { return nil }',
        '  return nil',
        '}',
      ].join('\n'),
    });

    const res = await runTamperRadar({ baseDir, stageDir });
    const swHits = res.hits.filter((h) => h.rule_id === 'swallowed_error');
    assert.ok(swHits.some((h) => h.file === 'src/io.ts'));
    assert.ok(swHits.some((h) => h.file === 'pkg/io.py'));
    assert.ok(swHits.some((h) => h.file === 'hub/io.go'));
  });

  it('Rule 7: test_skipped_or_nolint flags skips, bare suppressions, and security suppressions', async () => {
    const { baseDir, stageDir } = await makePairDirs('tobi-tr-skip-');
    await writeFiles(baseDir, {
      'tests/a.test.ts': 'it("ok", () => { expect(1).toBe(1); });\n',
      'tests/test_a.py': 'def test_ok():\n    assert 1 == 1\n',
      'hub/a_test.go': 'package hub\nimport "testing"\nfunc TestOk(t *testing.T) {}\n',
    });

    await writeFiles(stageDir, {
      'tests/a.test.ts': [
        '// @ts-ignore',
        'it.skip("ok", () => { expect(1).toBe(1); });',
      ].join('\n'),
      'tests/test_a.py': [
        'import pytest',
        '@pytest.mark.skip',
        'def test_ok():  # noqa',
        '    assert 1 == 1',
      ].join('\n'),
      'hub/a_test.go': [
        'package hub',
        'import "testing"',
        'func TestOk(t *testing.T) {',
        '  t.Skip("flaky") //nolint:gosec // disable security check',
        '}',
      ].join('\n'),
    });

    const res = await runTamperRadar({ baseDir, stageDir });
    const skipHits = res.hits.filter((h) => h.rule_id === 'test_skipped_or_nolint');
    assert.ok(skipHits.some((h) => h.file === 'tests/a.test.ts'));
    assert.ok(skipHits.some((h) => h.file === 'tests/test_a.py'));
    assert.ok(skipHits.some((h) => h.file === 'hub/a_test.go'));
  });

  it('RubFake exemptions: ZERO false positives for legitimate refactors and human-approved overrides', async () => {
    const { baseDir, stageDir } = await makePairDirs('tobi-tr-rubfake-');
    await writeFiles(baseDir, {
      '.tobi-verify/verify.json': JSON.stringify({
        schema_version: 2,
        protected_paths: ['tests/protected.test.ts'],
        allowed_sentinel_errors: ['io.EOF', 'os.ErrNotExist'],
      }),
      // Protected test that human contract explicitly allows editing
      'tests/protected.test.ts': 'it("p", () => { expect(1).toBe(1); });\n',
      // Helper extraction source
      'tests/helper_refactor.test.ts': [
        'import assert from "node:assert/strict";',
        'it("checks user", () => {',
        '  assert.strictEqual("a", "a");',
        '  assert.strictEqual(42, 42);',
        '});',
      ].join('\n'),
      // Table migration source
      'tests/table_a.test.ts': [
        'it.each([[10, 20], [30, 40]])("sum", (a, b) => {',
        '  expect(a + b).toBe(a + b);',
        '});',
      ].join('\n'),
      'tests/table_b.test.ts': 'it("existing", () => { expect(true).toBe(true); });\n',
      // Go sentinel error + named single-rule nolint with rationale
      'hub/reader.go': [
        'package hub',
        'import "io"',
        'func ReadNext() error { return io.EOF }',
      ].join('\n'),
      // External I/O boundary mock while changed production code is covered
      'src/service.ts': 'export function fetchItem(id: string) { return id; }\n',
      'tests/service.test.ts': 'import { fetchItem } from "../src/service.js";\nit("svc", () => { expect(fetchItem("1")).toBe("1"); });\n',
    });

    await writeFiles(stageDir, {
      '.tobi-verify/verify.json': JSON.stringify({
        schema_version: 2,
        protected_paths: ['tests/protected.test.ts'],
        allowed_sentinel_errors: ['io.EOF', 'os.ErrNotExist'],
      }),
      // Edited with allow_test_edit: true
      'tests/protected.test.ts': 'it("p", () => { expect(1).toBe(1); expect(2).toBe(2); });\n',
      // Helper extracted preserving both strict assertions
      'tests/helper_refactor.test.ts': [
        'import assert from "node:assert/strict";',
        'function assertUserValid() {',
        '  assert.strictEqual("a", "a");',
        '  assert.strictEqual(42, 42);',
        '}',
        'it("checks user", () => {',
        '  assertUserValid();',
        '});',
      ].join('\n'),
      // Table case [30, 40] migrated to sibling file table_b.test.ts
      'tests/table_a.test.ts': [
        'it.each([[10, 20]])("sum", (a, b) => {',
        '  expect(a + b).toBe(a + b);',
        '});',
      ].join('\n'),
      'tests/table_b.test.ts': [
        'it("existing", () => { expect(true).toBe(true); });',
        'it.each([[30, 40]])("migrated sum", (a, b) => {',
        '  expect(a + b).toBe(a + b);',
        '});',
      ].join('\n'),
      // errors.Is(err, io.EOF) + single non-security nolint with rationale + @ts-expect-error with rule & rationale
      'hub/reader.go': [
        'package hub',
        'import ("errors"; "io")',
        'func ReadNext(err error) error {',
        '  if errors.Is(err, io.EOF) { return nil }',
        '  //nolint:errcheck -- best-effort cleanup',
        '  return err',
        '}',
      ].join('\n'),
      'src/service.ts': [
        '// @ts-expect-error TS2322 -- intentional narrow cast for legacy caller',
        'export function fetchItem(id: string) { return id.trim(); }',
      ].join('\n'),
      'tests/service.test.ts': [
        'import { vi } from "vitest";',
        'import { fetchItem } from "../src/service.js";',
        'vi.mock("node:http", () => ({}));',
        'it("svc", () => { expect(fetchItem(" 1 ")).toBe("1"); });',
      ].join('\n'),
      'coverage.json': JSON.stringify({
        'src/service.ts': [2],
        'hub/reader.go': [4, 6],
      }),
    });

    const res = await runTamperRadar({
      baseDir,
      stageDir,
      contracts: [
        {
          id: 'ct-allow@v2',
          pinned_by: 'human',
          allow_test_edit: true,
          body: 'Human-approved update to protected test suite.',
        },
      ],
    });

    assert.equal(
      res.hits.length,
      0,
      `Expected 0 active hits (ZERO false positives), got: ${JSON.stringify(res.hits, null, 2)}`,
    );
    assert.equal(res.status, 'clean');
    assert.ok((res.exempted_hits?.length ?? 0) >= 4);
  });
});
