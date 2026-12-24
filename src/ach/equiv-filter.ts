import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import ts from 'typescript';
import { detectLanguage } from '../tamper/ast-engine.js';
import type { GeneratedMutant } from './mutator.js';

export interface EquivFilterResult {
  equivalent: boolean;
  reason?: string;
}

function serializeTsAst(filePath: string, content: string): string {
  const sf = ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, false);
  const tokens: string[] = [];

  function walk(node: ts.Node): void {
    // Strip parenthesized wrappers that don't alter AST structure when comparing
    if (ts.isParenthesizedExpression(node)) {
      walk(node.expression);
      return;
    }
    const kindName = ts.SyntaxKind[node.kind];
    if (
      ts.isIdentifier(node) ||
      ts.isNumericLiteral(node) ||
      ts.isStringLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node)
    ) {
      tokens.push(`${kindName}:${node.text}`);
    } else {
      tokens.push(kindName);
    }
    ts.forEachChild(node, walk);
  }

  walk(sf);
  return tokens.join('|');
}

function isTsTrivialAlgebraicNoOp(mutant: GeneratedMutant): string | null {
  const orig = mutant.original_snippet.replace(/\s+/g, '');
  const mut = mutant.mutated_snippet.replace(/\s+/g, '');
  if (orig === mut) return 'no-op snippet identical after whitespace strip';

  // e.g. `!(false)` -> `true` vs `!(!x)`
  const ctx = (mutant.nodeContext ?? '').replace(/\s+/g, '');
  if (/\b(?:x|val|n)\s*\+\s*0\b/.test(ctx) && mutant.kind === 'off_by_one') {
    return 'algebraic identity (+/- 0)';
  }
  if (/\b(\w+)\s*(?:&&|\|\|)\s*\1\b/.test(ctx) && mutant.kind === 'boolean_negation') {
    return 'idempotent boolean expression (a && a / a || a)';
  }
  return null;
}

function resolvePyBinary(): string {
  for (const c of [
    '/Library/Frameworks/Python.framework/Versions/Current/bin/python3',
    '/opt/homebrew/bin/python3',
    '/usr/local/bin/python3',
    '/usr/bin/python3',
  ]) {
    if (existsSync(c)) return c;
  }
  return 'python3';
}

async function dumpPythonAst(content: string): Promise<string | null> {
  try {
    return await new Promise<string>((resolve, reject) => {
      const child = execFile(
        resolvePyBinary(),
        ['-c', 'import ast, sys; print(ast.dump(ast.parse(sys.stdin.read()), include_attributes=False))'],
        { timeout: 10_000 },
        (err, stdout) => {
          if (err) reject(err);
          else resolve(stdout.trim());
        },
      );
      child.stdin?.end(content);
    });
  } catch {
    return null;
  }
}

/**
 * Determine whether a mutant is AST-equivalent, comment/whitespace-only, or dead-code
 * before executing it inside the Cleanroom.
 */
export async function checkEquivalentMutant(mutant: GeneratedMutant): Promise<EquivFilterResult> {
  if (mutant.isDeadCode) {
    return { equivalent: true, reason: 'Dead-code mutation after unconditional return/throw/break/continue' };
  }

  const algebraNoOp = isTsTrivialAlgebraicNoOp(mutant);
  if (algebraNoOp) {
    return { equivalent: true, reason: algebraNoOp };
  }

  const lang = detectLanguage(mutant.file);
  if (lang === 'typescript' || lang === 'javascript') {
    const origAst = serializeTsAst(mutant.file, mutant.originalContent);
    const mutAst = serializeTsAst(mutant.file, mutant.mutatedContent);
    if (origAst === mutAst) {
      return {
        equivalent: true,
        reason: 'Normalized TypeScript AST identical after comment/whitespace/paren stripping',
      };
    }
    // Check if mutated code fails to parse cleanly
    const mutSf = ts.createSourceFile(mutant.file, mutant.mutatedContent, ts.ScriptTarget.Latest, true);
    const diagnostics = (mutSf as ts.SourceFile & { parseDiagnostics?: unknown[] }).parseDiagnostics;
    if (diagnostics && diagnostics.length > 0) {
      return {
        equivalent: true,
        reason: 'Invalid/unparseable mutant syntax filtered prior to execution',
      };
    }
  } else if (lang === 'python') {
    const origDump = await dumpPythonAst(mutant.originalContent);
    const mutDump = await dumpPythonAst(mutant.mutatedContent);
    if (origDump && mutDump && origDump === mutDump) {
      return {
        equivalent: true,
        reason: 'Normalized Python ast.dump identical after comment/whitespace stripping',
      };
    }
    if (origDump && !mutDump) {
      return {
        equivalent: true,
        reason: 'Unparseable Python mutant filtered prior to execution',
      };
    }
  }

  return { equivalent: false };
}

/**
 * Filter a batch of mutants, marking equivalent/dead-code mutants as `EQUIVALENT_FILTERED`.
 */
export async function filterEquivalentMutants(mutants: GeneratedMutant[]): Promise<{
  active: GeneratedMutant[];
  filtered: GeneratedMutant[];
}> {
  const active: GeneratedMutant[] = [];
  const filtered: GeneratedMutant[] = [];

  for (const m of mutants) {
    const res = await checkEquivalentMutant(m);
    if (res.equivalent) {
      filtered.push({
        ...m,
        status: 'EQUIVALENT_FILTERED',
        suppression_reason: res.reason,
      });
    } else {
      active.push(m);
    }
  }

  return { active, filtered };
}
