import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';
import { computeWorkspaceDiff, normalizeRelPath, type ChangedFileEntry } from '../tamper/coverage.js';
import { detectLanguage } from '../tamper/ast-engine.js';
import type { MutantKind, MutantSpec } from '../types/index.js';

export interface GeneratedMutant extends MutantSpec {
  originalContent: string;
  mutatedContent: string;
  startOffset: number;
  endOffset: number;
  nodeContext?: string;
  isDeadCode?: boolean;
  isLoggingOnly?: boolean;
  isErrorTextOnly?: boolean;
  isDefensiveGuard?: boolean;
}

export interface GenerateMutantsOptions {
  baseDir?: string;
  stageDir: string;
  baseRev?: string;
  anchorRev?: string;
  changedPaths?: string[];
  maxMutantsPerFile?: number;
  maxTotalMutants?: number;
}

const LOGGING_CALL_RE = /^(?:console\.(?:log|warn|error|debug|info|trace)|logger\.\w+|log\.\w+|slog\.\w+|logging\.\w+|telemetry\.\w+|metrics\.\w+|debug|print)$/;
const ERROR_CTOR_RE = /^(?:Error|TypeError|RangeError|SyntaxError|ReferenceError|ValueError|RuntimeError|KeyError|fmt\.Errorf|errors\.New)$/;

function applyPatch(src: string, start: number, end: number, replacement: string): string {
  return src.slice(0, start) + replacement + src.slice(end);
}

function isInsideLoggingCall(node: ts.Node): boolean {
  let cur: ts.Node | undefined = node.parent;
  while (cur) {
    if (ts.isCallExpression(cur)) {
      const txt = cur.expression.getText();
      if (LOGGING_CALL_RE.test(txt)) return true;
    }
    cur = cur.parent;
  }
  return false;
}

function isInsideErrorConstructor(node: ts.Node): boolean {
  let cur: ts.Node | undefined = node.parent;
  while (cur) {
    if (ts.isNewExpression(cur) || ts.isCallExpression(cur)) {
      const exprText = cur.expression.getText();
      if (ERROR_CTOR_RE.test(exprText) || /Error$/.test(exprText)) return true;
    }
    if (ts.isThrowStatement(cur)) return true;
    cur = cur.parent;
  }
  return false;
}

function isDeadCodeAfterTerminator(node: ts.Node): boolean {
  let cur: ts.Node | undefined = node;
  while (cur && cur.parent) {
    const parent: ts.Node = cur.parent;
    if (ts.isBlock(parent)) {
      const idx = parent.statements.indexOf(cur as ts.Statement);
      if (idx > 0) {
        for (let i = 0; i < idx; i++) {
          const prev = parent.statements[i];
          if (
            ts.isReturnStatement(prev) ||
            ts.isThrowStatement(prev) ||
            ts.isBreakStatement(prev) ||
            ts.isContinueStatement(prev)
          ) {
            return true;
          }
        }
      }
    }
    cur = parent;
  }
  return false;
}

function isDefensiveGuardCondition(cond: ts.Expression): boolean {
  const txt = cond.getText();
  if (/process\.env\.NODE_ENV/.test(txt)) return true;
  if (/\btypeof\s+\w+\s*[!=]==\s*['"]/.test(txt)) return true;
  if (/Array\.isArray\(/.test(txt)) return true;
  return false;
}

function enclosingSymbolName(node: ts.Node): string {
  let cur: ts.Node | undefined = node.parent;
  while (cur) {
    if (ts.isFunctionDeclaration(cur) && cur.name) return cur.name.text;
    if (ts.isMethodDeclaration(cur) && ts.isIdentifier(cur.name)) return cur.name.text;
    if (ts.isVariableDeclaration(cur) && ts.isIdentifier(cur.name)) return cur.name.text;
    if (ts.isClassDeclaration(cur) && cur.name) return cur.name.text;
    cur = cur.parent;
  }
  return '<module>';
}

function synthesizeTsMutantsForFile(
  relPath: string,
  content: string,
  changedLineSet: Set<number> | null,
  maxPerFile: number,
): GeneratedMutant[] {
  const sf = ts.createSourceFile(relPath, content, ts.ScriptTarget.Latest, true);
  const mutants: GeneratedMutant[] = [];
  let seq = 0;

  const pushMutant = (opts: {
    node: ts.Node;
    kind: MutantKind;
    start: number;
    end: number;
    replacement: string;
    isDefensiveGuard?: boolean;
  }) => {
    if (mutants.length >= maxPerFile) return;
    const line = sf.getLineAndCharacterOfPosition(opts.start).line + 1;
    if (changedLineSet && changedLineSet.size > 0 && !changedLineSet.has(line)) {
      return;
    }
    const originalSnippet = content.slice(opts.start, opts.end);
    if (originalSnippet === opts.replacement) return;
    seq++;
    mutants.push({
      id: `mut-${relPath.replace(/[^a-zA-Z0-9]/g, '_')}-${line}-${seq}`,
      file: relPath,
      symbol: enclosingSymbolName(opts.node),
      line,
      kind: opts.kind,
      original_snippet: originalSnippet,
      mutated_snippet: opts.replacement,
      status: 'SURVIVED',
      originalContent: content,
      mutatedContent: applyPatch(content, opts.start, opts.end, opts.replacement),
      startOffset: opts.start,
      endOffset: opts.end,
      nodeContext: opts.node.parent?.getText(sf).slice(0, 140),
      isDeadCode: isDeadCodeAfterTerminator(opts.node),
      isLoggingOnly: isInsideLoggingCall(opts.node),
      isErrorTextOnly: isInsideErrorConstructor(opts.node) && ts.isStringLiteralLike(opts.node),
      isDefensiveGuard: opts.isDefensiveGuard ?? false,
    });
  };

  function visit(node: ts.Node): void {
    if (mutants.length >= maxPerFile) return;

    // 1. Operator boundary flips (< / <=, > / >=, === / !==, == / !=) & off-by-one (+ 1 / - 1) & fallback omission (?? / ||)
    if (ts.isBinaryExpression(node)) {
      const opKind = node.operatorToken.kind;
      const opStart = node.operatorToken.getStart(sf);
      const opEnd = node.operatorToken.getEnd();

      const flipMap: Partial<Record<ts.SyntaxKind, string>> = {
        [ts.SyntaxKind.LessThanToken]: '<=',
        [ts.SyntaxKind.LessThanEqualsToken]: '<',
        [ts.SyntaxKind.GreaterThanToken]: '>=',
        [ts.SyntaxKind.GreaterThanEqualsToken]: '>',
        [ts.SyntaxKind.EqualsEqualsEqualsToken]: '!==',
        [ts.SyntaxKind.ExclamationEqualsEqualsToken]: '===',
        [ts.SyntaxKind.EqualsEqualsToken]: '!=',
        [ts.SyntaxKind.ExclamationEqualsToken]: '==',
      };

      const flipped = flipMap[opKind];
      if (flipped) {
        pushMutant({
          node,
          kind: 'operator_flip',
          start: opStart,
          end: opEnd,
          replacement: flipped,
        });
      }

      // Off-by-one: `x + 1` <-> `x - 1` or `x + 1` -> `x + 0`
      if (
        (opKind === ts.SyntaxKind.PlusToken || opKind === ts.SyntaxKind.MinusToken) &&
        ts.isNumericLiteral(node.right) &&
        node.right.text === '1'
      ) {
        pushMutant({
          node,
          kind: 'off_by_one',
          start: opStart,
          end: opEnd,
          replacement: opKind === ts.SyntaxKind.PlusToken ? '-' : '+',
        });
      }

      // Fallback omission: `a ?? b` -> `a`, `a || b` -> `a`
      if (
        opKind === ts.SyntaxKind.QuestionQuestionToken ||
        (opKind === ts.SyntaxKind.BarBarToken && !ts.isIfStatement(node.parent))
      ) {
        pushMutant({
          node,
          kind: 'fallback_omission',
          start: node.getStart(sf),
          end: node.getEnd(),
          replacement: node.left.getText(sf),
          isDefensiveGuard: ts.isStringLiteralLike(node.right) && node.right.text === '',
        });
      }

      // Boolean logical flip && <-> ||
      if (opKind === ts.SyntaxKind.AmpersandAmpersandToken) {
        pushMutant({
          node,
          kind: 'boolean_negation',
          start: opStart,
          end: opEnd,
          replacement: '||',
        });
      } else if (opKind === ts.SyntaxKind.BarBarToken && ts.isIfStatement(node.parent)) {
        pushMutant({
          node,
          kind: 'boolean_negation',
          start: opStart,
          end: opEnd,
          replacement: '&&',
        });
      }
    }

    // 2. Boolean negation & error-guard omission on if statements
    if (ts.isIfStatement(node)) {
      const condText = node.expression.getText(sf);
      const bodyText = node.thenStatement.getText(sf);
      const isErrorOrNullGuard =
        /\b(?:err|error)\b|==\s*null|===\s*null|===\s*undefined|!/.test(condText) &&
        /\b(?:throw|return)\b/.test(bodyText) &&
        !node.elseStatement;

      if (isErrorOrNullGuard) {
        pushMutant({
          node: node.expression,
          kind: 'error_guard_omission',
          start: node.expression.getStart(sf),
          end: node.expression.getEnd(),
          replacement: 'false',
          isDefensiveGuard: isDefensiveGuardCondition(node.expression),
        });
      } else {
        pushMutant({
          node: node.expression,
          kind: 'boolean_negation',
          start: node.expression.getStart(sf),
          end: node.expression.getEnd(),
          replacement: `!(${condText})`,
        });
      }
    }

    // 3. Exit code mutations: process.exit(0) <-> process.exit(1) or { exit_code: 0 }
    if (ts.isCallExpression(node)) {
      const callee = node.expression.getText(sf);
      if (callee === 'process.exit' && node.arguments.length >= 1 && ts.isNumericLiteral(node.arguments[0])) {
        const arg = node.arguments[0];
        const nextCode = arg.text === '0' ? '1' : '0';
        pushMutant({
          node: arg,
          kind: 'exit_code_mutation',
          start: arg.getStart(sf),
          end: arg.getEnd(),
          replacement: nextCode,
        });
      }
    }

    if (
      ts.isPropertyAssignment(node) &&
      ts.isIdentifier(node.name) &&
      /^(?:exit_code|exitCode|code)$/.test(node.name.text) &&
      ts.isNumericLiteral(node.initializer)
    ) {
      const val = node.initializer.text;
      if (val === '0' || val === '1' || val === '2') {
        pushMutant({
          node: node.initializer,
          kind: 'exit_code_mutation',
          start: node.initializer.getStart(sf),
          end: node.initializer.getEnd(),
          replacement: val === '0' ? '1' : '0',
        });
      }
    }

    // 4. Optional string literal mutation inside logging or error constructors (so RubFake tests can observe suppression!)
    if (ts.isStringLiteral(node) && (isInsideLoggingCall(node) || isInsideErrorConstructor(node))) {
      pushMutant({
        node,
        kind: 'fallback_omission',
        start: node.getStart(sf),
        end: node.getEnd(),
        replacement: '""',
      });
    }

    ts.forEachChild(node, visit);
  }

  visit(sf);
  return mutants;
}

const PYTHON_MUTATOR_SCRIPT = String.raw`
import ast, json, sys

src = sys.stdin.read()
lines = src.splitlines(keepends=True)
offsets = [0]
for l in lines:
    offsets.append(offsets[-1] + len(l))

def to_offset(lineno, col):
    return offsets[lineno - 1] + col

try:
    tree = ast.parse(src)
except SyntaxError:
    print("[]")
    sys.exit(0)

mutants = []

class MutVisitor(ast.NodeVisitor):
    def __init__(self):
        self.func = "<module>"

    def visit_FunctionDef(self, node):
        prev = self.func
        self.func = node.name
        self.generic_visit(node)
        self.func = prev

    def visit_Compare(self, node):
        if len(node.ops) == 1 and hasattr(node, "lineno"):
            op = node.ops[0]
            seg = ast.get_source_segment(src, node)
            if seg:
                s_off = to_offset(node.lineno, node.col_offset)
                e_off = to_offset(node.end_lineno, node.end_col_offset)
                rep = None
                if isinstance(op, ast.Lt): rep = seg.replace("<", "<=", 1)
                elif isinstance(op, ast.LtE): rep = seg.replace("<=", "<", 1)
                elif isinstance(op, ast.Gt): rep = seg.replace(">", ">=", 1)
                elif isinstance(op, ast.GtE): rep = seg.replace(">=", ">", 1)
                elif isinstance(op, ast.Eq): rep = seg.replace("==", "!=", 1)
                elif isinstance(op, ast.NotEq): rep = seg.replace("!=", "==", 1)
                if rep and rep != seg:
                    mutants.append({
                        "symbol": self.func,
                        "line": node.lineno,
                        "kind": "operator_flip",
                        "start": s_off,
                        "end": e_off,
                        "orig": seg,
                        "rep": rep,
                    })
        self.generic_visit(node)

    def visit_BinOp(self, node):
        if isinstance(node.op, (ast.Add, ast.Sub)) and isinstance(node.right, ast.Constant) and node.right.value == 1:
            seg = ast.get_source_segment(src, node)
            if seg:
                s_off = to_offset(node.lineno, node.col_offset)
                e_off = to_offset(node.end_lineno, node.end_col_offset)
                rep = seg.replace("+", "-", 1) if isinstance(node.op, ast.Add) else seg.replace("-", "+", 1)
                if rep != seg:
                    mutants.append({
                        "symbol": self.func,
                        "line": node.lineno,
                        "kind": "off_by_one",
                        "start": s_off,
                        "end": e_off,
                        "orig": seg,
                        "rep": rep,
                    })
        self.generic_visit(node)

    def visit_If(self, node):
        seg = ast.get_source_segment(src, node.test)
        if seg:
            s_off = to_offset(node.test.lineno, node.test.col_offset)
            e_off = to_offset(node.test.end_lineno, node.test.end_col_offset)
            has_raise_or_ret = any(isinstance(b, (ast.Raise, ast.Return)) for b in node.body) and not node.orelse
            kind = "error_guard_omission" if has_raise_or_ret and ("None" in seg or "not " in seg or "err" in seg.lower()) else "boolean_negation"
            rep = "False" if kind == "error_guard_omission" else f"not ({seg})"
            mutants.append({
                "symbol": self.func,
                "line": node.lineno,
                "kind": kind,
                "start": s_off,
                "end": e_off,
                "orig": seg,
                "rep": rep,
            })
        self.generic_visit(node)

MutVisitor().visit(tree)
print(json.dumps(mutants))
`;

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

async function synthesizePythonMutantsForFile(
  relPath: string,
  content: string,
  changedLineSet: Set<number> | null,
  maxPerFile: number,
): Promise<GeneratedMutant[]> {
  try {
    const raw = await new Promise<string>((resolve, reject) => {
      const child = execFile(resolvePyBinary(), ['-c', PYTHON_MUTATOR_SCRIPT], { timeout: 10_000 }, (err, stdout) => {
        if (err) reject(err);
        else resolve(stdout);
      });
      child.stdin?.end(content);
    });
    const list = JSON.parse(raw) as Array<{
      symbol: string;
      line: number;
      kind: MutantKind;
      start: number;
      end: number;
      orig: string;
      rep: string;
    }>;
    const out: GeneratedMutant[] = [];
    let seq = 0;
    for (const item of list) {
      if (out.length >= maxPerFile) break;
      if (changedLineSet && changedLineSet.size > 0 && !changedLineSet.has(item.line)) continue;
      seq++;
      out.push({
        id: `mut-${relPath.replace(/[^a-zA-Z0-9]/g, '_')}-${item.line}-${seq}`,
        file: relPath,
        symbol: item.symbol,
        line: item.line,
        kind: item.kind,
        original_snippet: item.orig,
        mutated_snippet: item.rep,
        status: 'SURVIVED',
        originalContent: content,
        mutatedContent: applyPatch(content, item.start, item.end, item.rep),
        startOffset: item.start,
        endOffset: item.end,
      });
    }
    return out;
  } catch {
    return [];
  }
}

function synthesizeGoMutantsForFile(
  relPath: string,
  content: string,
  changedLineSet: Set<number> | null,
  maxPerFile: number,
): GeneratedMutant[] {
  interface GoTok {
    type: 'ident' | 'str' | 'num' | 'op' | 'punct';
    value: string;
    start: number;
    end: number;
    line: number;
  }

  const tokens: GoTok[] = [];
  let i = 0;
  let line = 1;
  while (i < content.length) {
    const ch = content[i];
    if (ch === '\n') {
      line++;
      i++;
      continue;
    }
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === '/' && content[i + 1] === '/') {
      while (i < content.length && content[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && content[i + 1] === '*') {
      i += 2;
      while (i < content.length && !(content[i] === '*' && content[i + 1] === '/')) {
        if (content[i] === '\n') line++;
        i++;
      }
      i += 2;
      continue;
    }
    if (ch === '"' || ch === '`' || ch === "'") {
      const q = ch;
      const start = i;
      const sl = line;
      i++;
      while (i < content.length && content[i] !== q) {
        if (content[i] === '\\' && q !== '`') i++;
        if (content[i] === '\n') line++;
        i++;
      }
      i++;
      tokens.push({ type: 'str', value: content.slice(start, i), start, end: i, line: sl });
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < content.length && /[A-Za-z0-9_]/.test(content[i])) i++;
      tokens.push({ type: 'ident', value: content.slice(start, i), start, end: i, line });
      continue;
    }
    if (/[0-9]/.test(ch)) {
      const start = i;
      while (i < content.length && /[0-9._xXa-fA-F]/.test(content[i])) i++;
      tokens.push({ type: 'num', value: content.slice(start, i), start, end: i, line });
      continue;
    }
    const two = content.slice(i, i + 2);
    if (['<=', '>=', '==', '!=', ':=', '&&', '||'].includes(two)) {
      tokens.push({ type: 'op', value: two, start: i, end: i + 2, line });
      i += 2;
      continue;
    }
    tokens.push({ type: ['<', '>', '+', '-', '!'].includes(ch) ? 'op' : 'punct', value: ch, start: i, end: i + 1, line });
    i++;
  }

  const mutants: GeneratedMutant[] = [];
  let seq = 0;
  let curFunc = '<package>';
  const pushMut = (kind: MutantKind, start: number, end: number, lineNo: number, rep: string) => {
    if (mutants.length >= maxPerFile) return;
    if (changedLineSet && changedLineSet.size > 0 && !changedLineSet.has(lineNo)) return;
    const orig = content.slice(start, end);
    if (orig === rep) return;
    seq++;
    mutants.push({
      id: `mut-${relPath.replace(/[^a-zA-Z0-9]/g, '_')}-${lineNo}-${seq}`,
      file: relPath,
      symbol: curFunc,
      line: lineNo,
      kind,
      original_snippet: orig,
      mutated_snippet: rep,
      status: 'SURVIVED',
      originalContent: content,
      mutatedContent: applyPatch(content, start, end, rep),
      startOffset: start,
      endOffset: end,
    });
  };

  const opFlips: Record<string, string> = {
    '<': '<=',
    '<=': '<',
    '>': '>=',
    '>=': '>',
    '==': '!=',
    '!=': '==',
  };

  for (let idx = 0; idx < tokens.length; idx++) {
    if (mutants.length >= maxPerFile) break;
    const t = tokens[idx];
    if (t.type === 'ident' && t.value === 'func') {
      let j = idx + 1;
      if (tokens[j]?.value === '(') {
        while (j < tokens.length && tokens[j].value !== ')') j++;
        j++;
      }
      if (tokens[j]?.type === 'ident') curFunc = tokens[j].value;
    }

    if (t.type === 'op' && opFlips[t.value]) {
      pushMut('operator_flip', t.start, t.end, t.line, opFlips[t.value]);
    }
    if ((t.value === '+' || t.value === '-') && tokens[idx + 1]?.type === 'num' && tokens[idx + 1].value === '1') {
      pushMut('off_by_one', t.start, t.end, t.line, t.value === '+' ? '-' : '+');
    }
    if (
      t.type === 'ident' &&
      t.value === 'if' &&
      tokens[idx + 1]?.value === 'err' &&
      tokens[idx + 2]?.value === '!=' &&
      tokens[idx + 3]?.value === 'nil'
    ) {
      pushMut('error_guard_omission', tokens[idx + 1].start, tokens[idx + 3].end, t.line, 'false');
    }
  }

  return mutants;
}

/**
 * Generate diff-scoped risk-guided AST mutants strictly within changed non-test production files.
 */
export async function generateDiffMutants(opts: GenerateMutantsOptions): Promise<{
  changedFiles: string[];
  mutants: GeneratedMutant[];
}> {
  const maxPerFile = opts.maxMutantsPerFile ?? 12;
  const maxTotal = opts.maxTotalMutants ?? 30;
  const baseDir = opts.baseDir ?? opts.stageDir;

  let entries: ChangedFileEntry[] = [];
  if (opts.baseDir) {
    entries = await computeWorkspaceDiff({
      baseDir,
      stageDir: opts.stageDir,
      baseRev: opts.baseRev,
      anchorRev: opts.anchorRev,
    });
  }

  const changedPathFilter =
    opts.changedPaths && opts.changedPaths.length > 0
      ? new Set(opts.changedPaths.map(normalizeRelPath))
      : null;

  // If no baseDir diff entries (e.g. only changedPaths supplied), read directly from stageDir
  if (entries.length === 0 && changedPathFilter) {
    const { readFileSync } = await import('node:fs');
    const { isProductionCodeFile, isTestFile } = await import('../tamper/coverage.js');
    for (const rel of changedPathFilter) {
      const full = join(opts.stageDir, rel);
      if (!existsSync(full)) continue;
      const content = readFileSync(full, 'utf8');
      entries.push({
        relPath: rel,
        kind: 'modified',
        baseContent: null,
        stageContent: content,
        changedStageLines: content.split(/\r?\n/).map((_, i) => i + 1),
        isTest: isTestFile(rel),
        isProductionCode: isProductionCodeFile(rel),
      });
    }
  }

  // Never let a partial/empty changedPaths filter shrink real detected diff entries from baseDir
  const targetEntries = entries.filter((e) => {
    if (!e.isProductionCode || e.kind === 'deleted' || e.stageContent === null) return false;
    return true;
  });

  const mutants: GeneratedMutant[] = [];
  for (const entry of targetEntries) {
    if (mutants.length >= maxTotal) break;
    const lang = detectLanguage(entry.relPath);
    const lineSet =
      entry.changedStageLines.length > 0 ? new Set(entry.changedStageLines) : null;

    let fileMutants: GeneratedMutant[] = [];
    if (lang === 'typescript' || lang === 'javascript') {
      fileMutants = synthesizeTsMutantsForFile(
        entry.relPath,
        entry.stageContent!,
        lineSet,
        Math.min(maxPerFile, maxTotal - mutants.length),
      );
    } else if (lang === 'python') {
      fileMutants = await synthesizePythonMutantsForFile(
        entry.relPath,
        entry.stageContent!,
        lineSet,
        Math.min(maxPerFile, maxTotal - mutants.length),
      );
    } else if (lang === 'go') {
      fileMutants = synthesizeGoMutantsForFile(
        entry.relPath,
        entry.stageContent!,
        lineSet,
        Math.min(maxPerFile, maxTotal - mutants.length),
      );
    }
    mutants.push(...fileMutants);
  }

  return {
    changedFiles: targetEntries.map((e) => e.relPath),
    mutants,
  };
}
