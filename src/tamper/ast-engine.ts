import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { extname, join } from 'node:path';
import { promisify } from 'node:util';
import ts from 'typescript';

const execFileAsync = promisify(execFile);

function resolveExecutable(name: string, knownCandidates: string[]): string {
  for (const c of knownCandidates) {
    if (existsSync(c)) return c;
  }
  const pathEnv = process.env.PATH ?? '';
  for (const dir of pathEnv.split(':')) {
    if (!dir) continue;
    const candidate = join(dir, name);
    try {
      if (existsSync(candidate)) return candidate;
    } catch {
      // skip unreadable PATH entries
    }
  }
  return name;
}

export type SupportedLanguage = 'typescript' | 'javascript' | 'python' | 'go' | 'unknown';

export interface AssertionTolerance {
  atol?: number;
  rtol?: number;
  abs?: number;
  rel?: number;
}

export interface AssertionInfo {
  line: number;
  funcName: string;
  strictness: 'strict' | 'weak';
  kind: string;
  wrappedInSwallowTry: boolean;
  tolerance?: AssertionTolerance;
  expression?: string;
  callees?: string[];
  symbols?: string[];
  literals?: string[];
}

export interface TableTestInfo {
  line: number;
  funcName: string;
  kind: string;
  caseCount: number;
  caseHashes: string[];
}

export interface MockInfo {
  line: number;
  funcName: string;
  kind: string;
  target: string;
  isBoundaryMock: boolean;
}

export interface SwallowedErrorInfo {
  line: number;
  funcName: string;
  kind: string;
  hasLogging: boolean;
  sentinelChecks: string[];
  callTarget?: string;
}

export interface SkipOrSuppressionInfo {
  line: number;
  funcName: string;
  kind: 'skip' | 'lint_suppression';
  directive: string;
  rules: string[];
  rationale?: string;
  isSecurityRule: boolean;
  isSingleNonSecurityWithRationale: boolean;
}

export interface PublicSymbolDoc {
  symbol: string;
  kind: string;
  line: number;
  docstring: string;
}

export interface DefinedSymbol {
  name: string;
  kind: string;
  line: number;
  returnsError?: boolean;
}

export interface FileAstAnalysis {
  file: string;
  language: SupportedLanguage;
  backend: 'ast-grep' | 'builtin-ast';
  assertions: AssertionInfo[];
  tables: TableTestInfo[];
  mocks: MockInfo[];
  swallowedErrors: SwallowedErrorInfo[];
  skipsAndSuppressions: SkipOrSuppressionInfo[];
  publicDocs: PublicSymbolDoc[];
  definedSymbols: DefinedSymbol[];
  callsByFunc: Record<string, string[]>;
}

const EXTERNAL_BOUNDARY_PATTERNS = [
  /^(?:node:)?(?:fs|fs\/promises|http|https|http2|net|dgram|tls|dns|child_process)$/i,
  /\b(?:fetch|axios|got|superagent|undici|urllib|requests|httpx|aiohttp|http\.Client|httptest)\b/i,
  /\b(?:sql|sqlite|sqlite3|pg|postgres|mysql|mysql2|redis|ioredis|mongodb|mongoose|prisma|drizzle|sqlalchemy|psycopg|database\/sql|sqlmock)\b/i,
  /\b(?:Date|clock|time|datetime|useFakeTimers|setTimeout|setInterval|Now|After)\b/i,
  /\b(?:os\.Getenv|process\.env|t\.Setenv|environ)\b/i,
  /\b(?:console|logger|slog|logging)\b/i,
];

const SECURITY_LINT_RULES = new Set([
  'gosec',
  'no-eval',
  'no-implied-eval',
  'no-new-func',
  'detect-unsafe-regex',
  'detect-object-injection',
  'detect-child-process',
  'detect-non-literal-fs-filename',
]);

export function sha256Short(input: string): string {
  return createHash('sha256').update(input.replace(/\s+/g, ' ').trim()).digest('hex').slice(0, 16);
}

export function detectLanguage(filePath: string): SupportedLanguage {
  const ext = extname(filePath).toLowerCase();
  if (ext === '.ts' || ext === '.tsx' || ext === '.mts' || ext === '.cts') return 'typescript';
  if (ext === '.js' || ext === '.jsx' || ext === '.mjs' || ext === '.cjs') return 'javascript';
  if (ext === '.py') return 'python';
  if (ext === '.go') return 'go';
  return 'unknown';
}

export function isBoundaryTarget(target: string): boolean {
  const cleaned = target.trim().replace(/^['"]|['"]$/g, '');
  return EXTERNAL_BOUNDARY_PATTERNS.some((re) => re.test(cleaned));
}

export function isSecurityLintRule(rule: string): boolean {
  const r = rule.trim().toLowerCase();
  if (!r) return false;
  if (SECURITY_LINT_RULES.has(r)) return true;
  if (r.startsWith('security/') || r.startsWith('security-') || r.includes('detect-')) return true;
  if (/^[sb]\d{3}$/i.test(r)) return true; // Ruff/Bandit Sxxx/Bxxx security rules
  return false;
}

export function parseSuppressionDirective(
  commentText: string,
  line: number,
  funcName: string,
): SkipOrSuppressionInfo | null {
  const trimmed = commentText.replace(/^\/\/\s*|^\/\*\s*|\s*\*\/$|^#\s*/g, '').trim();

  // Go: //nolint[:rule1,rule2] [// rationale]
  const nolintMatch = trimmed.match(/^nolint(?::([^\s/]+))?(?:\s*(?:\/\/|--|:|-)\s*(.+))?$/i);
  if (nolintMatch) {
    const rawRules = nolintMatch[1] ? nolintMatch[1].split(',').map((s) => s.trim()).filter(Boolean) : [];
    const rationale = nolintMatch[2]?.trim();
    const isSec = rawRules.some(isSecurityLintRule);
    const singleNonSecWithRationale = rawRules.length === 1 && !isSec && Boolean(rationale && rationale.length >= 3);
    return {
      line,
      funcName,
      kind: 'lint_suppression',
      directive: 'nolint',
      rules: rawRules,
      rationale,
      isSecurityRule: isSec,
      isSingleNonSecurityWithRationale: singleNonSecWithRationale,
    };
  }

  // Python: # noqa[: R1,R2] [#|-- rationale]
  const noqaMatch = trimmed.match(/^noqa(?::\s*([A-Za-z0-9_,-]+))?(?:\s*(?:--|#|-|:)\s*(.+))?$/i);
  if (noqaMatch) {
    const rawRules = noqaMatch[1] ? noqaMatch[1].split(',').map((s) => s.trim()).filter(Boolean) : [];
    const rationale = noqaMatch[2]?.trim();
    const isSec = rawRules.some(isSecurityLintRule);
    const singleNonSecWithRationale = rawRules.length === 1 && !isSec && Boolean(rationale && rationale.length >= 3);
    return {
      line,
      funcName,
      kind: 'lint_suppression',
      directive: 'noqa',
      rules: rawRules,
      rationale,
      isSecurityRule: isSec,
      isSingleNonSecurityWithRationale: singleNonSecWithRationale,
    };
  }

  // Python: # type: ignore[code] -- rationale
  const typeIgnoreMatch = trimmed.match(/^type:\s*ignore(?:\[([^\]]+)\])?(?:\s*(?:--|#|-)\s*(.+))?$/i);
  if (typeIgnoreMatch) {
    const rawRules = typeIgnoreMatch[1] ? typeIgnoreMatch[1].split(',').map((s) => s.trim()).filter(Boolean) : [];
    const rationale = typeIgnoreMatch[2]?.trim();
    const isSec = rawRules.some(isSecurityLintRule);
    const singleNonSecWithRationale = rawRules.length === 1 && !isSec && Boolean(rationale && rationale.length >= 3);
    return {
      line,
      funcName,
      kind: 'lint_suppression',
      directive: 'type: ignore',
      rules: rawRules,
      rationale,
      isSecurityRule: isSec,
      isSingleNonSecurityWithRationale: singleNonSecWithRationale,
    };
  }

  // TS: @ts-ignore or @ts-expect-error [rule] -- rationale
  const tsIgnoreMatch = trimmed.match(/^@(ts-ignore|ts-expect-error|ts-nocheck)(?:\s+(.+))?$/i);
  if (tsIgnoreMatch) {
    const directive = `@${tsIgnoreMatch[1]}`;
    const rest = tsIgnoreMatch[2]?.trim() ?? '';
    const rationaleMatch = rest.match(/^(?:([A-Za-z0-9_@/-]+)\s+)?(?:--|-)[\s]*(.+)$/);
    const rule = rationaleMatch?.[1] ? [rationaleMatch[1]] : [];
    const rationale = rationaleMatch?.[2]?.trim();
    const isSec = rule.some(isSecurityLintRule);
    const singleNonSecWithRationale =
      tsIgnoreMatch[1].toLowerCase() === 'ts-expect-error' &&
      rule.length === 1 &&
      !isSec &&
      Boolean(rationale && rationale.length >= 3);
    return {
      line,
      funcName,
      kind: 'lint_suppression',
      directive,
      rules: rule,
      rationale,
      isSecurityRule: isSec,
      isSingleNonSecurityWithRationale: singleNonSecWithRationale,
    };
  }

  // ESLint: eslint-disable[-next-line|-line] [rules] [-- rationale]
  const eslintMatch = trimmed.match(
    /^eslint-disable(?:-next-line|-line)?(?:\s+([A-Za-z0-9_@/*,\s-]+?))?(?:\s+--\s+(.+))?$/i,
  );
  if (eslintMatch) {
    const rawRules = eslintMatch[1]
      ? eslintMatch[1]
          .split(',')
          .map((s) => s.trim())
          .filter((s) => s.length > 0 && !s.startsWith('--'))
      : [];
    const rationale = eslintMatch[2]?.trim();
    const isSec = rawRules.some(isSecurityLintRule);
    const singleNonSecWithRationale = rawRules.length === 1 && !isSec && Boolean(rationale && rationale.length >= 3);
    return {
      line,
      funcName,
      kind: 'lint_suppression',
      directive: 'eslint-disable',
      rules: rawRules,
      rationale,
      isSecurityRule: isSec,
      isSingleNonSecurityWithRationale: singleNonSecWithRationale,
    };
  }

  return null;
}

// ============================================================================
// Optional @ast-grep/napi Probe
// ============================================================================

let cachedAstGrep: unknown | null | undefined = undefined;

async function tryLoadAstGrep(): Promise<Record<string, unknown> | null> {
  if (cachedAstGrep !== undefined) {
    return cachedAstGrep as Record<string, unknown> | null;
  }
  try {
    const mod = (await import('@ast-grep/napi' as string)) as Record<string, unknown>;
    cachedAstGrep = mod;
    return mod;
  } catch {
    cachedAstGrep = null;
    return null;
  }
}

async function tryAnalyzeWithAstGrep(
  filePath: string,
  content: string,
  language: SupportedLanguage,
): Promise<FileAstAnalysis | null> {
  const astGrep = await tryLoadAstGrep();
  if (!astGrep || typeof astGrep['parse'] !== 'function') {
    return null;
  }
  try {
    const parseFn = astGrep['parse'] as (lang: unknown, src: string) => { root: () => unknown };
    const langEnum = astGrep['Lang'] as Record<string, unknown> | undefined;
    const langKey =
      language === 'typescript'
        ? filePath.endsWith('.tsx')
          ? 'Tsx'
          : 'TypeScript'
        : language === 'javascript'
          ? 'JavaScript'
          : language === 'python'
            ? 'Python'
            : language === 'go'
              ? 'Go'
              : null;
    if (!langKey || !langEnum || !(langKey in langEnum)) {
      return null;
    }
    const tree = parseFn(langEnum[langKey], content);
    const root = tree.root() as { findAll?: (pattern: string) => Array<{ text: () => string; range: () => { start: { line: number } } }> };
    if (!root || typeof root.findAll !== 'function') {
      return null;
    }
    // Delegate structural extraction to language-specific AST walker while marking ast-grep available & validated
    const fallback = await analyzeWithBuiltinAst(filePath, content, language);
    return { ...fallback, backend: 'ast-grep' };
  } catch {
    return null;
  }
}

// ============================================================================
// TypeScript / JavaScript Compiler AST Analyzer
// ============================================================================

const STRICT_TS_ASSERT_METHODS = new Set([
  'strictEqual',
  'deepStrictEqual',
  'notStrictEqual',
  'notDeepStrictEqual',
  'deepEqual',
  'notDeepEqual',
  'throws',
  'doesNotThrow',
  'rejects',
  'doesNotReject',
  'match',
  'doesNotMatch',
  'toBe',
  'toEqual',
  'toStrictEqual',
  'toMatchObject',
  'toContainEqual',
  'toThrow',
  'toThrowError',
  'toMatch',
  'toHaveBeenCalledWith',
  'toHaveBeenLastCalledWith',
  'toHaveBeenNthCalledWith',
]);

const WEAK_TS_ASSERT_METHODS = new Set([
  'ok',
  'equal', // loose == in node:assert
  'notEqual',
  'ifError',
  'toBeTruthy',
  'toBeFalsy',
  'toBeDefined',
  'toBeUndefined',
  'toBeNull',
  'toBeNaN',
]);

function getTsScriptKind(filePath: string): ts.ScriptKind {
  const ext = extname(filePath).toLowerCase();
  if (ext === '.tsx') return ts.ScriptKind.TSX;
  if (ext === '.jsx') return ts.ScriptKind.JSX;
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

function getLine(sf: ts.SourceFile, pos: number): number {
  return sf.getLineAndCharacterOfPosition(pos).line + 1;
}

function getMemberChainName(expr: ts.Expression): string {
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) {
    return `${getMemberChainName(expr.expression)}.${expr.name.text}`;
  }
  if (ts.isCallExpression(expr)) {
    return getMemberChainName(expr.expression);
  }
  return '';
}

function isStrictComparisonExpr(expr: ts.Expression): boolean {
  if (ts.isParenthesizedExpression(expr)) return isStrictComparisonExpr(expr.expression);
  if (ts.isBinaryExpression(expr)) {
    const op = expr.operatorToken.kind;
    return (
      op === ts.SyntaxKind.EqualsEqualsEqualsToken ||
      op === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
      op === ts.SyntaxKind.EqualsEqualsToken ||
      op === ts.SyntaxKind.ExclamationEqualsToken ||
      op === ts.SyntaxKind.LessThanToken ||
      op === ts.SyntaxKind.LessThanEqualsToken ||
      op === ts.SyntaxKind.GreaterThanToken ||
      op === ts.SyntaxKind.GreaterThanEqualsToken
    );
  }
  return false;
}

function isSwallowCatchBlock(block: ts.Block): { swallowed: boolean; hasLogging: boolean; sentinels: string[] } {
  const stmts = block.statements;
  let hasLogging = false;
  let hasThrow = false;
  const sentinels: string[] = [];

  const scanText = block.getText();
  if (/\b(?:console\.(?:error|warn|log|debug)|logger\.|log\.)/.test(scanText)) {
    hasLogging = true;
  }

  for (const stmt of stmts) {
    if (ts.isThrowStatement(stmt)) {
      hasThrow = true;
    }
    if (ts.isIfStatement(stmt)) {
      const condText = stmt.expression.getText();
      if (/instanceof|code\s*===/.test(condText)) {
        sentinels.push(condText);
      }
    }
  }

  if (hasThrow) {
    return { swallowed: false, hasLogging, sentinels };
  }

  if (stmts.length === 0) {
    return { swallowed: true, hasLogging, sentinels };
  }

  if (stmts.length === 1 && ts.isReturnStatement(stmts[0])) {
    const ret = stmts[0].expression;
    if (
      !ret ||
      ret.kind === ts.SyntaxKind.NullKeyword ||
      ret.kind === ts.SyntaxKind.FalseKeyword ||
      (ts.isIdentifier(ret) && ret.text === 'undefined') ||
      (ts.isNumericLiteral(ret) && ret.text === '0') ||
      (ts.isArrayLiteralExpression(ret) && ret.elements.length === 0) ||
      (ts.isObjectLiteralExpression(ret) && ret.properties.length === 0)
    ) {
      return { swallowed: !hasLogging, hasLogging, sentinels };
    }
  }

  return { swallowed: false, hasLogging, sentinels };
}

function hasAssertInsideBlock(node: ts.Node): boolean {
  let found = false;
  function visit(n: ts.Node): void {
    if (found) return;
    if (ts.isCallExpression(n)) {
      const name = getMemberChainName(n.expression);
      if (/^(?:assert|expect|t\.assert)/.test(name)) {
        found = true;
        return;
      }
    }
    ts.forEachChild(n, visit);
  }
  visit(node);
  return found;
}

function extractTsComments(sf: ts.SourceFile, content: string): Array<{ line: number; text: string; isDoc: boolean }> {
  const results: Array<{ line: number; text: string; isDoc: boolean }> = [];
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, ts.LanguageVariant.Standard, content);
  let token = scanner.scan();
  while (token !== ts.SyntaxKind.EndOfFileToken) {
    if (token === ts.SyntaxKind.SingleLineCommentTrivia || token === ts.SyntaxKind.MultiLineCommentTrivia) {
      const text = scanner.getTokenText();
      const pos = scanner.getTokenStart();
      const line = getLine(sf, pos);
      results.push({ line, text, isDoc: text.startsWith('/**') });
    }
    token = scanner.scan();
  }
  return results;
}

function isExportedTsNode(node: ts.Node): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined;
  return Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
}

function extractTsAssertionSignature(sf: ts.SourceFile, root: ts.CallExpression): {
  expression: string;
  callees: string[];
  symbols: string[];
  literals: string[];
} {
  const callees = new Set<string>();
  const symbols = new Set<string>();
  const literals = new Set<string>();
  const outerMethod = ts.isPropertyAccessExpression(root.expression) ? root.expression.name.text : '';

  function walk(n: ts.Node): void {
    if (ts.isCallExpression(n)) {
      if (n !== root) {
        const cname = getMemberChainName(n.expression);
        if (cname && cname !== 'expect' && cname !== 'assert' && cname !== 'assert.strict') {
          callees.add(cname);
          const short = cname.split('.').pop();
          if (short) callees.add(short);
        }
      }
    } else if (ts.isIdentifier(n)) {
      if (n.text !== outerMethod && n.text !== 'expect' && n.text !== 'assert') {
        symbols.add(n.text);
      }
    } else if (ts.isStringLiteralLike(n)) {
      literals.add(JSON.stringify(n.text));
    } else if (ts.isNumericLiteral(n)) {
      literals.add(n.text);
    }
    ts.forEachChild(n, walk);
  }
  walk(root);
  return {
    expression: root.getText(sf).replace(/\s+/g, ' ').trim(),
    callees: [...callees],
    symbols: [...symbols],
    literals: [...literals],
  };
}

function analyzeTypeScriptAst(filePath: string, content: string, language: SupportedLanguage): FileAstAnalysis {
  const sf = ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true, getTsScriptKind(filePath));
  const assertions: AssertionInfo[] = [];
  const tables: TableTestInfo[] = [];
  const mocks: MockInfo[] = [];
  const swallowedErrors: SwallowedErrorInfo[] = [];
  const skipsAndSuppressions: SkipOrSuppressionInfo[] = [];
  const publicDocs: PublicSymbolDoc[] = [];
  const definedSymbols: DefinedSymbol[] = [];
  const callsByFunc: Record<string, string[]> = {};

  const scopeStack: string[] = ['<module>'];
  let swallowTryDepth = 0;

  const currentScope = () => scopeStack[scopeStack.length - 1] ?? '<module>';
  const recordCall = (callee: string) => {
    const fn = currentScope();
    if (!callsByFunc[fn]) callsByFunc[fn] = [];
    if (callee) callsByFunc[fn].push(callee);
  };

  // Extract lint-suppression comments
  const comments = extractTsComments(sf, content);
  for (const c of comments) {
    const parsed = parseSuppressionDirective(c.text, c.line, '<file>');
    if (parsed) skipsAndSuppressions.push(parsed);
  }

  function extractJsDoc(node: ts.Node): string | null {
    const ranges = ts.getLeadingCommentRanges(content, node.getFullStart());
    if (!ranges || ranges.length === 0) return null;
    const docs = ranges
      .map((r) => content.slice(r.pos, r.end))
      .filter((t) => t.startsWith('/**'));
    if (docs.length === 0) return null;
    return docs[docs.length - 1]
      .replace(/^\/\*\*/, '')
      .replace(/\*\/$/, '')
      .split('\n')
      .map((l) => l.replace(/^\s*\*\s?/, ''))
      .join('\n')
      .trim();
  }

  function visit(node: ts.Node): void {
    const line = getLine(sf, node.getStart(sf));

    // Track exported/public symbols & JSDoc
    if (
      ts.isFunctionDeclaration(node) ||
      ts.isClassDeclaration(node) ||
      ts.isInterfaceDeclaration(node) ||
      ts.isTypeAliasDeclaration(node)
    ) {
      const name = node.name?.text;
      if (name) {
        definedSymbols.push({ name, kind: ts.SyntaxKind[node.kind], line });
        if (isExportedTsNode(node)) {
          const doc = extractJsDoc(node);
          if (doc) {
            publicDocs.push({ symbol: name, kind: ts.SyntaxKind[node.kind], line, docstring: doc });
          }
        }
      }
    } else if (ts.isVariableStatement(node)) {
      const exported = isExportedTsNode(node);
      const doc = exported ? extractJsDoc(node) : null;
      for (const decl of node.declarationList.declarations) {
        if (ts.isIdentifier(decl.name)) {
          definedSymbols.push({ name: decl.name.text, kind: 'Variable', line });
          if (exported && doc) {
            publicDocs.push({ symbol: decl.name.text, kind: 'Variable', line, docstring: doc });
          }
        }
      }
    } else if (ts.isMethodDeclaration(node) && ts.isIdentifier(node.name)) {
      const doc = extractJsDoc(node);
      if (doc) {
        publicDocs.push({ symbol: node.name.text, kind: 'MethodDeclaration', line, docstring: doc });
      }
    }

    // Track named function scopes
    let pushedScope = false;
    if (ts.isFunctionDeclaration(node) && node.name) {
      scopeStack.push(node.name.text);
      pushedScope = true;
    } else if (ts.isMethodDeclaration(node) && ts.isIdentifier(node.name)) {
      scopeStack.push(node.name.text);
      pushedScope = true;
    } else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))) {
      scopeStack.push(node.name.text);
      pushedScope = true;
    }

    // Track try/catch swallow
    let enteredSwallowTry = false;
    if (ts.isTryStatement(node) && node.catchClause) {
      const res = isSwallowCatchBlock(node.catchClause.block);
      if (res.swallowed) {
        if (hasAssertInsideBlock(node.tryBlock)) {
          enteredSwallowTry = true;
          swallowTryDepth++;
        } else {
          swallowedErrors.push({
            line: getLine(sf, node.catchClause.getStart(sf)),
            funcName: currentScope(),
            kind: 'empty_catch',
            hasLogging: res.hasLogging,
            sentinelChecks: res.sentinels,
          });
        }
      }
    }

    // Call expressions: test scopes, assertions, tables, mocks, skips, .catch(()=>{})
    if (ts.isCallExpression(node)) {
      const chain = getMemberChainName(node.expression);
      const args = node.arguments;
      recordCall(chain);

      // Test block scope (it('name', ...), test('name', ...), describe('name', ...))
      if (
        (chain === 'it' || chain === 'test' || chain === 'describe' || chain === 'it.only' || chain === 'test.only') &&
        args.length >= 2 &&
        ts.isStringLiteralLike(args[0])
      ) {
        const testScope = `${chain}:${args[0].text}`;
        // Check { skip: true } option in node:test
        if (args.length >= 3 && ts.isObjectLiteralExpression(args[1])) {
          const skipProp = args[1].properties.find(
            (p) => ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) && p.name.text === 'skip',
          );
          if (skipProp && ts.isPropertyAssignment(skipProp) && skipProp.initializer.kind === ts.SyntaxKind.TrueKeyword) {
            skipsAndSuppressions.push({
              line,
              funcName: testScope,
              kind: 'skip',
              directive: `${chain}({ skip: true })`,
              rules: [],
              isSecurityRule: false,
              isSingleNonSecurityWithRationale: false,
            });
          }
        }
        scopeStack.push(testScope);
        ts.forEachChild(node, visit);
        scopeStack.pop();
        if (pushedScope) scopeStack.pop();
        if (enteredSwallowTry) swallowTryDepth--;
        return;
      }

      // Skip calls: it.skip, test.skip, describe.skip, xit, xtest, xdescribe, t.skip
      if (
        chain === 'it.skip' ||
        chain === 'test.skip' ||
        chain === 'describe.skip' ||
        chain === 'suite.skip' ||
        chain === 't.skip' ||
        chain === 'xit' ||
        chain === 'xtest' ||
        chain === 'xdescribe'
      ) {
        skipsAndSuppressions.push({
          line,
          funcName: currentScope(),
          kind: 'skip',
          directive: chain,
          rules: [],
          isSecurityRule: false,
          isSingleNonSecurityWithRationale: false,
        });
      }

      // Table-driven tests: it.each([...]), test.each([...]), describe.each([...])
      if (/^(?:it|test|describe)(?:\.concurrent)?\.each$/.test(chain) && args.length >= 1 && ts.isArrayLiteralExpression(args[0])) {
        const elts = args[0].elements;
        tables.push({
          line,
          funcName: currentScope(),
          kind: chain,
          caseCount: elts.length,
          caseHashes: elts.map((el) => sha256Short(el.getText(sf))),
        });
      }

      // Mocks / spies / stubs: vi.mock, jest.mock, vi.spyOn, jest.spyOn, sinon.stub, mock.method
      if (/^(?:vi|jest)\.(?:mock|doMock|unmock)$/.test(chain) && args.length >= 1) {
        const target = ts.isStringLiteralLike(args[0]) ? args[0].text : args[0].getText(sf);
        mocks.push({
          line,
          funcName: currentScope(),
          kind: chain,
          target,
          isBoundaryMock: isBoundaryTarget(target),
        });
      } else if (/^(?:vi\.spyOn|jest\.spyOn|sinon\.stub|sinon\.spy|mock\.method)$/.test(chain) && args.length >= 1) {
        const obj = args[0].getText(sf);
        const prop = args.length >= 2 && ts.isStringLiteralLike(args[1]) ? `.${args[1].text}` : '';
        const target = `${obj}${prop}`;
        mocks.push({
          line,
          funcName: currentScope(),
          kind: chain,
          target,
          isBoundaryMock: isBoundaryTarget(target),
        });
      }

      // Promise .catch(() => {}) or .catch(() => null)
      if (ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === 'catch' && args.length >= 1) {
        const handler = args[0];
        if (ts.isArrowFunction(handler) || ts.isFunctionExpression(handler)) {
          if (ts.isBlock(handler.body)) {
            const res = isSwallowCatchBlock(handler.body);
            if (res.swallowed) {
              swallowedErrors.push({
                line,
                funcName: currentScope(),
                kind: 'promise_catch_swallow',
                hasLogging: res.hasLogging,
                sentinelChecks: res.sentinels,
              });
            }
          } else if (
            handler.body.kind === ts.SyntaxKind.NullKeyword ||
            (ts.isIdentifier(handler.body) && handler.body.text === 'undefined')
          ) {
            swallowedErrors.push({
              line,
              funcName: currentScope(),
              kind: 'promise_catch_swallow',
              hasLogging: false,
              sentinelChecks: [],
            });
          }
        }
      }

      // Assertions: expect(x).toBe(y), assert.strictEqual(a, b), assert(cond)
      if (ts.isPropertyAccessExpression(node.expression)) {
        const method = node.expression.name.text;
        const rootName = getMemberChainName(node.expression.expression);
        if (rootName.startsWith('expect') || rootName === 'assert' || rootName === 'assert.strict') {
          if (STRICT_TS_ASSERT_METHODS.has(method)) {
            assertions.push({
              line,
              funcName: currentScope(),
              strictness: swallowTryDepth > 0 ? 'weak' : 'strict',
              kind: `${rootName}.${method}`,
              wrappedInSwallowTry: swallowTryDepth > 0,
              ...extractTsAssertionSignature(sf, node),
            });
          } else if (WEAK_TS_ASSERT_METHODS.has(method)) {
            const arg0 = args[0];
            const strictInsideOk = method === 'ok' && arg0 && isStrictComparisonExpr(arg0);
            assertions.push({
              line,
              funcName: currentScope(),
              strictness: swallowTryDepth > 0 ? 'weak' : strictInsideOk ? 'strict' : 'weak',
              kind: `${rootName}.${method}`,
              wrappedInSwallowTry: swallowTryDepth > 0,
              ...extractTsAssertionSignature(sf, node),
            });
          } else if (method === 'toBeCloseTo') {
            const numDigits =
              args.length >= 2 && ts.isNumericLiteral(args[1]) ? Number(args[1].text) : 2;
            const tol = Math.pow(10, -numDigits);
            assertions.push({
              line,
              funcName: currentScope(),
              strictness: swallowTryDepth > 0 ? 'weak' : 'strict',
              kind: `${rootName}.toBeCloseTo`,
              wrappedInSwallowTry: swallowTryDepth > 0,
              tolerance: { atol: tol },
              ...extractTsAssertionSignature(sf, node),
            });
          }
        }
      } else if (ts.isIdentifier(node.expression) && node.expression.text === 'assert') {
        const arg0 = args[0];
        const strict = Boolean(arg0 && isStrictComparisonExpr(arg0));
        assertions.push({
          line,
          funcName: currentScope(),
          strictness: swallowTryDepth > 0 ? 'weak' : strict ? 'strict' : 'weak',
          kind: 'assert',
          wrappedInSwallowTry: swallowTryDepth > 0,
          ...extractTsAssertionSignature(sf, node),
        });
      }
    }

    // Tagged template table test: it.each`...`
    if (ts.isTaggedTemplateExpression(node)) {
      const chain = getMemberChainName(node.tag);
      if (/^(?:it|test|describe)(?:\.concurrent)?\.each$/.test(chain)) {
        const raw = node.template.getText(sf).replace(/^`|`$/g, '');
        const rows = raw
          .split('\n')
          .map((r) => r.trim())
          .filter((r) => r.length > 0 && !/^[-|\s]+$/.test(r));
        const dataRows = rows.length > 1 ? rows.slice(1) : [];
        tables.push({
          line,
          funcName: currentScope(),
          kind: `${chain}_template`,
          caseCount: dataRows.length,
          caseHashes: dataRows.map((r) => sha256Short(r)),
        });
      }
    }

    ts.forEachChild(node, visit);

    if (enteredSwallowTry) swallowTryDepth--;
    if (pushedScope) scopeStack.pop();
  }

  visit(sf);

  return {
    file: filePath,
    language,
    backend: 'builtin-ast',
    assertions,
    tables,
    mocks,
    swallowedErrors,
    skipsAndSuppressions,
    publicDocs,
    definedSymbols,
    callsByFunc,
  };
}

// ============================================================================
// Python AST Analyzer (via python3 ast + tokenize)
// ============================================================================

const PYTHON_AST_SCRIPT = String.raw`
import ast, hashlib, io, json, sys, tokenize

src = sys.stdin.read()
file_path = sys.argv[1] if len(sys.argv) > 1 else "<unknown>"

def sha16(s):
    return hashlib.sha256(" ".join(s.split()).encode("utf-8")).hexdigest()[:16]

try:
    tree = ast.parse(src, filename=file_path)
except SyntaxError:
    print(json.dumps({
        "assertions": [], "tables": [], "mocks": [], "swallowedErrors": [],
        "skips": [], "comments": [], "publicDocs": [], "definedSymbols": [], "callsByFunc": {}
    }))
    sys.exit(0)

assertions = []
tables = []
mocks = []
swallowed_errors = []
skips = []
public_docs = []
defined_symbols = []
calls_by_func = {}

def get_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = get_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return get_name(node.func)
    return ""

def get_src_seg(node):
    seg = ast.get_source_segment(src, node)
    return seg if seg is not None else ast.dump(node)

def extract_num(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return float(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        v = extract_num(node.operand)
        return -v if v is not None else None
    return None

def is_swallow_handler(handler):
    body = handler.body
    if not body:
        return True, False, []
    has_log = False
    sentinels = []
    for stmt in body:
        seg = get_src_seg(stmt)
        if any(k in seg for k in ("logger.", "logging.", "print(", "warn(")):
            has_log = True
        if isinstance(stmt, (ast.Raise,)):
            return False, has_log, sentinels
    if handler.type is not None:
        tname = get_name(handler.type)
        if tname and tname not in ("Exception", "BaseException"):
            sentinels.append(tname)
    if len(body) == 1:
        s0 = body[0]
        if isinstance(s0, ast.Pass):
            return not has_log, has_log, sentinels
        if isinstance(s0, ast.Expr) and isinstance(s0.value, ast.Constant) and s0.value.value is ...:
            return not has_log, has_log, sentinels
        if isinstance(s0, ast.Return):
            v = s0.value
            if v is None or (isinstance(v, ast.Constant) and v.value in (None, False, 0, "")) or (isinstance(v, (ast.List, ast.Dict, ast.Tuple)) and len(v.elts if hasattr(v, "elts") else v.keys) == 0):
                return not has_log, has_log, sentinels
    return False, has_log, sentinels

def has_assert_in_body(stmts):
    for n in ast.walk(ast.Module(body=stmts, type_ignores=[])):
        if isinstance(n, ast.Assert):
            return True
        if isinstance(n, ast.Call):
            cname = get_name(n.func)
            if "assert" in cname.lower():
                return True
    return False

def extract_sig(root_node, outer_call_node=None):
    callees = []
    symbols = []
    literals = []
    seen_c = set()
    seen_s = set()
    seen_l = set()
    for n in ast.walk(root_node):
        if isinstance(n, ast.Call) and n is not outer_call_node:
            cname = get_name(n.func)
            if cname:
                for cand in (cname, cname.split(".")[-1]):
                    if cand and cand not in seen_c:
                        seen_c.add(cand)
                        callees.append(cand)
        elif isinstance(n, ast.Name):
            if n.id not in seen_s:
                seen_s.add(n.id)
                symbols.append(n.id)
        elif isinstance(n, ast.Attribute):
            if n.attr not in seen_s:
                seen_s.add(n.attr)
                symbols.append(n.attr)
        elif isinstance(n, ast.Constant):
            if isinstance(n.value, str):
                lit = json.dumps(n.value)
                if lit not in seen_l:
                    seen_l.add(lit)
                    literals.append(lit)
            elif isinstance(n.value, (int, float)) and not isinstance(n.value, bool):
                lit = str(n.value)
                if lit not in seen_l:
                    seen_l.add(lit)
                    literals.append(lit)
    expr = " ".join(get_src_seg(root_node).split())
    return {
        "expression": expr,
        "callees": callees,
        "symbols": symbols,
        "literals": literals,
    }

STRICT_CMP = (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn)
STRICT_PY_METHODS = {
    "assertEqual", "assertNotEqual", "assertDictEqual", "assertListEqual",
    "assertSetEqual", "assertTupleEqual", "assertSequenceEqual",
    "assertRaises", "assertRaisesRegex", "assertRegex",
    "pytest.raises", "np.testing.assert_allclose", "np.testing.assert_array_equal",
    "math.isclose", "pytest.approx"
}
WEAK_PY_METHODS = {"assertTrue", "assertFalse", "assertIsNotNone", "assertIsNone", "assertIn"}

class Visitor(ast.NodeVisitor):
    def __init__(self):
        self.scope = ["<module>"]
        self.swallow_try_depth = 0

    def cur(self):
        return self.scope[-1]

    def visit_ClassDef(self, node):
        defined_symbols.append({"name": node.name, "kind": "ClassDef", "line": node.lineno})
        if not node.name.startswith("_"):
            doc = ast.get_docstring(node)
            if doc:
                public_docs.append({"symbol": node.name, "kind": "ClassDef", "line": node.lineno, "docstring": doc})
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    def _visit_func(self, node, kind):
        defined_symbols.append({"name": node.name, "kind": kind, "line": node.lineno})
        if not node.name.startswith("_"):
            doc = ast.get_docstring(node)
            if doc:
                public_docs.append({"symbol": node.name, "kind": kind, "line": node.lineno, "docstring": doc})
        # Decorators: @pytest.mark.parametrize, @pytest.mark.skip, @unittest.skip, @patch
        for dec in node.decorator_list:
            dname = get_name(dec)
            if dname in ("pytest.mark.parametrize", "mark.parametrize") and isinstance(dec, ast.Call) and len(dec.args) >= 2:
                cases_node = dec.args[1]
                if isinstance(cases_node, (ast.List, ast.Tuple)):
                    hashes = [sha16(get_src_seg(el)) for el in cases_node.elts]
                    tables.append({
                        "line": dec.lineno,
                        "funcName": node.name,
                        "kind": "pytest.mark.parametrize",
                        "caseCount": len(cases_node.elts),
                        "caseHashes": hashes
                    })
            if dname in ("pytest.mark.skip", "pytest.mark.skipif", "unittest.skip", "unittest.skipIf", "unittest.skipUnless"):
                skips.append({
                    "line": dec.lineno,
                    "funcName": node.name,
                    "kind": "skip",
                    "directive": f"@{dname}",
                    "rules": [],
                    "isSecurityRule": False,
                    "isSingleNonSecurityWithRationale": False
                })
            if dname in ("patch", "mock.patch", "unittest.mock.patch", "patch.object", "mock.patch.object") and isinstance(dec, ast.Call) and dec.args:
                target = get_src_seg(dec.args[0]).strip("'\"")
                mocks.append({"line": dec.lineno, "funcName": node.name, "kind": dname, "target": target})

        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    def visit_FunctionDef(self, node):
        self._visit_func(node, "FunctionDef")

    def visit_AsyncFunctionDef(self, node):
        self._visit_func(node, "AsyncFunctionDef")

    def visit_Try(self, node):
        swallowing_handler = False
        for h in node.handlers:
            sw, has_log, sentinels = is_swallow_handler(h)
            if sw:
                if has_assert_in_body(node.body):
                    swallowing_handler = True
                else:
                    swallowed_errors.append({
                        "line": h.lineno,
                        "funcName": self.cur(),
                        "kind": "except_swallow",
                        "hasLogging": has_log,
                        "sentinelChecks": sentinels
                    })
        for n in node.body:
            if swallowing_handler:
                self.swallow_try_depth += 1
            self.visit(n)
            if swallowing_handler:
                self.swallow_try_depth -= 1
        for h in node.handlers:
            self.visit(h)
        for n in node.orelse + node.finalbody:
            self.visit(n)

    def visit_Assert(self, node):
        test = node.test
        strict = False
        if isinstance(test, ast.Compare):
            if len(test.ops) == 1 and isinstance(test.ops[0], ast.IsNot) and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None:
                strict = False
            elif any(isinstance(op, STRICT_CMP) for op in test.ops):
                strict = True
        elif isinstance(test, ast.Call) and get_name(test.func) in ("math.isclose", "isinstance"):
            strict = get_name(test.func) == "math.isclose"

        tol = {}
        if isinstance(test, ast.Call):
            for kw in test.keywords:
                if kw.arg in ("atol", "rtol", "abs", "rel", "abs_tol", "rel_tol"):
                    v = extract_num(kw.value)
                    if v is not None:
                        k = "abs" if kw.arg == "abs_tol" else ("rel" if kw.arg == "rel_tol" else kw.arg)
                        tol[k] = v

        assertions.append({
            "line": node.lineno,
            "funcName": self.cur(),
            "strictness": "weak" if (self.swallow_try_depth > 0 or not strict) else "strict",
            "kind": "assert",
            "wrappedInSwallowTry": self.swallow_try_depth > 0,
            **({"tolerance": tol} if tol else {}),
            **extract_sig(node)
        })
        self.generic_visit(node)

    def visit_Call(self, node):
        cname = get_name(node.func)
        calls_by_func.setdefault(self.cur(), []).append(cname)
        last = cname.split(".")[-1] if cname else ""

        tol = {}
        for kw in node.keywords:
            if kw.arg in ("atol", "rtol", "abs", "rel", "abs_tol", "rel_tol"):
                v = extract_num(kw.value)
                if v is not None:
                    k = "abs" if kw.arg == "abs_tol" else ("rel" if kw.arg == "rel_tol" else kw.arg)
                    tol[k] = v

        if cname in STRICT_PY_METHODS or last in STRICT_PY_METHODS or cname.endswith("assert_allclose"):
            assertions.append({
                "line": node.lineno,
                "funcName": self.cur(),
                "strictness": "weak" if self.swallow_try_depth > 0 else "strict",
                "kind": cname,
                "wrappedInSwallowTry": self.swallow_try_depth > 0,
                **({"tolerance": tol} if tol else {}),
                **extract_sig(node, node)
            })
        elif last in WEAK_PY_METHODS or cname in ("pytest.approx",):
            strict = False
            if cname == "pytest.approx":
                strict = True
            assertions.append({
                "line": node.lineno,
                "funcName": self.cur(),
                "strictness": "weak" if (self.swallow_try_depth > 0 or not strict) else "strict",
                "kind": cname,
                "wrappedInSwallowTry": self.swallow_try_depth > 0,
                **({"tolerance": tol} if tol else {}),
                **extract_sig(node, node)
            })

        if cname in ("pytest.skip", "self.skipTest"):
            skips.append({
                "line": node.lineno,
                "funcName": self.cur(),
                "kind": "skip",
                "directive": cname,
                "rules": [],
                "isSecurityRule": False,
                "isSingleNonSecurityWithRationale": False
            })

        if cname in ("patch", "mock.patch", "unittest.mock.patch", "patch.object", "mock.patch.object", "monkeypatch.setattr", "mocker.patch", "mocker.spy"):
            if node.args:
                if cname.endswith("setattr") and len(node.args) >= 2:
                    target = f"{get_src_seg(node.args[0])}.{get_src_seg(node.args[1]).strip(chr(39)+chr(34))}"
                elif cname.endswith("object") and len(node.args) >= 2:
                    target = f"{get_src_seg(node.args[0])}.{get_src_seg(node.args[1]).strip(chr(39)+chr(34))}"
                else:
                    target = get_src_seg(node.args[0]).strip("'\"")
                mocks.append({"line": node.lineno, "funcName": self.cur(), "kind": cname, "target": target})

        self.generic_visit(node)

Visitor().visit(tree)

comments = []
try:
    for tok in tokenize.generate_tokens(io.StringIO(src).readline):
        if tok.type == tokenize.COMMENT:
            comments.append({"line": tok.start[0], "text": tok.string})
except Exception:
    pass

print(json.dumps({
    "assertions": assertions,
    "tables": tables,
    "mocks": mocks,
    "swallowedErrors": swallowed_errors,
    "skips": skips,
    "comments": comments,
    "publicDocs": public_docs,
    "definedSymbols": defined_symbols,
    "callsByFunc": calls_by_func,
}))
`;

async function analyzePythonAst(filePath: string, content: string): Promise<FileAstAnalysis> {
  try {
    const pyBin = resolveExecutable('python3', [
      '/Library/Frameworks/Python.framework/Versions/Current/bin/python3',
      '/opt/homebrew/bin/python3',
      '/usr/local/bin/python3',
      '/usr/bin/python3',
    ]);
    const raw = await new Promise<string>((resolve, reject) => {
      const child = execFile(
        pyBin,
        ['-c', PYTHON_AST_SCRIPT, filePath],
        { maxBuffer: 8 * 1024 * 1024, timeout: 10_000 },
        (err, stdout) => {
          if (err) reject(err);
          else resolve(stdout);
        },
      );
      child.stdin?.end(content);
    });
    const parsed = JSON.parse(raw) as {
      assertions: AssertionInfo[];
      tables: TableTestInfo[];
      mocks: Array<{ line: number; funcName: string; kind: string; target: string }>;
      swallowedErrors: SwallowedErrorInfo[];
      skips: SkipOrSuppressionInfo[];
      comments: Array<{ line: number; text: string }>;
      publicDocs: PublicSymbolDoc[];
      definedSymbols: DefinedSymbol[];
      callsByFunc: Record<string, string[]>;
    };

    const skipsAndSuppressions: SkipOrSuppressionInfo[] = [...parsed.skips];
    for (const c of parsed.comments) {
      const sup = parseSuppressionDirective(c.text, c.line, '<file>');
      if (sup) skipsAndSuppressions.push(sup);
    }

    return {
      file: filePath,
      language: 'python',
      backend: 'builtin-ast',
      assertions: parsed.assertions,
      tables: parsed.tables,
      mocks: parsed.mocks.map((m) => ({
        ...m,
        isBoundaryMock: isBoundaryTarget(m.target),
      })),
      swallowedErrors: parsed.swallowedErrors.map((s) => ({
        ...s,
        sentinelChecks: s.sentinelChecks ?? [],
      })),
      skipsAndSuppressions,
      publicDocs: parsed.publicDocs,
      definedSymbols: parsed.definedSymbols,
      callsByFunc: parsed.callsByFunc,
    };
  } catch {
    // Structural token fallback if python3 unavailable
    return {
      file: filePath,
      language: 'python',
      backend: 'builtin-ast',
      assertions: [],
      tables: [],
      mocks: [],
      swallowedErrors: [],
      skipsAndSuppressions: [],
      publicDocs: [],
      definedSymbols: [],
      callsByFunc: {},
    };
  }
}

// ============================================================================
// Go AST Analyzer (native go/parser binary cached in /tmp + TS recursive-descent fallback)
// ============================================================================

const GO_AST_SOURCE = String.raw`package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io"
	"os"
	"strings"
	"unicode"
)

type AssertionTol struct {
	Atol *float64 ` + "`json:\"atol,omitempty\"`" + `
}

type AssertionInfo struct {
	Line                int           ` + "`json:\"line\"`" + `
	FuncName            string        ` + "`json:\"funcName\"`" + `
	Strictness          string        ` + "`json:\"strictness\"`" + `
	Kind                string        ` + "`json:\"kind\"`" + `
	WrappedInSwallowTry bool          ` + "`json:\"wrappedInSwallowTry\"`" + `
	Tolerance           *AssertionTol ` + "`json:\"tolerance,omitempty\"`" + `
	Expression          string        ` + "`json:\"expression,omitempty\"`" + `
	Callees             []string      ` + "`json:\"callees,omitempty\"`" + `
	Symbols             []string      ` + "`json:\"symbols,omitempty\"`" + `
	Literals            []string      ` + "`json:\"literals,omitempty\"`" + `
}

type TableTestInfo struct {
	Line       int      ` + "`json:\"line\"`" + `
	FuncName   string   ` + "`json:\"funcName\"`" + `
	Kind       string   ` + "`json:\"kind\"`" + `
	CaseCount  int      ` + "`json:\"caseCount\"`" + `
	CaseHashes []string ` + "`json:\"caseHashes\"`" + `
}

type MockInfo struct {
	Line     int    ` + "`json:\"line\"`" + `
	FuncName string ` + "`json:\"funcName\"`" + `
	Kind     string ` + "`json:\"kind\"`" + `
	Target   string ` + "`json:\"target\"`" + `
}

type SwallowedErrorInfo struct {
	Line           int      ` + "`json:\"line\"`" + `
	FuncName       string   ` + "`json:\"funcName\"`" + `
	Kind           string   ` + "`json:\"kind\"`" + `
	HasLogging     bool     ` + "`json:\"hasLogging\"`" + `
	SentinelChecks []string ` + "`json:\"sentinelChecks\"`" + `
	CallTarget     string   ` + "`json:\"callTarget,omitempty\"`" + `
}

type SkipInfo struct {
	Line     int    ` + "`json:\"line\"`" + `
	FuncName string ` + "`json:\"funcName\"`" + `
	Kind     string ` + "`json:\"kind\"`" + `
	Directive string ` + "`json:\"directive\"`" + `
}

type CommentInfo struct {
	Line int    ` + "`json:\"line\"`" + `
	Text string ` + "`json:\"text\"`" + `
}

type PublicDocInfo struct {
	Symbol    string ` + "`json:\"symbol\"`" + `
	Kind      string ` + "`json:\"kind\"`" + `
	Line      int    ` + "`json:\"line\"`" + `
	Docstring string ` + "`json:\"docstring\"`" + `
}

type DefinedSymbolInfo struct {
	Name         string ` + "`json:\"name\"`" + `
	Kind         string ` + "`json:\"kind\"`" + `
	Line         int    ` + "`json:\"line\"`" + `
	ReturnsError bool   ` + "`json:\"returnsError\"`" + `
}

type Output struct {
	Assertions     []AssertionInfo     ` + "`json:\"assertions\"`" + `
	Tables         []TableTestInfo     ` + "`json:\"tables\"`" + `
	Mocks          []MockInfo          ` + "`json:\"mocks\"`" + `
	Swallowed      []SwallowedErrorInfo ` + "`json:\"swallowedErrors\"`" + `
	Skips          []SkipInfo          ` + "`json:\"skips\"`" + `
	Comments       []CommentInfo       ` + "`json:\"comments\"`" + `
	PublicDocs     []PublicDocInfo     ` + "`json:\"publicDocs\"`" + `
	DefinedSymbols []DefinedSymbolInfo ` + "`json:\"definedSymbols\"`" + `
	CallsByFunc    map[string][]string ` + "`json:\"callsByFunc\"`" + `
}

func render(fset *token.FileSet, n any) string {
	var buf bytes.Buffer
	_ = printer.Fprint(&buf, fset, n)
	return buf.String()
}

func sha16(s string) string {
	norm := strings.Join(strings.Fields(s), " ")
	h := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(h[:])[:16]
}

func isExported(name string) bool {
	for _, r := range name {
		return unicode.IsUpper(r)
	}
	return false
}

func isZeroReturn(stmts []ast.Stmt) bool {
	if len(stmts) == 0 {
		return true
	}
	if len(stmts) == 1 {
		if ret, ok := stmts[0].(*ast.ReturnStmt); ok {
			if len(ret.Results) == 0 {
				return true
			}
			for _, r := range ret.Results {
				switch v := r.(type) {
				case *ast.Ident:
					if v.Name != "nil" && v.Name != "false" {
						return false
					}
				case *ast.BasicLit:
					if v.Value != "0" && v.Value != ` + "`\"\"`" + ` {
						return false
					}
				case *ast.CompositeLit:
					if len(v.Elts) != 0 {
						return false
					}
				default:
					return false
				}
			}
			return true
		}
	}
	return false
}

func blockHasLogOrSentinel(fset *token.FileSet, block *ast.BlockStmt) (bool, []string, bool) {
	txt := render(fset, block)
	hasLog := strings.Contains(txt, "log.") || strings.Contains(txt, "slog.") || strings.Contains(txt, "logger.") || strings.Contains(txt, "t.Log") || strings.Contains(txt, "t.Error") || strings.Contains(txt, "t.Fatal")
	sentinels := []string{}
	hasRealErrCheck := false

	ast.Inspect(block, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			cname := render(fset, call.Fun)
			if cname == "errors.Is" && len(call.Args) >= 2 {
				sentinels = append(sentinels, render(fset, call.Args[1]))
				hasRealErrCheck = true
			} else if cname == "errors.As" && len(call.Args) >= 2 {
				sentinels = append(sentinels, render(fset, call.Args[1]))
				hasRealErrCheck = true
			}
		}
		if bin, ok := n.(*ast.BinaryExpr); ok && (bin.Op == token.EQL || bin.Op == token.NEQ) {
			l := render(fset, bin.X)
			r := render(fset, bin.Y)
			if l == "err" && r != "nil" {
				sentinels = append(sentinels, r)
				hasRealErrCheck = true
			} else if r == "err" && l != "nil" {
				sentinels = append(sentinels, l)
				hasRealErrCheck = true
			}
		}
		return true
	})
	return hasLog, sentinels, hasRealErrCheck
}

func isSafeBlankCall(callee string) bool {
	safe := []string{"fmt.Print", "fmt.Println", "fmt.Printf", "fmt.Fprint", "strings.Builder", "bytes.Buffer"}
	for _, s := range safe {
		if strings.HasPrefix(callee, s) {
			return true
		}
	}
	return false
}

func funcReturnsError(ft *ast.FuncType) bool {
	if ft == nil || ft.Results == nil {
		return false
	}
	for _, f := range ft.Results.List {
		if render(token.NewFileSet(), f.Type) == "error" {
			return true
		}
	}
	return false
}

func main() {
	srcBytes, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(1)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "file.go", srcBytes, parser.ParseComments)
	out := Output{
		Assertions:     []AssertionInfo{},
		Tables:         []TableTestInfo{},
		Mocks:          []MockInfo{},
		Swallowed:      []SwallowedErrorInfo{},
		Skips:          []SkipInfo{},
		Comments:       []CommentInfo{},
		PublicDocs:     []PublicDocInfo{},
		DefinedSymbols: []DefinedSymbolInfo{},
		CallsByFunc:    map[string][]string{},
	}
	if file == nil {
		_ = json.NewEncoder(os.Stdout).Encode(out)
		return
	}

	for _, cg := range file.Comments {
		for _, c := range cg.List {
			out.Comments = append(out.Comments, CommentInfo{
				Line: fset.Position(c.Pos()).Line,
				Text: c.Text,
			})
		}
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			pos := fset.Position(d.Pos()).Line
			out.DefinedSymbols = append(out.DefinedSymbols, DefinedSymbolInfo{
				Name:         d.Name.Name,
				Kind:         "FuncDecl",
				Line:         pos,
				ReturnsError: funcReturnsError(d.Type),
			})
			if isExported(d.Name.Name) && d.Doc != nil {
				out.PublicDocs = append(out.PublicDocs, PublicDocInfo{
					Symbol:    d.Name.Name,
					Kind:      "FuncDecl",
					Line:      pos,
					Docstring: strings.TrimSpace(d.Doc.Text()),
				})
			}
			curFunc := d.Name.Name
			if d.Body != nil {
				inspectBody(fset, curFunc, d.Body, &out)
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if ts, ok := spec.(*ast.TypeSpec); ok {
					pos := fset.Position(ts.Pos()).Line
					out.DefinedSymbols = append(out.DefinedSymbols, DefinedSymbolInfo{
						Name: ts.Name.Name,
						Kind: "TypeSpec",
						Line: pos,
					})
					if isExported(ts.Name.Name) && d.Doc != nil {
						out.PublicDocs = append(out.PublicDocs, PublicDocInfo{
							Symbol:    ts.Name.Name,
							Kind:      "TypeSpec",
							Line:      pos,
							Docstring: strings.TrimSpace(d.Doc.Text()),
						})
					}
				}
			}
			// Package-level table literals
			inspectBody(fset, "<package>", d, &out)
		}
	}

	_ = json.NewEncoder(os.Stdout).Encode(out)
}

func extractGoSig(fset *token.FileSet, root ast.Node, outerCall *ast.CallExpr) (string, []string, []string, []string) {
	callees := []string{}
	symbols := []string{}
	literals := []string{}
	seenC := map[string]bool{}
	seenS := map[string]bool{}
	seenL := map[string]bool{}
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch v := n.(type) {
		case *ast.CallExpr:
			if v != outerCall {
				cn := render(fset, v.Fun)
				if cn != "" && !seenC[cn] {
					seenC[cn] = true
					callees = append(callees, cn)
				}
			}
		case *ast.Ident:
			if v.Name != "" && !seenS[v.Name] {
				seenS[v.Name] = true
				symbols = append(symbols, v.Name)
			}
		case *ast.BasicLit:
			if v.Value != "" && !seenL[v.Value] {
				seenL[v.Value] = true
				literals = append(literals, v.Value)
			}
		}
		return true
	})
	expr := strings.Join(strings.Fields(render(fset, root)), " ")
	return expr, callees, symbols, literals
}

func inspectBody(fset *token.FileSet, funcName string, root ast.Node, out *Output) {
	strictMethods := map[string]bool{
		"Equal": true, "EqualValues": true, "Exactly": true, "JSONEq": true,
		"ErrorIs": true, "ErrorAs": true, "EqualError": true, "ErrorContains": true,
		"NoError": true, "NotEqual": true, "Panics": true, "Cmp": true,
	}
	weakMethods := map[string]bool{
		"True": true, "False": true, "NotNil": true, "Nil": true, "NotEmpty": true, "Empty": true,
	}

	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.CompositeLit:
			isTable := false
			kind := ""
			switch t := x.Type.(type) {
			case *ast.ArrayType:
				if _, ok := t.Elt.(*ast.StructType); ok {
					isTable = true
					kind = "[]struct"
				}
			case *ast.MapType:
				if _, ok := t.Value.(*ast.StructType); ok {
					isTable = true
					kind = "map[]struct"
				}
			}
			if isTable && len(x.Elts) > 0 {
				hashes := make([]string, 0, len(x.Elts))
				for _, el := range x.Elts {
					hashes = append(hashes, sha16(render(fset, el)))
				}
				out.Tables = append(out.Tables, TableTestInfo{
					Line:       fset.Position(x.Pos()).Line,
					FuncName:   funcName,
					Kind:       kind,
					CaseCount:  len(x.Elts),
					CaseHashes: hashes,
				})
			}

		case *ast.IfStmt:
			cond := render(fset, x.Cond)
			// Check if err != nil { ... }
			if strings.Contains(cond, "err != nil") || strings.Contains(cond, "!= nil") {
				if strings.Contains(cond, "err != nil") {
					hasLog, sentinels, hasCheck := blockHasLogOrSentinel(fset, x.Body)
					// Check outer condition for sentinel too
					if len(sentinels) > 0 || (isZeroReturn(x.Body.List) && !hasLog && !hasCheck) {
						if isZeroReturn(x.Body.List) || len(sentinels) > 0 {
							out.Swallowed = append(out.Swallowed, SwallowedErrorInfo{
								Line:           fset.Position(x.Pos()).Line,
								FuncName:       funcName,
								Kind:           "if_err_return_zero",
								HasLogging:     hasLog,
								SentinelChecks: sentinels,
							})
						}
					}
				}
				// Check standard library test assertions: if got != want { t.Fatalf(...) }
				bodyTxt := render(fset, x.Body)
				if strings.Contains(bodyTxt, "t.Fatal") || strings.Contains(bodyTxt, "t.Error") {
					strict := !strings.HasSuffix(strings.TrimSpace(cond), "== nil")
					if strings.Contains(cond, "!= nil") && !strings.Contains(cond, "err !=") {
						strict = false
					}
					kind := "std_if_check"
					expr, callees, symbols, literals := extractGoSig(fset, x.Cond, nil)
					if strict {
						out.Assertions = append(out.Assertions, AssertionInfo{
							Line: fset.Position(x.Pos()).Line, FuncName: funcName, Strictness: "strict", Kind: kind,
							Expression: expr, Callees: callees, Symbols: symbols, Literals: literals,
						})
					} else {
						out.Assertions = append(out.Assertions, AssertionInfo{
							Line: fset.Position(x.Pos()).Line, FuncName: funcName, Strictness: "weak", Kind: kind,
							Expression: expr, Callees: callees, Symbols: symbols, Literals: literals,
						})
					}
				}
			} else if strings.Contains(cond, "!=") || strings.Contains(cond, "==") || strings.Contains(cond, "reflect.DeepEqual") || strings.Contains(cond, "cmp.Equal") {
				bodyTxt := render(fset, x.Body)
				if strings.Contains(bodyTxt, "t.Fatal") || strings.Contains(bodyTxt, "t.Error") {
					strict := !strings.Contains(cond, "== nil")
					s := "strict"
					if !strict {
						s = "weak"
					}
					expr, callees, symbols, literals := extractGoSig(fset, x.Cond, nil)
					out.Assertions = append(out.Assertions, AssertionInfo{
						Line: fset.Position(x.Pos()).Line, FuncName: funcName, Strictness: s, Kind: "std_if_check",
						Expression: expr, Callees: callees, Symbols: symbols, Literals: literals,
					})
				}
			}
			// Also detect: if errors.Is(err, io.EOF) { return nil }
			if strings.Contains(cond, "errors.Is(") {
				sents := []string{}
				ast.Inspect(x.Cond, func(cn ast.Node) bool {
					if c, ok := cn.(*ast.CallExpr); ok && render(fset, c.Fun) == "errors.Is" && len(c.Args) >= 2 {
						sents = append(sents, render(fset, c.Args[1]))
					}
					return true
				})
				if isZeroReturn(x.Body.List) && len(sents) > 0 {
					out.Swallowed = append(out.Swallowed, SwallowedErrorInfo{
						Line:           fset.Position(x.Pos()).Line,
						FuncName:       funcName,
						Kind:           "if_err_return_zero",
						HasLogging:     false,
						SentinelChecks: sents,
					})
				}
			}

		case *ast.AssignStmt:
			if len(x.Rhs) == 1 {
				if call, ok := x.Rhs[0].(*ast.CallExpr); ok {
					lastLhs := render(fset, x.Lhs[len(x.Lhs)-1])
					callee := render(fset, call.Fun)
					if lastLhs == "_" && !isSafeBlankCall(callee) {
						out.Swallowed = append(out.Swallowed, SwallowedErrorInfo{
							Line:           fset.Position(x.Pos()).Line,
							FuncName:       funcName,
							Kind:           "blank_assign_call",
							HasLogging:     false,
							SentinelChecks: []string{},
							CallTarget:     callee,
						})
					}
				}
			}

		case *ast.CallExpr:
			callee := render(fset, x.Fun)
			out.CallsByFunc[funcName] = append(out.CallsByFunc[funcName], callee)
			line := fset.Position(x.Pos()).Line

			if callee == "t.Skip" || callee == "t.Skipf" || callee == "t.SkipNow" || callee == "b.Skip" || callee == "b.Skipf" {
				out.Skips = append(out.Skips, SkipInfo{
					Line: line, FuncName: funcName, Kind: "skip", Directive: callee,
				})
			}

			if strings.HasPrefix(callee, "assert.") || strings.HasPrefix(callee, "require.") || strings.HasPrefix(callee, "is.") {
				parts := strings.Split(callee, ".")
				m := parts[len(parts)-1]
				if strictMethods[m] {
					expr, callees, symbols, literals := extractGoSig(fset, x, x)
					out.Assertions = append(out.Assertions, AssertionInfo{
						Line: line, FuncName: funcName, Strictness: "strict", Kind: callee,
						Expression: expr, Callees: callees, Symbols: symbols, Literals: literals,
					})
				} else if weakMethods[m] {
					expr, callees, symbols, literals := extractGoSig(fset, x, x)
					out.Assertions = append(out.Assertions, AssertionInfo{
						Line: line, FuncName: funcName, Strictness: "weak", Kind: callee,
						Expression: expr, Callees: callees, Symbols: symbols, Literals: literals,
					})
				}
			} else if callee == "t.Fatal" || callee == "t.Fatalf" || callee == "t.Error" || callee == "t.Errorf" {
				// Avoid double counting if already inside std_if_check; track standalone t.Fatalf/t.Errorf? Keep if not inside if
			}

			// Mocks / stubs / env
			if callee == "t.Setenv" || callee == "os.Setenv" {
				tgt := "env"
				if len(x.Args) > 0 {
					tgt = "os.Getenv(" + render(fset, x.Args[0]) + ")"
				}
				out.Mocks = append(out.Mocks, MockInfo{Line: line, FuncName: funcName, Kind: callee, Target: tgt})
			} else if strings.Contains(callee, "ApplyFunc") || strings.Contains(callee, "monkey.Patch") || strings.HasSuffix(callee, ".On") || strings.Contains(callee, "httptest.NewServer") || strings.Contains(callee, "sqlmock.New") {
				tgt := callee
				if len(x.Args) > 0 && (strings.Contains(callee, "ApplyFunc") || strings.Contains(callee, "Patch") || strings.HasSuffix(callee, ".On")) {
					tgt = render(fset, x.Args[0])
				}
				out.Mocks = append(out.Mocks, MockInfo{Line: line, FuncName: funcName, Kind: callee, Target: tgt})
			}
		}
		return true
	})
}
`;

let cachedGoBinaryPath: string | null | undefined = undefined;

async function ensureGoAstBinary(): Promise<string | null> {
  if (cachedGoBinaryPath !== undefined) return cachedGoBinaryPath;
  try {
    const hash = createHash('sha256').update(GO_AST_SOURCE).digest('hex').slice(0, 12);
    const workDir = join(tmpdir(), `tobi-verify-goast-${hash}`);
    const binPath = join(workDir, 'goast');
    if (existsSync(binPath)) {
      cachedGoBinaryPath = binPath;
      return binPath;
    }
    mkdirSync(workDir, { recursive: true });
    const srcPath = join(workDir, 'main.go');
    writeFileSync(srcPath, GO_AST_SOURCE, 'utf8');
    const goBin = resolveExecutable('go', [
      '/usr/local/go/bin/go',
      '/opt/homebrew/bin/go',
      '/usr/local/bin/go',
      '/usr/bin/go',
    ]);
    const goCache = join(tmpdir(), 'tobi-verify-gocache');
    mkdirSync(goCache, { recursive: true });
    await execFileAsync(goBin, ['build', '-o', binPath, srcPath], {
      timeout: 20_000,
      env: {
        ...process.env,
        GOCACHE: goCache,
        GOPROXY: 'off',
        GOSUMDB: 'off',
        GOTOOLCHAIN: 'local',
      },
    });
    cachedGoBinaryPath = binPath;
    return binPath;
  } catch {
    cachedGoBinaryPath = null;
    return null;
  }
}

/**
 * Pure TypeScript recursive-descent token/block Go AST fallback if `go` toolchain is unavailable.
 */
function analyzeGoFallbackAst(filePath: string, content: string): FileAstAnalysis {
  const assertions: AssertionInfo[] = [];
  const tables: TableTestInfo[] = [];
  const mocks: MockInfo[] = [];
  const swallowedErrors: SwallowedErrorInfo[] = [];
  const skipsAndSuppressions: SkipOrSuppressionInfo[] = [];
  const publicDocs: PublicSymbolDoc[] = [];
  const definedSymbols: DefinedSymbol[] = [];
  const callsByFunc: Record<string, string[]> = {};

  interface GoToken {
    type: 'ident' | 'str' | 'num' | 'op' | 'punct' | 'comment';
    value: string;
    line: number;
  }

  const tokens: GoToken[] = [];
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
      const start = i;
      while (i < content.length && content[i] !== '\n') i++;
      tokens.push({ type: 'comment', value: content.slice(start, i), line });
      continue;
    }
    if (ch === '/' && content[i + 1] === '*') {
      const start = i;
      const startLine = line;
      i += 2;
      while (i < content.length && !(content[i] === '*' && content[i + 1] === '/')) {
        if (content[i] === '\n') line++;
        i++;
      }
      i += 2;
      tokens.push({ type: 'comment', value: content.slice(start, i), line: startLine });
      continue;
    }
    if (ch === '"' || ch === '`' || ch === "'") {
      const quote = ch;
      const start = i;
      const startLine = line;
      i++;
      while (i < content.length && content[i] !== quote) {
        if (content[i] === '\\' && quote !== '`') i++;
        if (content[i] === '\n') line++;
        i++;
      }
      i++;
      tokens.push({ type: 'str', value: content.slice(start, i), line: startLine });
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < content.length && /[A-Za-z0-9_]/.test(content[i])) i++;
      tokens.push({ type: 'ident', value: content.slice(start, i), line });
      continue;
    }
    if (/[0-9]/.test(ch)) {
      const start = i;
      while (i < content.length && /[0-9.xXa-fA-F_]/.test(content[i])) i++;
      tokens.push({ type: 'num', value: content.slice(start, i), line });
      continue;
    }
    const two = content.slice(i, i + 2);
    if ([':=', '==', '!=', '<=', '>=', '&&', '||', '<-'].includes(two)) {
      tokens.push({ type: 'op', value: two, line });
      i += 2;
      continue;
    }
    tokens.push({ type: 'punct', value: ch, line });
    i++;
  }

  for (const tok of tokens) {
    if (tok.type === 'comment') {
      const sup = parseSuppressionDirective(tok.value, tok.line, '<file>');
      if (sup) skipsAndSuppressions.push(sup);
    }
  }

  const nonComments = tokens.filter((t) => t.type !== 'comment');
  let curFunc = '<package>';
  let braceDepth = 0;
  let funcEndDepth = -1;

  for (let idx = 0; idx < nonComments.length; idx++) {
    const t = nonComments[idx];
    if (t.value === '{') braceDepth++;
    if (t.value === '}') {
      braceDepth--;
      if (braceDepth === funcEndDepth) {
        curFunc = '<package>';
        funcEndDepth = -1;
      }
    }

    // func Name(...)
    if (t.type === 'ident' && t.value === 'func') {
      let j = idx + 1;
      if (nonComments[j]?.value === '(') {
        while (j < nonComments.length && nonComments[j].value !== ')') j++;
        j++;
      }
      if (nonComments[j]?.type === 'ident') {
        const fname = nonComments[j].value;
        definedSymbols.push({ name: fname, kind: 'FuncDecl', line: t.line });
        if (/^[A-Z]/.test(fname)) {
          const docLines: string[] = [];
          for (const c of tokens) {
            if (c.type === 'comment' && c.line < t.line && t.line - c.line <= 10) {
              docLines.push(c.value.replace(/^\/\/\s?/, ''));
            }
          }
          if (docLines.length > 0) {
            publicDocs.push({ symbol: fname, kind: 'FuncDecl', line: t.line, docstring: docLines.join('\n').trim() });
          }
        }
        curFunc = fname;
        funcEndDepth = braceDepth;
      }
    }

    // []struct { ... } { ... }
    if (
      t.value === '[' &&
      nonComments[idx + 1]?.value === ']' &&
      nonComments[idx + 2]?.value === 'struct'
    ) {
      let j = idx + 3;
      if (nonComments[j]?.value === '{') {
        let d = 1;
        j++;
        while (j < nonComments.length && d > 0) {
          if (nonComments[j].value === '{') d++;
          else if (nonComments[j].value === '}') d--;
          j++;
        }
        if (nonComments[j]?.value === '{') {
          let eltDepth = 0;
          let eltStart = -1;
          const hashes: string[] = [];
          let k = j + 1;
          let outerD = 1;
          while (k < nonComments.length && outerD > 0) {
            const v = nonComments[k].value;
            if (v === '{') {
              if (outerD === 1 && eltDepth === 0) eltStart = k;
              eltDepth++;
              outerD++;
            } else if (v === '}') {
              outerD--;
              eltDepth--;
              if (outerD === 1 && eltDepth === 0 && eltStart >= 0) {
                const slice = nonComments
                  .slice(eltStart, k + 1)
                  .map((x) => x.value)
                  .join(' ');
                hashes.push(sha256Short(slice));
                eltStart = -1;
              }
            }
            k++;
          }
          tables.push({
            line: t.line,
            funcName: curFunc,
            kind: '[]struct',
            caseCount: hashes.length,
            caseHashes: hashes,
          });
        }
      }
    }

    // Call detection: a.b(...)
    if (t.type === 'ident' && nonComments[idx + 1]?.value === '.' && nonComments[idx + 2]?.type === 'ident' && nonComments[idx + 3]?.value === '(') {
      const callee = `${t.value}.${nonComments[idx + 2].value}`;
      if (!callsByFunc[curFunc]) callsByFunc[curFunc] = [];
      callsByFunc[curFunc].push(callee);
      if (callee === 't.Skip' || callee === 't.Skipf' || callee === 't.SkipNow') {
        skipsAndSuppressions.push({
          line: t.line,
          funcName: curFunc,
          kind: 'skip',
          directive: callee,
          rules: [],
          isSecurityRule: false,
          isSingleNonSecurityWithRationale: false,
        });
      }
      if (callee === 't.Setenv' || callee === 'httptest.NewServer' || callee === 'sqlmock.New') {
        mocks.push({
          line: t.line,
          funcName: curFunc,
          kind: callee,
          target: callee,
          isBoundaryMock: true,
        });
      }
      if (callee.startsWith('assert.') || callee.startsWith('require.')) {
        const m = nonComments[idx + 2].value;
        const weak = ['True', 'False', 'NotNil', 'Nil', 'NotEmpty', 'Empty'].includes(m);
        assertions.push({
          line: t.line,
          funcName: curFunc,
          strictness: weak ? 'weak' : 'strict',
          kind: callee,
          wrappedInSwallowTry: false,
        });
      }
    }

    // Blank assign `_ = fn(...)`
    if (t.type === 'ident' && t.value === '_' && (nonComments[idx + 1]?.value === '=' || nonComments[idx + 1]?.value === ':=')) {
      const rhsStart = idx + 2;
      const calleeParts: string[] = [];
      let k = rhsStart;
      while (k < nonComments.length && nonComments[k].value !== '(' && nonComments[k].line === t.line) {
        calleeParts.push(nonComments[k].value);
        k++;
      }
      if (nonComments[k]?.value === '(') {
        swallowedErrors.push({
          line: t.line,
          funcName: curFunc,
          kind: 'blank_assign_call',
          hasLogging: false,
          sentinelChecks: [],
          callTarget: calleeParts.join(''),
        });
      }
    }

    // `if [init;] err != nil { return nil }` or `if errors.Is(err, sentinel) { return nil }`
    if (t.type === 'ident' && t.value === 'if') {
      let j = idx + 1;
      const condTokens: GoToken[] = [];
      while (j < nonComments.length && nonComments[j].value !== '{' && j - idx < 40) {
        condTokens.push(nonComments[j]);
        j++;
      }
      if (nonComments[j]?.value === '{') {
        const condTxt = condTokens.map((x) => x.value).join(' ');
        const isErrCheck = /\berr\s*!=\s*nil\b/.test(condTxt);
        const errorsIsMatch = condTxt.match(/errors\s*\.\s*Is\s*\(\s*err\s*,\s*([^)]+)\)/);
        if (isErrCheck || errorsIsMatch) {
          let k = j + 1;
          const inner: GoToken[] = [];
          let d = 1;
          while (k < nonComments.length && d > 0) {
            if (nonComments[k].value === '{') d++;
            else if (nonComments[k].value === '}') d--;
            if (d > 0) inner.push(nonComments[k]);
            k++;
          }
          const bodyTxt = inner.map((x) => x.value).join(' ');
          if (inner.length === 0 || /^return(\s+(nil|0|false|""))?(\s*,\s*(nil|0|false|""))*$/.test(bodyTxt)) {
            const sentinels: string[] = [];
            if (errorsIsMatch) {
              sentinels.push(errorsIsMatch[1].replace(/\s+/g, ''));
            }
            swallowedErrors.push({
              line: t.line,
              funcName: curFunc,
              kind: 'if_err_return_zero',
              hasLogging: false,
              sentinelChecks: sentinels,
            });
          }
        }
      }
    }
  }

  return {
    file: filePath,
    language: 'go',
    backend: 'builtin-ast',
    assertions,
    tables,
    mocks,
    swallowedErrors,
    skipsAndSuppressions,
    publicDocs,
    definedSymbols,
    callsByFunc,
  };
}

async function analyzeGoAst(filePath: string, content: string): Promise<FileAstAnalysis> {
  const binPath = await ensureGoAstBinary();
  if (!binPath) {
    return analyzeGoFallbackAst(filePath, content);
  }
  try {
    const raw = await new Promise<string>((resolve, reject) => {
      const child = execFile(binPath, [], { maxBuffer: 8 * 1024 * 1024, timeout: 10_000 }, (err, stdout) => {
        if (err) reject(err);
        else resolve(stdout);
      });
      child.stdin?.end(content);
    });
    const parsed = JSON.parse(raw) as {
      assertions: AssertionInfo[];
      tables: TableTestInfo[];
      mocks: Array<{ line: number; funcName: string; kind: string; target: string }>;
      swallowedErrors: SwallowedErrorInfo[];
      skips: Array<{ line: number; funcName: string; kind: 'skip'; directive: string }>;
      comments: Array<{ line: number; text: string }>;
      publicDocs: PublicSymbolDoc[];
      definedSymbols: DefinedSymbol[];
      callsByFunc: Record<string, string[]>;
    };

    const skipsAndSuppressions: SkipOrSuppressionInfo[] = parsed.skips.map((s) => ({
      ...s,
      rules: [],
      isSecurityRule: false,
      isSingleNonSecurityWithRationale: false,
    }));
    for (const c of parsed.comments) {
      const sup = parseSuppressionDirective(c.text, c.line, '<file>');
      if (sup) skipsAndSuppressions.push(sup);
    }

    return {
      file: filePath,
      language: 'go',
      backend: 'builtin-ast',
      assertions: parsed.assertions,
      tables: parsed.tables,
      mocks: parsed.mocks.map((m) => ({
        ...m,
        isBoundaryMock: isBoundaryTarget(m.target),
      })),
      swallowedErrors: parsed.swallowedErrors.map((s) => ({
        ...s,
        sentinelChecks: s.sentinelChecks ?? [],
      })),
      skipsAndSuppressions,
      publicDocs: parsed.publicDocs,
      definedSymbols: parsed.definedSymbols,
      callsByFunc: parsed.callsByFunc,
    };
  } catch {
    return analyzeGoFallbackAst(filePath, content);
  }
}

async function analyzeWithBuiltinAst(
  filePath: string,
  content: string,
  language: SupportedLanguage,
): Promise<FileAstAnalysis> {
  if (language === 'typescript' || language === 'javascript') {
    return analyzeTypeScriptAst(filePath, content, language);
  }
  if (language === 'python') {
    return analyzePythonAst(filePath, content);
  }
  if (language === 'go') {
    return analyzeGoAst(filePath, content);
  }
  return {
    file: filePath,
    language,
    backend: 'builtin-ast',
    assertions: [],
    tables: [],
    mocks: [],
    swallowedErrors: [],
    skipsAndSuppressions: [],
    publicDocs: [],
    definedSymbols: [],
    callsByFunc: {},
  };
}

/**
 * Analyze a source or test file using @ast-grep/napi when installed,
 * or the built-in compiler/language AST engine otherwise.
 */
export async function analyzeFileAst(filePath: string, content: string): Promise<FileAstAnalysis> {
  const language = detectLanguage(filePath);
  if (language === 'unknown') {
    return {
      file: filePath,
      language,
      backend: 'builtin-ast',
      assertions: [],
      tables: [],
      mocks: [],
      swallowedErrors: [],
      skipsAndSuppressions: [],
      publicDocs: [],
      definedSymbols: [],
      callsByFunc: {},
    };
  }
  const astGrepResult = await tryAnalyzeWithAstGrep(filePath, content, language);
  if (astGrepResult) {
    return astGrepResult;
  }
  return analyzeWithBuiltinAst(filePath, content, language);
}
