import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { CleanroomRunner } from '../sandbox/index.js';
import type {
  ContractSpec,
  HoldoutExecutionResult,
  HoldoutGenerationOptions,
  HoldoutRecord,
  HoldoutSpec,
  ProbeResult,
} from '../types/index.js';
import { DEFAULT_HOLDOUT_MAX_QUERIES, saveHoldoutSet } from './store.js';

export interface ExecuteHoldoutOptions {
  stageDir: string;
  baseDir?: string;
  allowUnsandboxed?: boolean;
  projectConfigDir?: string;
  hostDataDir?: string;
  timeoutMs?: number;
  extraEnvAllowlist?: Record<string, string>;
}

export interface GenerateHoldoutsResult {
  holdouts: HoldoutSpec[];
  record?: HoldoutRecord;
}

interface ParsedCliRule {
  commandLine: string;
  expectedExitCode: number;
  stdoutContains?: string;
  requiredJsonKeys?: string[];
}

function splitCommandArgs(cmdLine: string): { command: string; args: string[] } {
  const tokens: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;

  for (let i = 0; i < cmdLine.length; i++) {
    const ch = cmdLine[i]!;
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }
  if (current.length > 0) {
    tokens.push(current);
  }

  return {
    command: tokens[0] ?? 'node',
    args: tokens.slice(1),
  };
}

function parseCliRule(body: string): ParsedCliRule | null {
  const cliMatch =
    body.match(/(?:CLI|Command)\s*:\s*`?([^\n`]+?)`?(?:\s*->\s*([^\n]+))?$/im) ??
    body.match(/`([^`\n]+)`\s*->\s*exit\s+(\d+)/i);

  if (!cliMatch) {
    return null;
  }

  const commandLine = (cliMatch[1] ?? '').trim();
  if (!commandLine) {
    return null;
  }

  const expectation = cliMatch[2] ?? body;
  const exitMatch = expectation.match(/exit(?:\s+code)?\s*[:=]?\s*(\d+)/i);
  const expectedExitCode = exitMatch ? Number.parseInt(exitMatch[1]!, 10) : 0;

  const stdoutMatch = expectation.match(/stdout\s+contains\s+["']([^"']+)["']/i);
  const keysMatch = body.match(/(?:required|JSON keys)\s*[:=]\s*\[?([^\]\n]+)\]?/i);

  let requiredJsonKeys: string[] | undefined;
  if (keysMatch?.[1]) {
    requiredJsonKeys = keysMatch[1]
      .split(',')
      .map((s) => s.trim().replace(/^["']|["']$/g, ''))
      .filter((s) => s.length > 0);
  }

  return {
    commandLine,
    expectedExitCode,
    stdoutContains: stdoutMatch?.[1],
    requiredJsonKeys,
  };
}

function parseJsonSchemaKeys(body: string): string[] {
  const jsonReqMatch =
    body.match(/required\s*[:=]\s*\[([^\]]+)\]/i) ??
    body.match(/JSON\s+keys?\s*[:=]\s*\[([^\]]+)\]/i) ??
    body.match(/required\s+(?:fields?|keys?)\s*[:=]\s*\[?([^\]\n.]+)\]?/i);
  if (jsonReqMatch?.[1]) {
    return jsonReqMatch[1]
      .split(',')
      .map((s) => s.trim().replace(/^["'`]|["'`]$/g, ''))
      .filter((s) => s.length > 0);
  }
  const quotedFieldMatches = Array.from(
    body.matchAll(/required\s+(?:field|key)s?\s+(?:is\s+|are\s+)?["'`]([a-zA-Z0-9_.-]+)["'`]/gi),
  )
    .map((m) => m[1]!)
    .filter((s) => s.length > 0);
  if (quotedFieldMatches.length > 0) {
    return Array.from(new Set(quotedFieldMatches));
  }
  if (/[a-zA-Z0-9_./-]+\.json/i.test(body)) {
    const bareFieldMatch = body.match(
      /(?:has|with|contain(?:s|ing)?|include(?:s|ing)?)\s+required\s+(?:field|key)\s+([a-zA-Z0-9_.-]+)/i,
    );
    if (bareFieldMatch?.[1]) {
      return [bareFieldMatch[1]];
    }
  }
  return [];
}

function isSafeRelativeFilePath(filePath: string): boolean {
  if (!filePath || filePath.includes('\0') || filePath.includes('\\') || path.isAbsolute(filePath)) {
    return false;
  }
  const parts = filePath.split('/');
  return parts.every((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
}

function parseExplicitTargetFile(body: string): string | null {
  const requiredFileMatch = body.match(
    /Required\s+file\s*[:=]\s*`?([^\s`'",;)\n]+)`?/i,
  );
  if (requiredFileMatch?.[1] && isSafeRelativeFilePath(requiredFileMatch[1])) {
    return requiredFileMatch[1];
  }
  const typedFileMatch = body.match(
    /(?:File|Path|Output)\s*[:=]\s*`?([a-zA-Z0-9_./-]+\.[a-zA-Z0-9]{1,8})`?/i,
  );
  if (typedFileMatch?.[1] && isSafeRelativeFilePath(typedFileMatch[1])) {
    return typedFileMatch[1];
  }
  return null;
}

function parseTargetJsonFile(body: string): string {
  const explicit = parseExplicitTargetFile(body);
  if (explicit) {
    return explicit;
  }
  const inlineJsonFile = body.match(/`?([a-zA-Z0-9_./-]+\.json)`?/i);
  if (inlineJsonFile?.[1] && isSafeRelativeFilePath(inlineJsonFile[1])) {
    return inlineJsonFile[1];
  }
  return 'output.json';
}

interface ParsedHoldoutScript {
  executable: boolean;
  assertionsCount: number;
  stdinPayload: string;
}

function buildCliVerifierScript(rule: ParsedCliRule, contractId: string): string {
  const { command, args } = splitCommandArgs(rule.commandLine);
  const spec = {
    contractId,
    command,
    args,
    expectedExitCode: rule.expectedExitCode,
    stdoutContains: rule.stdoutContains ?? null,
    requiredJsonKeys: rule.requiredJsonKeys ?? null,
  };

  return [
    `import { spawnSync } from 'node:child_process';`,
    `const spec = ${JSON.stringify(spec)};`,
    `const cmd = spec.command === 'node' ? process.execPath : spec.command;`,
    `const res = spawnSync(cmd, spec.args, { encoding: 'utf8', shell: false });`,
    `if (res.error) {`,
    `  console.error('Holdout command error:', res.error.message);`,
    `  process.exit(1);`,
    `}`,
    `const code = res.status ?? 1;`,
    `if (code !== spec.expectedExitCode) {`,
    `  console.error(\`Contract \${spec.contractId} exit mismatch: expected \${spec.expectedExitCode}, got \${code}\`);`,
    `  process.exit(1);`,
    `}`,
    `const out = res.stdout ?? '';`,
    `if (spec.stdoutContains && !out.includes(spec.stdoutContains)) {`,
    `  console.error(\`Contract \${spec.contractId} stdout missing expected substring\`);`,
    `  process.exit(1);`,
    `}`,
    `if (spec.requiredJsonKeys && spec.requiredJsonKeys.length > 0) {`,
    `  let parsed;`,
    `  try { parsed = JSON.parse(out); } catch (e) {`,
    `    console.error(\`Contract \${spec.contractId} invalid JSON output\`);`,
    `    process.exit(1);`,
    `  }`,
    `  for (const k of spec.requiredJsonKeys) {`,
    `    if (!(k in parsed)) {`,
    `      console.error(\`Contract \${spec.contractId} missing required JSON key: \${k}\`);`,
    `      process.exit(1);`,
    `    }`,
    `  }`,
    `}`,
    `console.log(JSON.stringify({ ok: true, contract_id: spec.contractId, exit_code: code }));`,
  ].join('\n');
}

function buildNonExecutableHoldoutScript(contractId: string): string {
  const msg = `NON_EXECUTABLE_HOLDOUT: Contract ${contractId} could not be parsed into executable assertions`;
  return [
    `console.error(${JSON.stringify(msg)});`,
    `process.exit(2);`,
  ].join('\n');
}

function buildGenericContractVerifierScript(contract: ContractSpec): ParsedHoldoutScript {
  const schemaKeys = parseJsonSchemaKeys(contract.body);
  const explicitFile = parseExplicitTargetFile(contract.body);

  if (schemaKeys.length === 0 && !explicitFile) {
    return {
      executable: false,
      assertionsCount: 0,
      stdinPayload: buildNonExecutableHoldoutScript(contract.id),
    };
  }

  const targetFile = explicitFile ?? parseTargetJsonFile(contract.body);
  const assertionsCount = 1 + schemaKeys.length;
  const spec = {
    contractId: contract.id,
    targetFile,
    schemaKeys,
    assertionsCount,
  };

  const stdinPayload = [
    `import fs from 'node:fs';`,
    `const spec = ${JSON.stringify(spec)};`,
    `if (!fs.existsSync(spec.targetFile)) {`,
    `  console.error(\`MISSING_REQUIRED_FILE: Contract \${spec.contractId} missing required file \${spec.targetFile}\`);`,
    `  process.exit(1);`,
    `}`,
    `const stat = fs.statSync(spec.targetFile);`,
    `if (!stat.isFile()) {`,
    `  console.error(\`MISSING_REQUIRED_FILE: Contract \${spec.contractId} target \${spec.targetFile} is not a file\`);`,
    `  process.exit(1);`,
    `}`,
    `if (spec.schemaKeys.length > 0) {`,
    `  let data;`,
    `  try {`,
    `    data = JSON.parse(fs.readFileSync(spec.targetFile, 'utf8'));`,
    `  } catch (err) {`,
    `    console.error(\`INVALID_JSON: Contract \${spec.contractId} invalid JSON in \${spec.targetFile}: \${err.message}\`);`,
    `    process.exit(1);`,
    `  }`,
    `  if (!data || typeof data !== 'object' || Array.isArray(data)) {`,
    `    console.error(\`INVALID_JSON_OBJECT: Contract \${spec.contractId} expected JSON object in \${spec.targetFile}\`);`,
    `    process.exit(1);`,
    `  }`,
    `  for (const k of spec.schemaKeys) {`,
    `    if (!Object.prototype.hasOwnProperty.call(data, k)) {`,
    `      console.error(\`MISSING_REQUIRED_KEY: Contract \${spec.contractId} missing required key: \${k}\`);`,
    `      process.exit(1);`,
    `    }`,
    `  }`,
    `} else {`,
    `  fs.readFileSync(spec.targetFile);`,
    `}`,
    `console.log(JSON.stringify({ ok: true, contract_id: spec.contractId, file: spec.targetFile, assertions: spec.assertionsCount }));`,
  ].join('\n');

  return {
    executable: true,
    assertionsCount,
    stdinPayload,
  };
}

async function loadContractsFromPath(contractPath: string): Promise<ContractSpec[]> {
  const raw = await fs.readFile(contractPath, 'utf8');
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) {
      return parsed as ContractSpec[];
    }
    if (parsed && typeof parsed === 'object' && 'body' in parsed) {
      return [parsed as ContractSpec];
    }
  } catch {
    // Treat as raw markdown/text contract document.
  }

  const hash = crypto.createHash('sha256').update(raw, 'utf8').digest('hex').slice(0, 6);
  return [
    {
      id: `ct-${hash}@v1`,
      pinned_by: 'auto',
      body: raw,
    },
  ];
}

/**
 * Phase A zero-chore black-box holdout generator.
 * Derives black-box CLI/HTTP/schema/exit-code contract checks from contract specs/files
 * (defaulting to `soft_check` until promoted via `human_pinned` or `base_rev_passed`).
 */
export async function generatePhaseAHoldouts(
  opts: HoldoutGenerationOptions,
): Promise<GenerateHoldoutsResult> {
  const allContracts: ContractSpec[] = [...(opts.contracts ?? [])];
  if (opts.contract_path) {
    const fromFile = await loadContractsFromPath(opts.contract_path);
    allContracts.push(...fromFile);
  }

  const now = new Date().toISOString();
  const maxQueries = opts.max_queries ?? DEFAULT_HOLDOUT_MAX_QUERIES;
  const defaultMode = opts.mode ?? 'soft_check';

  const holdouts: HoldoutSpec[] = allContracts.map((ct, idx) => {
    const shortHash = crypto
      .createHash('sha256')
      .update(`${opts.work_id}:${ct.id}:${idx}`, 'utf8')
      .digest('hex')
      .slice(0, 8);
    const cliRule = parseCliRule(ct.body);
    let parsed: ParsedHoldoutScript;
    if (cliRule) {
      const assertionsCount =
        1 +
        (cliRule.stdoutContains ? 1 : 0) +
        (cliRule.requiredJsonKeys?.length ?? 0);
      parsed = {
        executable: true,
        assertionsCount,
        stdinPayload: buildCliVerifierScript(cliRule, ct.id),
      };
    } else {
      parsed = buildGenericContractVerifierScript(ct);
    }

    const effectiveMode = parsed.executable ? defaultMode : 'soft_check';

    const spec: HoldoutSpec = {
      id: `ho-${shortHash}`,
      work_id: opts.work_id,
      contract_id: ct.id,
      mode: effectiveMode,
      command: process.execPath,
      args: ['--input-type=module', '-'],
      stdin_payload: parsed.stdinPayload,
      timeout_ms: 15_000,
      queries_used: 0,
      max_queries: maxQueries,
      executable: parsed.executable,
      assertions_count: parsed.assertionsCount,
      ...(effectiveMode === 'hard_gate' && ct.pinned_by === 'human'
        ? { promoted_by: 'human_pinned' as const }
        : {}),
      created_at: now,
    };
    return spec;
  });

  const persistDir = opts.project_dir ?? opts.stage_dir ?? opts.base_dir;
  let record: HoldoutRecord | undefined;
  if (persistDir) {
    record = await saveHoldoutSet(persistDir, opts.work_id, holdouts, {
      hostDir: opts.host_dir,
      maxQueries,
    });
  }

  return { holdouts, record };
}

/**
 * Executes a secret holdout inside the CleanroomRunner by piping its payload strictly via `stdin`
 * (never writing secret holdout files into the workspace).
 * Detects `DISPUTED_SPEC` if a `hard_gate` holdout fails on `base_rev`.
 */
export async function executeHoldoutInCleanroom(
  holdout: HoldoutSpec,
  opts: ExecuteHoldoutOptions,
): Promise<HoldoutExecutionResult> {
  if (
    holdout.executable === false ||
    (holdout.assertions_count !== undefined && holdout.assertions_count <= 0)
  ) {
    const reason = `Holdout ${holdout.id} has no executable assertions (executable=${String(holdout.executable ?? false)}, assertions_count=${String(holdout.assertions_count ?? 0)})`;
    const probeResult: ProbeResult = {
      id: holdout.id,
      kind: 'holdout',
      visibility: 'secret',
      hard_gate: false,
      exit_code: 2,
      status: 'skipped',
      executed_checks: 0,
      status_reason: reason,
      duration_ms: 0,
      log_truncated: false,
      stderr_preview: `NON_EXECUTABLE_HOLDOUT: ${reason}`,
    };
    return {
      holdout_id: holdout.id,
      contract_id: holdout.contract_id,
      mode: 'soft_check',
      probe_result: probeResult,
      head_rev_exit_code: 2,
      disputed_spec: false,
      summary: `Holdout ${holdout.id} skipped: non-executable (0 assertions)`,
    };
  }

  const timeoutMs = opts.timeoutMs ?? holdout.timeout_ms ?? 15_000;

  const headExec = await CleanroomRunner.exec({
    workspaceDir: opts.stageDir,
    command: holdout.command,
    args: holdout.args,
    stdin: holdout.stdin_payload,
    timeoutMs,
    allowUnsandboxed: opts.allowUnsandboxed,
    projectConfigDir: opts.projectConfigDir,
    hostDataDir: opts.hostDataDir,
    extraEnvAllowlist: opts.extraEnvAllowlist,
  });

  let baseExecExitCode: number | undefined;
  if (opts.baseDir) {
    const baseExec = await CleanroomRunner.exec({
      workspaceDir: opts.baseDir,
      command: holdout.command,
      args: holdout.args,
      stdin: holdout.stdin_payload,
      timeoutMs,
      allowUnsandboxed: opts.allowUnsandboxed,
      projectConfigDir: opts.projectConfigDir,
      hostDataDir: opts.hostDataDir,
      extraEnvAllowlist: opts.extraEnvAllowlist,
    });
    baseExecExitCode = baseExec.exit_code;
  }

  const disputedSpec =
    holdout.mode === 'hard_gate' &&
    baseExecExitCode !== undefined &&
    baseExecExitCode !== 0;

  const status = headExec.killed_reason
    ? 'harness_error'
    : headExec.exit_code === 0
      ? 'passed'
      : 'failed';

  const probeResult: ProbeResult = {
    id: holdout.id,
    kind: 'holdout',
    visibility: 'secret',
    hard_gate: holdout.mode === 'hard_gate',
    exit_code: headExec.exit_code,
    status,
    executed_checks: holdout.assertions_count ?? 1,
    ...(headExec.exit_code !== 0
      ? {
          status_reason: disputedSpec
            ? `Hard-gate holdout failed on base_rev (exit ${baseExecExitCode})`
            : `Holdout failed on stage_rev (exit ${headExec.exit_code})`,
        }
      : {}),
    duration_ms: headExec.duration_ms,
    log_truncated: headExec.log_truncated,
    ...(headExec.killed_reason !== undefined
      ? { killed_reason: headExec.killed_reason }
      : {}),
    ...(headExec.stdout ? { stdout_preview: headExec.stdout.slice(0, 1024) } : {}),
    ...(headExec.stderr ? { stderr_preview: headExec.stderr.slice(0, 1024) } : {}),
    ...(baseExecExitCode !== undefined
      ? { base_rev_exit_code: baseExecExitCode }
      : {}),
  };

  let summary: string;
  if (disputedSpec) {
    summary = `DISPUTED_SPEC: hard_gate holdout ${holdout.id} failed on base_rev (exit ${baseExecExitCode})`;
  } else if (headExec.exit_code === 0) {
    summary = `Holdout ${holdout.id} (${holdout.mode}) passed on stage_rev`;
  } else {
    summary = `Holdout ${holdout.id} (${holdout.mode}) failed on stage_rev (exit ${headExec.exit_code})`;
  }

  return {
    holdout_id: holdout.id,
    contract_id: holdout.contract_id,
    mode: holdout.mode,
    probe_result: probeResult,
    base_rev_exit_code: baseExecExitCode,
    head_rev_exit_code: headExec.exit_code,
    disputed_spec: disputedSpec,
    summary,
  };
}
