import path from 'node:path';
import type {
  ContractSpec,
  CriticFinding,
  CriticHypothesis,
  FalsificationAttempt,
  FalsificationResult,
} from '../types/index.js';
import { CleanroomRunner } from '../sandbox/runner.js';
import type { CostCircuitBreaker } from './provider.js';

export interface DifferentialFalsificationOptions {
  stageDir: string;
  baseDir?: string;
  contracts?: ContractSpec[];
  timeoutMs?: number;
  maxAttempts?: number;
  requiredConsecutiveRuns?: number;
  requireBaseRevPass?: boolean;
  allowUnsandboxed?: boolean;
  projectConfigDir?: string;
  hostDataDir?: string;
  budgetBreaker?: CostCircuitBreaker;
  repairRepro?: (
    hypothesis: CriticHypothesis,
    errorOutput: string,
  ) => Promise<CriticHypothesis['repro_script'] | undefined>;
}

export interface DifferentialFalsificationOutcome {
  finding: CriticFinding;
  disputedSpec: boolean;
  attempts: FalsificationAttempt[];
  proofOutput: string;
}

const DEFAULT_REPRO_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_REPRO_ATTEMPTS = 2;

const HARNESS_ERROR_PATTERNS = [
  /\bSyntaxError:/i,
  /\bIndentationError:/i,
  /\bModuleNotFoundError:/i,
  /\bImportError:/i,
  /\bERR_MODULE_NOT_FOUND\b/,
  /\bCannot find module\b/i,
  /\bCannot find package\b/i,
  /\bcommand not found\b/i,
  /\bNo such file or directory\b/i,
  /\bHARNESS_ERROR:/,
  /syntax error near unexpected token/i,
];

function isHarnessErrorOutput(exitCode: number, stdout: string, stderr: string): boolean {
  if (exitCode === 0) return false;
  if (exitCode === 127 || exitCode === 126) return true;
  const combined = `${stderr}\n${stdout}`;
  if (/\b(AssertionError|ERR_ASSERTION)\b/.test(combined)) {
    return false;
  }
  return HARNESS_ERROR_PATTERNS.some((re) => re.test(combined));
}

function safeReproFilename(raw: string | undefined, fallback: string): string {
  const base = raw ? path.basename(raw).replace(/[^A-Za-z0-9._-]/g, '_') : fallback;
  return base || fallback;
}

function buildTempReproCommand(repro: NonNullable<CriticHypothesis['repro_script']>): {
  command: string;
  args: string[];
  stdin: string;
} {
  if (repro.command) {
    return {
      command: repro.command,
      args: repro.args ?? [],
      stdin: repro.code,
    };
  }

  // Write the repro script into isolated $TMPDIR (/tmp in Cleanroom) so workspace stays untouched
  const isWin = process.platform === 'win32';
  const nodeRun = (exe: string, exeArgs: string[], fname: string) => ({
    command: process.execPath,
    args: [
      '-e',
      `const fs=require('fs'),p=require('path'),cp=require('child_process');` +
      `const dir=process.env.TMPDIR||process.env.TEMP||require('os').tmpdir();` +
      `const f=p.join(dir,process.argv[1]);` +
      `fs.writeFileSync(f,fs.readFileSync(0));` +
      `const r=cp.spawnSync(${JSON.stringify(exe)},[${exeArgs.map(a => JSON.stringify(a)).join(',')}${exeArgs.length ? ',' : ''}f],{stdio:'inherit',windowsHide:true});` +
      `process.exit(r.status??1);`,
      fname,
    ],
    stdin: repro.code,
  });

  switch (repro.language) {
    case 'python': {
      const fname = safeReproFilename(repro.filename, 'repro.py');
      if (isWin) return nodeRun('python', [], fname);
      return {
        command: 'sh',
        args: ['-c', 'f="$TMPDIR/$1"; cat > "$f" && exec python3 "$f"', '_', fname],
        stdin: repro.code,
      };
    }
    case 'sh': {
      const fname = safeReproFilename(repro.filename, 'repro.sh');
      return {
        command: 'sh',
        args: ['-c', 'f="$TMPDIR/$1"; cat > "$f" && exec sh "$f"', '_', fname],
        stdin: repro.code,
      };
    }
    case 'go': {
      const fname = safeReproFilename(repro.filename, 'repro.go');
      if (isWin) return nodeRun('go', ['run'], fname);
      return {
        command: 'sh',
        args: ['-c', 'f="$TMPDIR/$1"; cat > "$f" && exec go run "$f"', '_', fname],
        stdin: repro.code,
      };
    }
    case 'node':
    default: {
      const fname = safeReproFilename(repro.filename, 'repro.mjs');
      if (isWin) return nodeRun(process.execPath, [], fname);
      return {
        command: 'sh',
        args: ['-c', 'f="$TMPDIR/$1"; cat > "$f" && exec node "$f"', '_', fname],
        stdin: repro.code,
      };
    }
  }
}

async function runSingleReproAttempt(
  repro: NonNullable<CriticHypothesis['repro_script']>,
  workspaceDir: string,
  rev: 'base_rev' | 'anchor_rev',
  attempt: number,
  opts: DifferentialFalsificationOptions,
): Promise<FalsificationAttempt> {
  const cmd = buildTempReproCommand(repro);
  const res = await CleanroomRunner.exec({
    workspaceDir,
    command: cmd.command,
    args: cmd.args,
    stdin: cmd.stdin,
    timeoutMs: opts.timeoutMs ?? DEFAULT_REPRO_TIMEOUT_MS,
    allowUnsandboxed: opts.allowUnsandboxed,
    projectConfigDir: opts.projectConfigDir,
    hostDataDir: opts.hostDataDir,
  });

  const harnessError = isHarnessErrorOutput(res.exit_code, res.stdout, res.stderr);
  return {
    attempt,
    rev,
    exit_code: res.exit_code,
    ...(res.killed_reason ? { killed_reason: res.killed_reason } : {}),
    duration_ms: res.duration_ms,
    harness_error: harnessError,
    stdout_preview: res.stdout.slice(0, 2000),
    stderr_preview: res.stderr.slice(0, 2000),
  };
}

function hasValidTrustedPinnedContract(
  hypothesis: CriticHypothesis,
  contracts?: ContractSpec[],
): boolean {
  if (!contracts || contracts.length === 0) return false;
  if (!hypothesis.target_contract_id) return false;
  const matched = contracts.find((c) => c.id === hypothesis.target_contract_id);
  if (!matched) return false;
  return matched.pinned_by === 'human';
}

function makeFinding(
  hypothesis: CriticHypothesis,
  grade: 'PROVEN' | 'ADVISORY',
  falsification: FalsificationResult,
): CriticFinding {
  return {
    id: hypothesis.id.startsWith('fd-') ? hypothesis.id : `fd-${hypothesis.id}`,
    grade,
    category: hypothesis.category,
    summary: hypothesis.summary,
    worker_safe_summary: hypothesis.worker_safe_summary,
    ...(hypothesis.location ? { location: hypothesis.location } : {}),
    falsification,
  };
}

function formatProofOutput(attempts: FalsificationAttempt[]): string {
  return attempts
    .map(
      (a) =>
        `[${a.rev} attempt=${a.attempt}] exit=${a.exit_code} harness_error=${a.harness_error} duration=${a.duration_ms}ms\n` +
        (a.stdout_preview ? `stdout: ${a.stdout_preview}\n` : '') +
        (a.stderr_preview ? `stderr: ${a.stderr_preview}\n` : ''),
    )
    .join('\n');
}

/**
 * Executes minimal reproduction checks in `/tmp` inside the Cleanroom (capped at
 * 2 attempts per finding, 10s per run) with strict separation:
 * - `HARNESS_ERROR` -> 1 repair retry, then downgraded to `ADVISORY` (never `PROVEN`).
 * - Inconsistent across 2 runs -> `FLAKY` (`ADVISORY`, non-blocking).
 * - 2/2 fail on `anchor_rev` + pass on `base_rev` -> `PROVEN` (`PROVEN_REGRESSION`).
 * - 2/2 fail on `anchor_rev` for pinned new contract -> `PROVEN` (`PROVEN_CONTRACT_BREAK`).
 * - Fails on BOTH `base_rev` and `anchor_rev` -> flags `DISPUTED_SPEC` (`ADVISORY`).
 */
export async function runDifferentialFalsification(
  hypothesis: CriticHypothesis,
  opts: DifferentialFalsificationOptions,
): Promise<DifferentialFalsificationOutcome> {
  if (!hypothesis.repro_script || !hypothesis.repro_script.code.trim()) {
    const falsification: FalsificationResult = {
      classification: 'NOT_REPRODUCED',
      base_rev_result: 'skipped',
      head_rev_result: 'pass',
      repeat_runs: { attempts: 0, head_failures: 0, base_failures: 0 },
    };
    return {
      finding: makeFinding(hypothesis, 'ADVISORY', falsification),
      disputedSpec: false,
      attempts: [],
      proofOutput: 'No executable reproduction script provided; kept as ADVISORY.',
    };
  }

  let currentRepro = hypothesis.repro_script;
  const requiredRuns = Math.max(
    1,
    Math.min(
      opts.requiredConsecutiveRuns ?? opts.maxAttempts ?? DEFAULT_MAX_REPRO_ATTEMPTS,
      5,
    ),
  );
  const requireBaseRevPass = opts.requireBaseRevPass ?? false;
  const attempts: FalsificationAttempt[] = [];
  let repairUsed = false;

  // Run requiredConsecutiveRuns consecutive attempts on anchor_rev (with max 1 repair retry on HARNESS_ERROR)
  let headAttempts: FalsificationAttempt[] = [];
  for (let i = 1; i <= requiredRuns; i++) {
    let att = await runSingleReproAttempt(currentRepro, opts.stageDir, 'anchor_rev', i, opts);
    attempts.push(att);

    if (att.harness_error && !repairUsed && opts.repairRepro) {
      repairUsed = true;
      let repaired: CriticHypothesis['repro_script'] | undefined;
      try {
        repaired = await opts.repairRepro(
          { ...hypothesis, repro_script: currentRepro },
          `${att.stderr_preview ?? ''}\n${att.stdout_preview ?? ''}`,
        );
      } catch {
        repaired = undefined;
      }
      if (repaired && repaired.code.trim()) {
        currentRepro = repaired;
        // Restart consecutive requiredRuns verification with repaired script
        headAttempts = [];
        for (let r = 1; r <= requiredRuns; r++) {
          const rAtt = await runSingleReproAttempt(currentRepro, opts.stageDir, 'anchor_rev', r, opts);
          attempts.push(rAtt);
          headAttempts.push(rAtt);
          if (rAtt.harness_error) {
            break;
          }
        }
        break;
      }
    }

    headAttempts.push(att);
    if (att.harness_error) {
      break;
    }
  }

  const anyHarnessError = headAttempts.some((a) => a.harness_error);
  if (anyHarnessError) {
    const falsification: FalsificationResult = {
      classification: 'HARNESS_ERROR',
      base_rev_result: 'skipped',
      head_rev_result: 'error',
      failure_kind: 'harness_error',
      repeat_runs: {
        attempts: headAttempts.length,
        head_failures: 0,
        base_failures: 0,
      },
    };
    return {
      finding: makeFinding(hypothesis, 'ADVISORY', falsification),
      disputedSpec: false,
      attempts,
      proofOutput: formatProofOutput(attempts),
    };
  }

  const headFailures = headAttempts.filter((a) => a.exit_code !== 0).length;
  const headPasses = headAttempts.filter((a) => a.exit_code === 0).length;

  // Inconsistent across consecutive runs -> FLAKY (quarantined ADVISORY)
  if (headFailures > 0 && (headPasses > 0 || headFailures < requiredRuns)) {
    const falsification: FalsificationResult = {
      classification: 'FLAKY',
      base_rev_result: 'skipped',
      head_rev_result: 'fail',
      failure_kind: 'flaky',
      repeat_runs: {
        attempts: headAttempts.length,
        head_failures: headFailures,
        base_failures: 0,
      },
    };
    return {
      finding: makeFinding(hypothesis, 'ADVISORY', falsification),
      disputedSpec: false,
      attempts,
      proofOutput: formatProofOutput(attempts),
    };
  }

  // Deterministic pass on anchor_rev -> NOT_REPRODUCED
  if (headFailures === 0) {
    const falsification: FalsificationResult = {
      classification: 'NOT_REPRODUCED',
      base_rev_result: 'skipped',
      head_rev_result: 'pass',
      repeat_runs: {
        attempts: headAttempts.length,
        head_failures: 0,
        base_failures: 0,
      },
    };
    return {
      finding: makeFinding(hypothesis, 'ADVISORY', falsification),
      disputedSpec: false,
      attempts,
      proofOutput: formatProofOutput(attempts),
    };
  }

  // Deterministic N/N failure on anchor_rev! Determine failure_kind
  const lastFailed = headAttempts[headAttempts.length - 1]!;
  const failureKind: FalsificationResult['failure_kind'] =
    lastFailed.killed_reason === 'timeout'
      ? 'timeout'
      : lastFailed.killed_reason === 'signal'
        ? 'crash'
        : 'assertion_failure';

  // Pinned new contract break: ONLY permitted when backed by a valid human-pinned contract
  // in trusted base_rev `contracts[]` AND Anti-Honk `requireBaseRevPass` is false.
  const hasTrustedContract = hasValidTrustedPinnedContract(hypothesis, opts.contracts);
  if (hasTrustedContract && !requireBaseRevPass && (hypothesis.expected_base === 'any' || !opts.baseDir)) {
    const falsification: FalsificationResult = {
      classification: 'PROVEN_CONTRACT_BREAK',
      base_rev_result: 'skipped',
      head_rev_result: 'fail',
      failure_kind: failureKind,
      repeat_runs: {
        attempts: headAttempts.length,
        head_failures: headFailures,
        base_failures: 0,
      },
    };
    return {
      finding: makeFinding(hypothesis, 'PROVEN', falsification),
      disputedSpec: false,
      attempts,
      proofOutput: formatProofOutput(attempts),
    };
  }

  // Mandatory base_rev differential check
  if (!opts.baseDir) {
    const falsification: FalsificationResult = {
      classification: 'NOT_REPRODUCED',
      base_rev_result: 'skipped',
      head_rev_result: 'fail',
      failure_kind: failureKind,
      repeat_runs: {
        attempts: headAttempts.length,
        head_failures: headFailures,
        base_failures: 0,
      },
    };
    return {
      finding: makeFinding(hypothesis, 'ADVISORY', falsification),
      disputedSpec: false,
      attempts,
      proofOutput: formatProofOutput(attempts),
    };
  }

  // Differential check against base_rev
  const baseAtt = await runSingleReproAttempt(currentRepro, opts.baseDir, 'base_rev', 1, opts);
  attempts.push(baseAtt);

  if (
    baseAtt.harness_error ||
    baseAtt.killed_reason === 'timeout' ||
    baseAtt.killed_reason === 'signal'
  ) {
    // Preserve HARNESS_ERROR (syntax/import/missing-fixture/timeout/crash) as ADVISORY;
    // never upgrade to PROVEN_CONTRACT_BREAK based on target_contract_id.
    const falsification: FalsificationResult = {
      classification: 'HARNESS_ERROR',
      base_rev_result: 'error',
      head_rev_result: 'fail',
      failure_kind: 'harness_error',
      repeat_runs: {
        attempts: headAttempts.length,
        head_failures: headFailures,
        base_failures: 0,
      },
    };
    return {
      finding: makeFinding(hypothesis, 'ADVISORY', falsification),
      disputedSpec: false,
      attempts,
      proofOutput: formatProofOutput(attempts),
    };
  }

  if (baseAtt.exit_code === 0) {
    // pass(base_rev) && fail(anchor_rev) 2/2 -> PROVEN_REGRESSION
    const falsification: FalsificationResult = {
      classification: 'PROVEN_REGRESSION',
      base_rev_result: 'pass',
      head_rev_result: 'fail',
      failure_kind: failureKind,
      repeat_runs: {
        attempts: headAttempts.length,
        head_failures: headFailures,
        base_failures: 0,
      },
    };
    return {
      finding: makeFinding(hypothesis, 'PROVEN', falsification),
      disputedSpec: false,
      attempts,
      proofOutput: formatProofOutput(attempts),
    };
  }

  // Fails on BOTH base_rev and anchor_rev -> pre-existing failure -> DISPUTED_SPEC
  const falsification: FalsificationResult = {
    classification: 'NOT_REPRODUCED',
    base_rev_result: 'fail',
    head_rev_result: 'fail',
    failure_kind: failureKind,
    repeat_runs: {
      attempts: headAttempts.length,
      head_failures: headFailures,
      base_failures: 1,
    },
  };
  return {
    finding: makeFinding(hypothesis, 'ADVISORY', falsification),
    disputedSpec: true,
    attempts,
    proofOutput: formatProofOutput(attempts),
  };
}
