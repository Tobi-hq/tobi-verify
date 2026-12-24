import type {
  CleanroomExecOptions,
  CleanroomExecResult,
  DomainProbeType,
  HoldoutSpec,
  ProbeDefinition,
  ProbeKind,
  ProbeResult,
  ProbeVisibility,
  VerifyConfig,
} from '../types/index.js';
import { DOMAIN_PROBE_LIST } from './domain-packs.js';

export type CleanroomExecutor = (
  opts: CleanroomExecOptions
) => Promise<CleanroomExecResult>;

export interface ProbeListFilter {
  kind?: ProbeKind;
  visibility?: ProbeVisibility;
}

export interface ExecuteProbeOptions {
  workspaceDir: string;
  allowUnsandboxed?: boolean;
  projectConfigDir?: string;
  hostDataDir?: string;
  timeoutMs?: number;
  baseWorkspaceDir?: string;
}

export interface ExecutedProbeOutput {
  result: ProbeResult;
  artifactContent: string;
}

/**
 * Built-in probe metadata definitions.
 * Note: `builtin:ast-tamper-radar` runs in-process during Layer 1a,
 * while command-backed built-ins execute inside CleanroomRunner.
 */
export const BUILTIN_PROBES: ProbeDefinition[] = [
  {
    id: 'builtin:ast-tamper-radar',
    kind: 'deterministic',
    visibility: 'public',
    description:
      '0-token Tree-sitter / built-in AST Tamper Radar + docstring contract lock + diff-line coverage audit',
    command: '__builtin_tamper_radar__',
    hard_gate: true,
    timeout_ms: 15_000,
  },
  {
    id: 'builtin:node-test',
    kind: 'deterministic',
    visibility: 'public',
    description: 'Run Node.js built-in test runner (node --test) inside cleanroom',
    command: 'node',
    args: ['--test'],
    hard_gate: false,
    timeout_ms: 30_000,
    domains: ['typescript', 'javascript', 'node'],
  },
  {
    id: 'builtin:tsc-noemit',
    kind: 'deterministic',
    visibility: 'public',
    description: 'Run TypeScript typecheck (npx tsc --noEmit) inside cleanroom',
    command: 'node',
    args: ['./node_modules/typescript/bin/tsc', '--noEmit'],
    hard_gate: false,
    timeout_ms: 30_000,
    domains: ['typescript'],
  },
];

/**
 * Pluggable registry for builtin, plugin, and out-of-tree holdout probes.
 */
export function normalizeHoldoutId(id: string): string {
  return id.startsWith('holdout:') ? id.slice('holdout:'.length) : id;
}

export function toPrefixedHoldoutId(id: string): string {
  return id.startsWith('holdout:') ? id : `holdout:${id}`;
}

export class ProbeRegistry {
  private readonly probes = new Map<string, ProbeDefinition>();

  constructor(config?: VerifyConfig) {
    for (const builtin of BUILTIN_PROBES) {
      this.probes.set(builtin.id, { ...builtin });
    }
    for (const domainProbe of DOMAIN_PROBE_LIST) {
      this.probes.set(domainProbe.id, { ...domainProbe });
    }
    if (config?.probes) {
      for (const [id, def] of Object.entries(config.probes)) {
        this.probes.set(id, { ...def, id: def.id || id });
      }
    }
  }

  register(probe: ProbeDefinition): void {
    if (!probe.id || probe.id.trim().length === 0) {
      throw new Error('Probe definition must include a non-empty id');
    }
    this.probes.set(probe.id, { ...probe });
  }

  unregister(id: string): boolean {
    return this.probes.delete(id);
  }

  get(id: string): ProbeDefinition | undefined {
    const found = this.probes.get(id);
    return found ? { ...found } : undefined;
  }

  has(id: string): boolean {
    return this.probes.has(id);
  }

  list(filter?: ProbeListFilter): ProbeDefinition[] {
    const all = Array.from(this.probes.values());
    return all
      .filter((p) => {
        if (filter?.kind && p.kind !== filter.kind) return false;
        if (filter?.visibility && p.visibility !== filter.visibility) return false;
        return true;
      })
      .map((p) => ({ ...p }));
  }

  /**
   * Resolves probe IDs against registered probes and optional out-of-tree HoldoutSpecs.
   * Built-in `builtin:ast-tamper-radar` and `domain:*` pack probes are skipped here
   * since they are orchestrated in-process via Tamper Radar / `runDomainProbe`.
   */
  resolveExecutableProbes(
    ids: string[],
    holdouts: HoldoutSpec[] = []
  ): {
    resolved: ProbeDefinition[];
    missing: string[];
    domainTypes: DomainProbeType[];
    holdoutIds: string[];
  } {
    const holdoutMap = new Map<string, HoldoutSpec>();
    for (const h of holdouts) {
      holdoutMap.set(normalizeHoldoutId(h.id), h);
    }

    const resolved: ProbeDefinition[] = [];
    const missing: string[] = [];
    const domainTypes: DomainProbeType[] = [];
    const holdoutIds: string[] = [];
    const seenResolvedIds = new Set<string>();
    const seenMissingIds = new Set<string>();
    const seenHoldoutIds = new Set<string>();

    for (const rawId of ids) {
      if (rawId === 'builtin:ast-tamper-radar') {
        continue;
      }

      if (
        rawId === 'domain:research' ||
        rawId === 'domain:financial' ||
        rawId === 'domain:web' ||
        rawId === 'domain:legal'
      ) {
        const domain = rawId.slice('domain:'.length) as DomainProbeType;
        if (!domainTypes.includes(domain)) {
          domainTypes.push(domain);
        }
        continue;
      }

      // Any ID matching a stored holdout (whether `holdout:ho-xxx` or bare `ho-xxx`)
      // MUST route exclusively through the holdout budget-checked runner, never ProbeRegistry.
      const normalizedHoldoutId = normalizeHoldoutId(rawId);
      if (holdoutMap.has(normalizedHoldoutId)) {
        if (!seenHoldoutIds.has(normalizedHoldoutId)) {
          seenHoldoutIds.add(normalizedHoldoutId);
          holdoutIds.push(normalizedHoldoutId);
        }
        continue;
      }

      const registered = this.probes.get(rawId);
      if (registered) {
        if (registered.kind === 'holdout') {
          if (!seenHoldoutIds.has(normalizedHoldoutId)) {
            seenHoldoutIds.add(normalizedHoldoutId);
            holdoutIds.push(normalizedHoldoutId);
          }
          continue;
        }
        if (registered.command.startsWith('__domain_probe_')) {
          const domain = rawId.replace(/^domain:/, '') as DomainProbeType;
          if (!domainTypes.includes(domain)) {
            domainTypes.push(domain);
          }
          continue;
        }
        if (!seenResolvedIds.has(registered.id)) {
          seenResolvedIds.add(registered.id);
          resolved.push({ ...registered });
        }
        continue;
      }

      const canonicalMissing = rawId.startsWith('holdout:')
        ? toPrefixedHoldoutId(normalizedHoldoutId)
        : rawId;
      if (!seenMissingIds.has(canonicalMissing)) {
        seenMissingIds.add(canonicalMissing);
        missing.push(canonicalMissing);
      }
    }

    return { resolved, missing, domainTypes, holdoutIds };
  }

  /**
   * Executes a single probe inside the OS Cleanroom Runner.
   */
  async executeProbe(
    probe: ProbeDefinition,
    execFn: CleanroomExecutor,
    opts: ExecuteProbeOptions
  ): Promise<ExecutedProbeOutput> {
    if (probe.command === '__builtin_tamper_radar__') {
      throw new Error(
        'builtin:ast-tamper-radar is executed by Tamper Radar, not CleanroomRunner'
      );
    }
    if (probe.kind === 'holdout') {
      throw new Error(
        `Holdout probe ${probe.id} must execute exclusively through the holdout budget-checked runner`
      );
    }

    const timeoutMs = opts.timeoutMs ?? probe.timeout_ms ?? 30_000;
    const headRes = await execFn({
      workspaceDir: opts.workspaceDir,
      command: probe.command,
      args: probe.args,
      stdin: probe.stdin_payload,
      timeoutMs,
      allowUnsandboxed: opts.allowUnsandboxed,
      extraEnvAllowlist: probe.env_allow,
      projectConfigDir: opts.projectConfigDir,
      hostDataDir: opts.hostDataDir,
    });

    let baseExitCode: number | undefined;
    if (opts.baseWorkspaceDir && probe.hard_gate) {
      const baseRes = await execFn({
        workspaceDir: opts.baseWorkspaceDir,
        command: probe.command,
        args: probe.args,
        stdin: probe.stdin_payload,
        timeoutMs,
        allowUnsandboxed: opts.allowUnsandboxed,
        extraEnvAllowlist: probe.env_allow,
        projectConfigDir: opts.projectConfigDir,
        hostDataDir: opts.hostDataDir,
      });
      baseExitCode = baseRes.exit_code;
    }

    const metrics = parseProbeMetrics(headRes.stdout, headRes.stderr);
    const artifactContent = formatProbeArtifact(probe, headRes, baseExitCode);

    const passed = headRes.exit_code === 0 && !headRes.killed_reason;
    const result: ProbeResult = {
      id: probe.id,
      kind: probe.kind,
      visibility: probe.visibility,
      hard_gate: probe.hard_gate,
      status: passed ? 'passed' : 'failed',
      exit_code: headRes.exit_code,
      duration_ms: headRes.duration_ms,
      log_truncated: headRes.log_truncated,
      ...(headRes.killed_reason ? { killed_reason: headRes.killed_reason } : {}),
      ...(Object.keys(metrics).length > 0 ? { metrics } : {}),
      stdout_preview:
        probe.visibility === 'secret' ? undefined : headRes.stdout.slice(0, 1024),
      stderr_preview:
        probe.visibility === 'secret' ? undefined : headRes.stderr.slice(0, 1024),
      ...(baseExitCode !== undefined ? { base_rev_exit_code: baseExitCode } : {}),
    };

    return { result, artifactContent };
  }
}

export function holdoutToProbeDefinition(holdout: HoldoutSpec): ProbeDefinition {
  const id = holdout.id.startsWith('holdout:')
    ? holdout.id
    : `holdout:${holdout.id}`;
  return {
    id,
    kind: 'holdout',
    visibility: 'secret',
    description: `Out-of-tree holdout probe for ${holdout.work_id}`,
    command: holdout.command,
    args: holdout.args,
    timeout_ms: holdout.timeout_ms ?? 30_000,
    hard_gate: holdout.mode === 'hard_gate',
    stdin_payload: holdout.stdin_payload,
  };
}

function formatProbeArtifact(
  probe: ProbeDefinition,
  res: CleanroomExecResult,
  baseExitCode?: number
): string {
  const header = [
    `# Probe: ${probe.id}`,
    `# Kind: ${probe.kind} | Visibility: ${probe.visibility} | Driver: ${res.driver}`,
    `# Exit Code: ${res.exit_code} | Duration: ${res.duration_ms}ms | Truncated: ${res.log_truncated}`,
    ...(res.killed_reason ? [`# Killed Reason: ${res.killed_reason}`] : []),
    ...(baseExitCode !== undefined ? [`# Base Rev Exit Code: ${baseExitCode}`] : []),
    '--- STDOUT ---',
    res.stdout,
    '--- STDERR ---',
    res.stderr,
  ];
  return header.join('\n');
}

function parseProbeMetrics(
  stdout: string,
  stderr: string
): Record<string, number | string | boolean> {
  const metrics: Record<string, number | string | boolean> = {};
  const combined = `${stdout}\n${stderr}`;

  // Parse Node test runner summary lines (`# pass 12`, `# fail 0`, `# skipped 0`)
  const passMatch = combined.match(/^# pass (\d+)/m);
  const failMatch = combined.match(/^# fail (\d+)/m);
  const skipMatch = combined.match(/^# skipped (\d+)/m);

  if (passMatch) metrics.tests_passed = Number(passMatch[1]);
  if (failMatch) metrics.tests_failed = Number(failMatch[1]);
  if (skipMatch) metrics.tests_skipped = Number(skipMatch[1]);

  return metrics;
}
