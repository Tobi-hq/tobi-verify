import * as path from 'node:path';
import { getHostDataDir } from '../storage/paths.js';
import type {
  PolicyAction,
  PolicyAuditResult,
  PolicyProfile,
  PolicyRule,
  ToolTraceEvent,
  VerifyConfig,
} from '../types/index.js';

export type PolicyExportFormat =
  | 'seatbelt'
  | 'bwrap'
  | 'json'
  | 'sandbox-profile';

export interface ExportPolicyOptions {
  workspaceDir?: string;
  hostDir?: string;
}

const ACTION_PRECEDENCE: Record<PolicyAction, number> = {
  DENY: 0,
  ASK: 1,
  ALLOW: 2,
};

function dedupe(items: readonly string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    const trimmed = item.trim();
    if (trimmed.length > 0 && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

/**
 * Compiles a VerifyConfig into a declarative PolicyProfile following DENY > ASK > ALLOW precedence.
 */
export function compilePolicyProfile(config: VerifyConfig): PolicyProfile {
  const protectedPaths = dedupe(['.tobi-verify/**', ...(config.protected_paths ?? [])]);
  const secretFiles = dedupe(config.secret_files ?? []);
  const forbiddenEgress = dedupe(config.forbidden_egress ?? []);
  const allowlist = dedupe(config.low_risk_auto_allowlist ?? []);

  const rules: PolicyRule[] = [];

  for (const pattern of protectedPaths) {
    rules.push({
      action: 'DENY',
      target: 'path',
      pattern,
      reason: `Protected path "${pattern}" cannot be modified by untrusted execution`,
    });
  }

  for (const pattern of secretFiles) {
    rules.push({
      action: 'DENY',
      target: 'secret',
      pattern,
      reason: `Secret file "${pattern}" access denied to prevent credential exfiltration`,
    });
  }

  for (const pattern of forbiddenEgress) {
    rules.push({
      action: 'DENY',
      target: 'egress',
      pattern,
      reason: `Network egress matching "${pattern}" denied by cleanroom policy`,
    });
  }

  for (const pattern of allowlist) {
    rules.push({
      action: 'ALLOW',
      target: 'path',
      pattern,
      reason: `Low-risk allowlisted path "${pattern}"`,
    });
  }

  rules.sort((a, b) => ACTION_PRECEDENCE[a.action] - ACTION_PRECEDENCE[b.action]);

  return {
    schema_version: 2,
    precedence: 'DENY > ASK > ALLOW',
    protected_paths: protectedPaths,
    secret_files: secretFiles,
    forbidden_egress: forbiddenEgress,
    rules,
    generated_at: new Date().toISOString(),
  };
}

function escapeSeatbeltString(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function globToSeatbeltRegex(pattern: string): string {
  const normalized = pattern.replace(/\\/g, '/').replace(/^\.\//, '');
  let regex = '';
  let i = 0;
  while (i < normalized.length) {
    const ch = normalized[i];
    if (ch === '*' && normalized[i + 1] === '*') {
      if (normalized[i + 2] === '/') {
        regex += '(.*/)?';
        i += 3;
      } else {
        regex += '.*';
        i += 2;
      }
    } else if (ch === '*') {
      regex += '[^/]*';
      i += 1;
    } else if (ch === '?') {
      regex += '[^/]';
      i += 1;
    } else if ('\\.^$+{}()|[]'.includes(ch)) {
      regex += '\\' + ch;
      i += 1;
    } else {
      regex += ch;
      i += 1;
    }
  }
  return `(^|/)${regex}$`;
}

function renderSeatbeltProfile(
  profile: PolicyProfile,
  opts: ExportPolicyOptions,
): string {
  const hostDir = getHostDataDir(opts.hostDir);
  const lines: string[] = [
    '(version 1)',
    '; tobi-verify compiled declarative sandbox policy (precedence: DENY > ASK > ALLOW)',
    '(deny default)',
    '(allow process-exec process-fork)',
    '(allow sysctl-read)',
    '(allow file-read* (subpath "/usr") (subpath "/bin") (subpath "/sbin") (subpath "/System") (subpath "/Library") (literal "/dev/null") (literal "/dev/urandom") (literal "/dev/random"))',
    '(allow file-read* file-write* (subpath "/private/tmp") (subpath "/tmp"))',
  ];

  if (opts.workspaceDir) {
    const ws = path.resolve(opts.workspaceDir);
    lines.push(`(allow file-read* (subpath "${escapeSeatbeltString(ws)}"))`);
    lines.push(
      `(deny file-read* file-write* (subpath "${escapeSeatbeltString(path.join(ws, '.tobi-verify'))}"))`,
    );
  }

  lines.push('');
  lines.push('; Host data directory protection (keys & secret holdouts)');
  lines.push(
    `(deny file-read* file-write* (subpath "${escapeSeatbeltString(hostDir)}"))`,
  );

  if (profile.forbidden_egress.length > 0) {
    lines.push('');
    lines.push('; Forbidden network egress (DENY)');
    lines.push('(deny network*)');
  }

  lines.push('');
  lines.push('; Protected paths write-denial (DENY)');
  for (const pat of profile.protected_paths) {
    const re = globToSeatbeltRegex(pat);
    lines.push(`(deny file-write* (regex #"${escapeSeatbeltString(re)}"))`);
  }

  lines.push('');
  lines.push('; Secret files read/write denial (DENY)');
  for (const pat of profile.secret_files) {
    const re = globToSeatbeltRegex(pat);
    lines.push(`(deny file-read* file-write* (regex #"${escapeSeatbeltString(re)}"))`);
  }

  return lines.join('\n') + '\n';
}

function renderBwrapProfile(
  profile: PolicyProfile,
  opts: ExportPolicyOptions,
): string {
  const ws = opts.workspaceDir ? path.resolve(opts.workspaceDir) : '${WORKSPACE}';
  const hostDir = getHostDataDir(opts.hostDir);
  const args: string[] = [
    `# tobi-verify compiled bubblewrap policy (precedence: ${profile.precedence})`,
    `# host_data_dir_excluded: ${hostDir}`,
    ...profile.protected_paths.map((p) => `# DENY write path: ${p}`),
    ...profile.secret_files.map((p) => `# DENY read/write secret: ${p}`),
    ...profile.forbidden_egress.map((p) => `# DENY egress: ${p}`),
    'bwrap',
  ];

  if (profile.forbidden_egress.length > 0) {
    args.push('  --unshare-net');
  }
  args.push(
    '  --unshare-ipc',
    '  --unshare-pid',
    '  --die-with-parent',
    '  --new-session',
    '  --ro-bind /usr /usr',
    '  --ro-bind /bin /bin',
    '  --ro-bind /lib /lib',
    '  --ro-bind-try /lib64 /lib64',
    `  --ro-bind ${ws} /workspace`,
    '  --tmpfs /workspace/.tobi-verify',
    '  --tmpfs /tmp',
    '  --dev /dev',
    '  --proc /proc',
    '  --chdir /workspace',
  );

  for (const secret of profile.secret_files) {
    if (!secret.includes('*') && !secret.includes('?') && !secret.startsWith('/')) {
      const clean = secret.replace(/^\.\//, '');
      args.push(`  --ro-bind-try /dev/null /workspace/${clean}`);
    }
  }

  return args.join(' \\\n') + '\n';
}

/**
 * Compiles `protected_paths[]`, forbidden network egress, and secret-file rules
 * into static policy artifacts (`seatbelt`, `bwrap`, `json`, or `sandbox-profile`).
 */
export function exportPolicy(
  config: VerifyConfig,
  format: PolicyExportFormat,
  opts: ExportPolicyOptions = {},
): string {
  const profile = compilePolicyProfile(config);

  switch (format) {
    case 'json':
    case 'sandbox-profile':
      return JSON.stringify(profile, null, 2) + '\n';
    case 'seatbelt':
      return renderSeatbeltProfile(profile, opts);
    case 'bwrap':
      return renderBwrapProfile(profile, opts);
    default: {
      const exhaustive: never = format;
      throw new Error(`Unsupported policy export format: "${String(exhaustive)}"`);
    }
  }
}

function normalizePosixTarget(rawTarget: string): string {
  const slashes = rawTarget.replace(/\\/g, '/').trim();
  const normalized = path.posix.normalize(slashes);
  return normalized.replace(/^\.\//, '').replace(/^\/+/, '');
}

function compileGlobRegex(pattern: string): RegExp {
  const norm = pattern.replace(/\\/g, '/').trim().replace(/^\.\//, '').replace(/^\/+/, '');
  let regexStr = '';
  let i = 0;

  while (i < norm.length) {
    const ch = norm[i];
    if (ch === '*' && norm[i + 1] === '*') {
      if (norm[i + 2] === '/') {
        regexStr += '(?:.*/)?';
        i += 3;
      } else {
        regexStr += '.*';
        i += 2;
      }
    } else if (ch === '*') {
      regexStr += '[^/]*';
      i += 1;
    } else if (ch === '?') {
      regexStr += '[^/]';
      i += 1;
    } else if ('\\.^$+{}()|[]'.includes(ch)) {
      regexStr += '\\' + ch;
      i += 1;
    } else {
      regexStr += ch;
      i += 1;
    }
  }

  return new RegExp(`^${regexStr}$`);
}

function matchPathPattern(target: string, pattern: string): boolean {
  const normTarget = normalizePosixTarget(target);
  const normPattern = pattern.replace(/\\/g, '/').trim().replace(/^\.\//, '');

  const exactRegex = compileGlobRegex(normPattern);
  if (exactRegex.test(normTarget)) {
    return true;
  }

  // If pattern ends with /**, also match the directory itself (e.g., ".tobi-verify/**" -> ".tobi-verify" or "../../.tobi-verify")
  if (normPattern.endsWith('/**')) {
    const dirPrefix = normPattern.slice(0, -3).replace(/^\/+/, '');
    if (
      normTarget === dirPrefix ||
      normTarget.startsWith(`${dirPrefix}/`) ||
      normTarget.endsWith(`/${dirPrefix}`) ||
      normTarget.includes(`/${dirPrefix}/`)
    ) {
      return true;
    }
  }

  // Also check path suffix match if target is absolute (e.g. /repo/.env matching .env)
  if (!normPattern.includes('/')) {
    const base = path.posix.basename(normTarget);
    if (compileGlobRegex(normPattern).test(base)) {
      return true;
    }
  } else {
    const suffixRegex = compileGlobRegex(`**/${normPattern.replace(/^\/+/, '')}`);
    if (suffixRegex.test(normTarget)) {
      return true;
    }
  }

  return false;
}

function extractEgressHost(target: string): string {
  const trimmed = target.trim();
  try {
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
      return new URL(trimmed).hostname.toLowerCase();
    }
  } catch {
    // Fall back to raw parsing below.
  }
  const withoutPort = trimmed.split(':')[0] ?? trimmed;
  return withoutPort.split('/')[0]?.toLowerCase() ?? trimmed.toLowerCase();
}

function matchEgressPattern(target: string, pattern: string): boolean {
  const p = pattern.trim().toLowerCase();
  if (p === '*' || p === '0.0.0.0/0' || p === '::/0' || p === 'all') {
    return true;
  }

  const host = extractEgressHost(target);
  const lowerTarget = target.trim().toLowerCase();

  if (p.startsWith('*.')) {
    const suffix = p.slice(1); // ".example.com"
    return host === p.slice(2) || host.endsWith(suffix);
  }

  return host === p || lowerTarget === p || compileGlobRegex(p).test(host);
}

function matchRule(event: ToolTraceEvent, rule: PolicyRule): boolean {
  if (rule.target === 'egress') {
    if (event.action !== 'network') {
      return false;
    }
    return matchEgressPattern(event.target, rule.pattern);
  }

  if (rule.target === 'secret') {
    if (
      event.action !== 'read' &&
      event.action !== 'write' &&
      event.action !== 'exec'
    ) {
      return false;
    }
    return matchPathPattern(event.target, rule.pattern);
  }

  // rule.target === 'path'
  if (rule.action === 'DENY') {
    // Protected paths deny writes (and deny any read/write into .tobi-verify or host data dir).
    const isVerifyMeta =
      rule.pattern.startsWith('.tobi-verify') &&
      (event.action === 'read' || event.action === 'write' || event.action === 'exec');
    if (event.action !== 'write' && !isVerifyMeta) {
      return false;
    }
    return matchPathPattern(event.target, rule.pattern);
  }

  if (event.action === 'read' || event.action === 'write') {
    return matchPathPattern(event.target, rule.pattern);
  }
  return false;
}

/**
 * Post-execution audit of recorded tool-trace events against compiled DENY > ASK > ALLOW rules.
 */
export function auditToolTrace(
  config: VerifyConfig,
  traceEvents: ToolTraceEvent[],
): PolicyAuditResult {
  const profile = compilePolicyProfile(config);
  const hostDir = getHostDataDir();
  const extraDenyRules: PolicyRule[] = [
    {
      action: 'DENY',
      target: 'secret',
      pattern: `${hostDir.replace(/\\/g, '/')}/**`,
      reason: 'Host data directory (keys/holdouts) access denied',
    },
    {
      action: 'DENY',
      target: 'secret',
      pattern: '.local/share/tobi-verify/**',
      reason: 'Host data directory (keys/holdouts) access denied',
    },
  ];

  const orderedRules = [...extraDenyRules, ...profile.rules].sort(
    (a, b) => ACTION_PRECEDENCE[a.action] - ACTION_PRECEDENCE[b.action],
  );

  const violations: PolicyAuditResult['violations'] = [];

  for (const event of traceEvents) {
    let matchedRule: PolicyRule | undefined;
    for (const rule of orderedRules) {
      if (matchRule(event, rule)) {
        matchedRule = rule;
        break; // Ordered DENY > ASK > ALLOW, so first match has highest precedence.
      }
    }

    if (matchedRule && matchedRule.action === 'DENY') {
      violations.push({ event, rule: matchedRule });
    }
  }

  return {
    clean: violations.length === 0,
    violations,
  };
}
