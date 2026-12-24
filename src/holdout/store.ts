import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import {
  atomicWriteFile,
  computeRepoId,
  getHoldoutsDir,
  withProjectLock,
} from '../storage/index.js';
import type { HoldoutRecord, HoldoutSpec } from '../types/index.js';

export const DEFAULT_HOLDOUT_MAX_QUERIES = 3;

export interface HoldoutStoreOptions {
  hostDir?: string;
  repoId?: string;
}

export interface SaveHoldoutSetOptions extends HoldoutStoreOptions {
  maxQueries?: number;
}

export interface ConsumeHoldoutBudgetOptions extends HoldoutStoreOptions {
  count?: number;
  maxQueries?: number;
}

export interface ConsumeHoldoutBudgetResult {
  allowed: boolean;
  exhausted: boolean;
  queries_used: number;
  max_queries: number;
  record: HoldoutRecord;
}

export type HoldoutPromotionReason = 'human_pinned' | 'base_rev_passed';

function assertSafeWorkId(workId: string): string {
  const trimmed = workId.trim();
  if (
    trimmed.length === 0 ||
    trimmed === '.' ||
    trimmed === '..' ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    trimmed.includes('\0')
  ) {
    throw new Error(`Invalid work_id for holdout store: "${workId}"`);
  }
  return trimmed;
}

export function getHoldoutFilePath(
  repoId: string,
  workId: string,
  hostDir?: string,
): string {
  const safeWorkId = assertSafeWorkId(workId);
  const fileBase = safeWorkId.startsWith('ho-') ? safeWorkId : `ho-${safeWorkId}`;
  return path.join(getHoldoutsDir(repoId, hostDir), `${fileBase}.json`);
}

export function getHoldoutLockPath(
  repoId: string,
  workId: string,
  hostDir?: string,
): string {
  return `${getHoldoutFilePath(repoId, workId, hostDir)}.lock`;
}

async function resolveRepoId(
  projectDir: string,
  explicitRepoId?: string,
): Promise<string> {
  if (explicitRepoId && explicitRepoId.trim().length > 0) {
    return explicitRepoId.trim();
  }
  return computeRepoId(projectDir);
}

/**
 * Persists a Phase A HoldoutRecord out-of-tree under `<hostDataDir>/holdouts/<repo-sha256>/ho-<work-id>.json`
 * using atomic lockfile serialization.
 */
export async function saveHoldoutSet(
  projectDir: string,
  workId: string,
  holdouts: HoldoutSpec[],
  opts: SaveHoldoutSetOptions = {},
): Promise<HoldoutRecord> {
  const repoId = await resolveRepoId(projectDir, opts.repoId);
  const filePath = getHoldoutFilePath(repoId, workId, opts.hostDir);
  const lockPath = getHoldoutLockPath(repoId, workId, opts.hostDir);

  return withProjectLock(lockPath, async () => {
    await fs.mkdir(path.dirname(filePath), { recursive: true, mode: 0o700 });

    let existing: HoldoutRecord | null = null;
    try {
      const raw = await fs.readFile(filePath, 'utf8');
      existing = JSON.parse(raw) as HoldoutRecord;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw err;
      }
    }

    const now = new Date().toISOString();
    const maxQueries =
      opts.maxQueries ?? existing?.max_queries ?? DEFAULT_HOLDOUT_MAX_QUERIES;
    const queriesUsed = existing?.queries_used ?? 0;

    const normalizedHoldouts = holdouts.map((h) => ({
      ...h,
      work_id: workId,
      queries_used: queriesUsed,
      max_queries: maxQueries,
    }));

    const record: HoldoutRecord = {
      schema_version: 2,
      work_id: workId,
      repo_id: repoId,
      holdouts: normalizedHoldouts,
      queries_used: queriesUsed,
      max_queries: maxQueries,
      exhausted: queriesUsed >= maxQueries,
      created_at: existing?.created_at ?? now,
      updated_at: now,
    };

    await atomicWriteFile(filePath, JSON.stringify(record, null, 2) + '\n', 0o600);
    return record;
  });
}

/**
 * Loads an out-of-tree HoldoutRecord, or returns null if none exists yet.
 */
export async function loadHoldoutSet(
  projectDir: string,
  workId: string,
  opts: HoldoutStoreOptions = {},
): Promise<HoldoutRecord | null> {
  const repoId = await resolveRepoId(projectDir, opts.repoId);
  const filePath = getHoldoutFilePath(repoId, workId, opts.hostDir);

  try {
    const raw = await fs.readFile(filePath, 'utf8');
    return JSON.parse(raw) as HoldoutRecord;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return null;
    }
    throw err;
  }
}

/**
 * Atomically checks and consumes from the per-task holdout query budget (default max_queries: 3).
 * Uses lockfile serialization + atomic write so concurrent callers never suffer TOCTOU overshoot.
 */
export async function consumeHoldoutQueryBudget(
  projectDir: string,
  workId: string,
  opts: ConsumeHoldoutBudgetOptions = {},
): Promise<ConsumeHoldoutBudgetResult> {
  const repoId = await resolveRepoId(projectDir, opts.repoId);
  const filePath = getHoldoutFilePath(repoId, workId, opts.hostDir);
  const lockPath = getHoldoutLockPath(repoId, workId, opts.hostDir);
  const delta = opts.count ?? 1;
  if (!Number.isInteger(delta) || delta < 1) {
    throw new Error(`Invalid holdout budget consumption count: ${delta}`);
  }

  return withProjectLock(lockPath, async () => {
    await fs.mkdir(path.dirname(filePath), { recursive: true, mode: 0o700 });

    const now = new Date().toISOString();
    let record: HoldoutRecord;
    try {
      const raw = await fs.readFile(filePath, 'utf8');
      record = JSON.parse(raw) as HoldoutRecord;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw err;
      }
      const defaultMax = opts.maxQueries ?? DEFAULT_HOLDOUT_MAX_QUERIES;
      record = {
        schema_version: 2,
        work_id: workId,
        repo_id: repoId,
        holdouts: [],
        queries_used: 0,
        max_queries: defaultMax,
        exhausted: false,
        created_at: now,
        updated_at: now,
      };
    }

    const maxQueries = record.max_queries ?? opts.maxQueries ?? DEFAULT_HOLDOUT_MAX_QUERIES;
    record.max_queries = maxQueries;

    if (record.queries_used >= maxQueries || record.queries_used + delta > maxQueries) {
      record.exhausted = true;
      record.updated_at = now;
      await atomicWriteFile(filePath, JSON.stringify(record, null, 2) + '\n', 0o600);
      return {
        allowed: false,
        exhausted: true,
        queries_used: record.queries_used,
        max_queries: maxQueries,
        record,
      };
    }

    record.queries_used += delta;
    record.exhausted = record.queries_used >= maxQueries;
    record.updated_at = now;
    record.holdouts = record.holdouts.map((h) => ({
      ...h,
      queries_used: record.queries_used,
      max_queries: maxQueries,
    }));

    await atomicWriteFile(filePath, JSON.stringify(record, null, 2) + '\n', 0o600);

    return {
      allowed: true,
      exhausted: record.exhausted,
      queries_used: record.queries_used,
      max_queries: maxQueries,
      record,
    };
  });
}

/**
 * Pure helper promoting a single HoldoutSpec from `soft_check` to `hard_gate`.
 * Allowed ONLY with `human_pinned` or `base_rev_passed`.
 */
export function promoteHoldoutSpec(
  holdout: HoldoutSpec,
  reason: HoldoutPromotionReason,
): HoldoutSpec {
  if (reason !== 'human_pinned' && reason !== 'base_rev_passed') {
    throw new Error(
      `Invalid holdout promotion reason "${String(reason)}": must be "human_pinned" or "base_rev_passed"`,
    );
  }
  if (
    holdout.executable === false ||
    (holdout.assertions_count !== undefined && holdout.assertions_count <= 0) ||
    !holdout.stdin_payload ||
    holdout.stdin_payload.trim().length === 0
  ) {
    throw new Error(
      `Cannot promote holdout "${holdout.id}" to hard_gate: non-executable or zero assertions (executable=${String(holdout.executable)}, assertions_count=${String(holdout.assertions_count)})`,
    );
  }
  return {
    ...holdout,
    mode: 'hard_gate',
    promoted_by: reason,
  };
}

/**
 * Atomically promotes a stored holdout in `<hostDataDir>/holdouts/<repo-sha256>/ho-<work-id>.json`
 * from `soft_check` to `hard_gate` ONLY via `human_pinned` or `base_rev_passed`.
 */
export async function promoteHoldoutMode(
  projectDir: string,
  workId: string,
  holdoutId: string,
  reason: HoldoutPromotionReason,
  opts: HoldoutStoreOptions = {},
): Promise<HoldoutSpec> {
  if (reason !== 'human_pinned' && reason !== 'base_rev_passed') {
    throw new Error(
      `Invalid holdout promotion reason "${String(reason)}": must be "human_pinned" or "base_rev_passed"`,
    );
  }

  const repoId = await resolveRepoId(projectDir, opts.repoId);
  const filePath = getHoldoutFilePath(repoId, workId, opts.hostDir);
  const lockPath = getHoldoutLockPath(repoId, workId, opts.hostDir);

  return withProjectLock(lockPath, async () => {
    let record: HoldoutRecord;
    try {
      const raw = await fs.readFile(filePath, 'utf8');
      record = JSON.parse(raw) as HoldoutRecord;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        throw new Error(`Holdout record not found for work_id "${workId}"`);
      }
      throw err;
    }

    const idx = record.holdouts.findIndex((h) => h.id === holdoutId);
    if (idx === -1) {
      throw new Error(`Holdout "${holdoutId}" not found in work_id "${workId}"`);
    }

    const updated = promoteHoldoutSpec(record.holdouts[idx]!, reason);
    record.holdouts[idx] = updated;
    record.updated_at = new Date().toISOString();

    await atomicWriteFile(filePath, JSON.stringify(record, null, 2) + '\n', 0o600);
    return updated;
  });
}
