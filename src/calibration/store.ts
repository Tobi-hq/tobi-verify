import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import {
  atomicWriteFile,
  getProjectLockPath,
  getProjectVerifyDir,
  withProjectLock,
} from '../storage/index.js';
import type {
  CalibrationMethod,
  CalibrationModel,
  HumanResolutionRecord,
  RevisitTriggerState,
} from '../types/index.js';
import {
  MAX_CALIBRATION_ECE,
  MIN_CALIBRATION_SAMPLES,
  deduplicateResolutionRecords,
  fitCalibrationModel,
  isExperimentalThresholds,
} from './calibrator.js';
import {
  createDefaultRevisitTriggers,
  evaluateRevisitTriggers,
} from './triggers.js';

export interface CalibrationState {
  schema_version: 2;
  records: HumanResolutionRecord[];
  model: CalibrationModel | null;
  triggers: RevisitTriggerState;
  updated_at: string;
}

export interface RunProjectCalibrationOptions {
  method?: CalibrationMethod | 'auto';
  records?: HumanResolutionRecord[];
  minSamples?: number;
  maxEce?: number;
}

export interface RunProjectCalibrationResult {
  model: CalibrationModel;
  triggers: RevisitTriggerState;
  state: CalibrationState;
}

export function getCalibrationFilePath(projectDir: string): string {
  return path.join(getProjectVerifyDir(projectDir), 'calibration.json');
}

function createEmptyCalibrationState(): CalibrationState {
  return {
    schema_version: 2,
    records: [],
    model: null,
    triggers: createDefaultRevisitTriggers(),
    updated_at: new Date().toISOString(),
  };
}

async function readCalibrationStateFile(filePath: string): Promise<CalibrationState> {
  try {
    const raw = await fs.readFile(filePath, 'utf8');
    const parsed = JSON.parse(raw) as Partial<CalibrationState>;
    const rawRecords = Array.isArray(parsed.records) ? parsed.records : [];
    const records = deduplicateResolutionRecords(rawRecords);
    const triggers = parsed.triggers ?? evaluateRevisitTriggers(records);
    return {
      schema_version: 2,
      records,
      model: parsed.model ?? null,
      triggers,
      updated_at: parsed.updated_at ?? new Date().toISOString(),
    };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return createEmptyCalibrationState();
    }
    throw err;
  }
}

/**
 * Loads `.tobi-verify/calibration.json` (returning an empty default state if absent).
 */
export async function loadCalibrationState(
  projectDir: string,
): Promise<CalibrationState> {
  return readCalibrationStateFile(getCalibrationFilePath(projectDir));
}

/**
 * Atomically records (or updates by `bundle_id`) a human resolution under the project lockfile
 * and re-evaluates revisit triggers across unique bundles.
 */
export async function recordHumanResolution(
  projectDir: string,
  record: HumanResolutionRecord,
): Promise<CalibrationState> {
  const filePath = getCalibrationFilePath(projectDir);
  const lockPath = getProjectLockPath(projectDir);

  return withProjectLock(lockPath, async () => {
    const state = await readCalibrationStateFile(filePath);
    const now = new Date().toISOString();
    const targetBundleId = record.bundle_id.trim();
    const existingIdx = state.records.findIndex(
      (r) => r.bundle_id.trim() === targetBundleId,
    );

    if (existingIdx !== -1) {
      const existing = state.records[existingIdx]!;
      state.records[existingIdx] = {
        ...existing,
        ...record,
        bundle_id: targetBundleId,
        resolved_at: record.resolved_at || existing.resolved_at || now,
        updated_at: now,
      };
    } else {
      const normalizedRecord: HumanResolutionRecord = {
        ...record,
        bundle_id: targetBundleId,
        resolved_at: record.resolved_at || now,
      };
      state.records.push(normalizedRecord);
    }

    state.triggers = evaluateRevisitTriggers(state.records);
    state.updated_at = now;

    await atomicWriteFile(filePath, JSON.stringify(state, null, 2) + '\n', 0o644);
    return state;
  });
}

/**
 * Fits calibration model (Isotonic/Platt) and updates revisit triggers atomically under the project lockfile.
 */
export async function runProjectCalibration(
  projectDir: string,
  opts: RunProjectCalibrationOptions = {},
): Promise<RunProjectCalibrationResult> {
  const filePath = getCalibrationFilePath(projectDir);
  const lockPath = getProjectLockPath(projectDir);

  return withProjectLock(lockPath, async () => {
    const state = await readCalibrationStateFile(filePath);
    const minSamples = opts.minSamples ?? MIN_CALIBRATION_SAMPLES;
    const maxEce = opts.maxEce ?? MAX_CALIBRATION_ECE;
    const isExperimental = isExperimentalThresholds(minSamples, maxEce);

    const candidateRecords = opts.records
      ? deduplicateResolutionRecords(opts.records)
      : deduplicateResolutionRecords(state.records);

    const model = fitCalibrationModel(candidateRecords, {
      method: opts.method,
      minSamples,
      maxEce,
    });
    const triggers = evaluateRevisitTriggers(candidateRecords);

    if (isExperimental) {
      // Experimental runs must never overwrite or mutate persisted records, triggers, or model.
      return { model, triggers, state };
    }

    state.records = candidateRecords;
    state.model = model;
    state.triggers = triggers;
    state.updated_at = new Date().toISOString();

    await atomicWriteFile(filePath, JSON.stringify(state, null, 2) + '\n', 0o644);

    return { model, triggers, state };
  });
}

/**
 * Evaluates and persists quantitative revisit triggers from stored human resolution records.
 */
export async function evaluateProjectTriggers(
  projectDir: string,
): Promise<RevisitTriggerState> {
  const filePath = getCalibrationFilePath(projectDir);
  const lockPath = getProjectLockPath(projectDir);

  return withProjectLock(lockPath, async () => {
    const state = await readCalibrationStateFile(filePath);
    const triggers = evaluateRevisitTriggers(state.records);
    state.triggers = triggers;
    state.updated_at = new Date().toISOString();

    await atomicWriteFile(filePath, JSON.stringify(state, null, 2) + '\n', 0o644);
    return triggers;
  });
}
