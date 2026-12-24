import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import {
  ANTI_HONK_FALSE_ALARM_THRESHOLD,
  FAST_ESCAPE_RATE_THRESHOLD,
  MAX_CALIBRATION_ECE,
  MIN_CALIBRATION_SAMPLES,
  computeECE,
  evaluateProjectTriggers,
  evaluateRevisitTriggers,
  fitCalibrationModel,
  loadCalibrationState,
  predictCalibratedProbability,
  recordHumanResolution,
  runProjectCalibration,
} from '../../dist/calibration/index.js';
import { initProject } from '../../dist/storage/index.js';
import type { HumanResolutionRecord } from '../../dist/types/index.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeWellCalibratedRecords(count: number): HumanResolutionRecord[] {
  const records: HumanResolutionRecord[] = [];
  for (let i = 0; i < count; i++) {
    // Alternating high-confidence clean pass (score=0.95 -> pass_valid=1) and
    // low-confidence confirmed defect (score=0.05 -> pass_valid=0) yields near-zero ECE (< 0.02)
    const isPassValid = i % 2 === 0;
    records.push({
      bundle_id: `ev-${i.toString(16).padStart(8, '0')}`,
      outcome: isPassValid ? 'clean' : 'confirmed',
      raw_score: isPassValid ? 0.95 : 0.05,
      had_proven_finding: !isPassValid,
      resolved_at: '2026-12-24T00:00:00Z',
    });
  }
  return records;
}

function makeBadlyMiscalibratedRecords(count: number): HumanResolutionRecord[] {
  const records: HumanResolutionRecord[] = [];
  // Non-monotone zig-zag pattern: (0.0 -> 0), (0.3 -> 1), (0.7 -> 0), (1.0 -> 1)
  // Logistic Platt curve has positive slope across bins while empirical rates alternate 0,1,0,1 -> ECE > 0.20
  const pattern: Array<{ x: number; outcome: 'confirmed' | 'clean' }> = [
    { x: 0.0, outcome: 'clean' },
    { x: 0.3, outcome: 'confirmed' },
    { x: 0.7, outcome: 'clean' },
    { x: 1.0, outcome: 'confirmed' },
  ];
  for (let i = 0; i < count; i++) {
    const item = pattern[i % 4]!;
    records.push({
      bundle_id: `ev-bad-${i.toString(16).padStart(8, '0')}`,
      outcome: item.outcome,
      raw_score: item.x,
      resolved_at: '2026-12-24T00:00:00Z',
    });
  }
  return records;
}

after(async () => {
  for (const dir of tempDirs) {
    await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
});

describe('M3 Probability Calibration (Isotonic & Platt), Quantitative Revisit Triggers & Concurrency Suite', () => {
  it('stays locked at 199 samples and when ECE >= 0.05; unlocks at >= 200 samples with ECE < 0.05 for Isotonic PAVA and Platt', () => {
    assert.equal(MIN_CALIBRATION_SAMPLES, 200);
    assert.equal(MAX_CALIBRATION_ECE, 0.05);

    // 1. 199 samples -> locked (predictCalibratedProbability returns null)
    const records199 = makeWellCalibratedRecords(199);
    const model199Iso = fitCalibrationModel(records199, { method: 'isotonic' });
    assert.equal(model199Iso.unlocked, false);
    assert.equal(model199Iso.sample_count, 199);
    assert.equal(predictCalibratedProbability(model199Iso, 0.9), null);

    const model199Platt = fitCalibrationModel(records199, { method: 'platt' });
    assert.equal(model199Platt.unlocked, false);
    assert.equal(predictCalibratedProbability(model199Platt, 0.9), null);

    // 2. 210 samples with ECE >= 0.05 (U-shaped non-monotone for Platt) -> locked (returns null)
    const miscalibrated = makeBadlyMiscalibratedRecords(210);
    const badPlatt = fitCalibrationModel(miscalibrated, { method: 'platt' });
    assert.equal(badPlatt.sample_count, 210);
    assert.ok(badPlatt.ece !== null && badPlatt.ece >= 0.05, `Expected ECE >= 0.05, got ${badPlatt.ece}`);
    assert.equal(badPlatt.unlocked, false);
    assert.equal(predictCalibratedProbability(badPlatt, 0.5), null);

    // Also verify computeECE directly
    const highEce = computeECE([0.9, 0.9, 0.9, 0.9], [0, 0, 0, 0]);
    assert.ok(highEce.ece >= 0.85);

    // 3. 200 well-calibrated samples -> unlocked for BOTH Isotonic PAVA and Platt Scaling
    const records200 = makeWellCalibratedRecords(200);
    const goodIso = fitCalibrationModel(records200, { method: 'isotonic' });
    assert.equal(goodIso.unlocked, true);
    assert.ok(goodIso.ece !== null && goodIso.ece < 0.05);
    const pIsoHigh = predictCalibratedProbability(goodIso, 0.95);
    const pIsoLow = predictCalibratedProbability(goodIso, 0.05);
    assert.ok(pIsoHigh !== null && pIsoHigh > 0.8);
    assert.ok(pIsoLow !== null && pIsoLow < 0.2);

    const goodPlatt = fitCalibrationModel(records200, { method: 'platt' });
    assert.equal(goodPlatt.unlocked, true);
    assert.ok(goodPlatt.ece !== null && goodPlatt.ece < 0.05);
    const pPlattHigh = predictCalibratedProbability(goodPlatt, 0.95);
    const pPlattLow = predictCalibratedProbability(goodPlatt, 0.05);
    assert.ok(pPlattHigh !== null && pPlattHigh > 0.8);
    assert.ok(pPlattLow !== null && pPlattLow < 0.2);
  });

  it('activates Trigger 1 (Anti-Honk > 10% FP) and Trigger 2 (Fast-Tier Escape > 20%)', () => {
    assert.equal(ANTI_HONK_FALSE_ALARM_THRESHOLD, 0.10);
    assert.equal(FAST_ESCAPE_RATE_THRESHOLD, 0.20);

    // At exactly 10% FP (1/10) and 20% fast escape (1/5), triggers remain inactive
    const boundaryRecords: HumanResolutionRecord[] = [
      ...Array.from({ length: 9 }, (_, i) => ({
        bundle_id: `c-${i}`,
        outcome: 'confirmed' as const,
        raw_score: 0.9,
        had_proven_finding: true,
        resolved_at: '2026-12-24T00:00:00Z',
      })),
      {
        bundle_id: 'fa-0',
        outcome: 'false_alarm',
        raw_score: 0.9,
        had_proven_finding: true,
        resolved_at: '2026-12-24T00:00:00Z',
      },
      ...Array.from({ length: 4 }, (_, i) => ({
        bundle_id: `fc-${i}`,
        outcome: 'clean' as const,
        tier: 'fast' as const,
        evidence_level: 'L0_UNVERIFIED_GREEN' as const,
        raw_score: 0.1,
        resolved_at: '2026-12-24T00:00:00Z',
      })),
      {
        bundle_id: 'fe-0',
        outcome: 'fast_escape',
        tier: 'fast',
        evidence_level: 'L0_UNVERIFIED_GREEN',
        raw_score: 0.2,
        resolved_at: '2026-12-24T00:00:00Z',
      },
    ];

    const atBoundary = evaluateRevisitTriggers(boundaryRecords);
    assert.equal(atBoundary.anti_honk_active, false);
    assert.equal(atBoundary.fast_escape_guard_active, false);
    assert.equal(atBoundary.overrides.required_repro_runs, 2);
    assert.equal(atBoundary.overrides.promote_base_docstring_witness_to_fast, false);

    // Exceed both thresholds: 2/11 FP (18.2% > 10%) and 2/6 fast escapes (33.3% > 20%)
    const triggered = evaluateRevisitTriggers([
      ...boundaryRecords,
      {
        bundle_id: 'fa-1',
        outcome: 'false_alarm',
        raw_score: 0.8,
        had_proven_finding: true,
        resolved_at: '2026-12-24T00:00:00Z',
      },
      {
        bundle_id: 'fe-1',
        outcome: 'fast_escape',
        tier: 'fast',
        evidence_level: 'L0_UNVERIFIED_GREEN',
        raw_score: 0.3,
        resolved_at: '2026-12-24T00:00:00Z',
      },
    ]);

    assert.equal(triggered.anti_honk_active, true);
    assert.equal(triggered.overrides.required_repro_runs, 3);
    assert.equal(triggered.overrides.require_base_rev_differential, true);
    assert.equal(triggered.overrides.expanded_rubfake_exemptions, true);

    assert.equal(triggered.fast_escape_guard_active, true);
    assert.equal(triggered.overrides.promote_base_docstring_witness_to_fast, true);
  });

  it('handles 20 concurrent recordHumanResolution writers via lockfile with ZERO lost records', async () => {
    const root = await makeTempDir('tobi-m3-cal-conc-');
    const projectDir = path.join(root, 'project');
    const hostDir = path.join(root, 'host');
    await fs.mkdir(projectDir, { recursive: true });
    await fs.mkdir(hostDir, { recursive: true });
    await initProject(projectDir, { hostDir });

    const count = 20;
    await Promise.all(
      Array.from({ length: count }, (_, i) =>
        recordHumanResolution(projectDir, {
          bundle_id: `ev-conc-${i.toString().padStart(2, '0')}`,
          outcome: i < 4 ? 'false_alarm' : 'confirmed',
          raw_score: 0.85,
          had_proven_finding: true,
          resolved_at: '2026-12-24T00:00:00Z',
        }),
      ),
    );

    const state = await loadCalibrationState(projectDir);
    assert.equal(state.records.length, count, `Expected ${count} records, got ${state.records.length}`);
    assert.equal(state.triggers.anti_honk_active, true); // 4/20 = 20% > 10%

    const triggers = await evaluateProjectTriggers(projectDir);
    assert.equal(triggers.anti_honk_active, true);

    const cal = await runProjectCalibration(projectDir, { method: 'auto' });
    assert.equal(cal.model.unlocked, false);
    assert.equal(cal.model.sample_count, count);
  });
});
