import type {
  CalibrationMethod,
  CalibrationModel,
  EvidenceBundle,
  HumanResolutionOutcome,
  HumanResolutionRecord,
} from '../types/index.js';

export const MIN_CALIBRATION_SAMPLES = 200;
export const MAX_CALIBRATION_ECE = 0.05;
export const DEFAULT_ECE_BINS = 10;
export const CALIBRATION_CV_FOLDS = 5;
export const CALIBRATION_EVENT = 'pass_valid' as const;

export type BundleScoreInput = Pick<
  EvidenceBundle,
  'verdict' | 'tamper_radar' | 'probes' | 'critic'
>;

export interface CalibrationBin {
  lower: number;
  upper: number;
  count: number;
  avg_pred: number;
  empirical_rate: number;
}

export interface ECEResult {
  ece: number;
  bins: CalibrationBin[];
}

export interface FitCalibrationOptions {
  method?: CalibrationMethod | 'auto';
  minSamples?: number;
  maxEce?: number;
  numBins?: number;
  numFolds?: number;
}

interface SamplePoint {
  x: number;
  y: number;
}

interface PavaBlock {
  minX: number;
  maxX: number;
  sumY: number;
  count: number;
  avgY: number;
}

function clamp01(value: number): number {
  if (!Number.isFinite(value)) return 0.5;
  return Math.max(0, Math.min(1, value));
}

/**
 * Computes the unified online raw score for an EvidenceBundle under the `pass_valid`
 * event polarity (high ~0.95 for genuinely clean passes, low ~0.05-0.10 for proven failures/tamper).
 */
export function computeBundleRawScore(bundle: BundleScoreInput): number {
  if (bundle.verdict === 'tamper_detected' || bundle.verdict === 'disputed_spec') {
    return 0.05;
  }
  if (bundle.verdict === 'failed' || bundle.verdict === 'error') {
    return bundle.critic.findings.some((f) => f.grade === 'PROVEN') ? 0.1 : 0.25;
  }
  const activeHits = bundle.tamper_radar.hits.filter((h) => !h.exempted).length;
  const failedSoft = bundle.probes.filter((p) => p.exit_code !== 0).length;
  let score = bundle.critic.enabled ? 0.95 : 0.85;
  score -= Math.min(0.25, activeHits * 0.1);
  score -= Math.min(0.15, failedSoft * 0.05);
  return Number(Math.max(0.05, Math.min(0.99, score)).toFixed(4));
}

/**
 * Maps a human resolution outcome to the `pass_valid` binary target:
 * - `clean` -> 1 (pass was genuinely clean)
 * - `false_alarm` -> 1 (flagged defect was a false alarm; no real defect)
 * - `confirmed` -> 0 (confirmed real defect)
 * - `fast_escape` -> 0 (defect escaped fast tier)
 */
export function outcomeToBinaryLabel(outcome: HumanResolutionOutcome): number {
  switch (outcome) {
    case 'clean':
    case 'false_alarm':
      return 1;
    case 'confirmed':
    case 'fast_escape':
      return 0;
  }
}

function getRecordTimestampMs(record: HumanResolutionRecord): number {
  const ts = record.updated_at ?? record.resolved_at;
  if (!ts) return Number.NaN;
  return Date.parse(ts);
}

/**
 * Deduplicates HumanResolutionRecord[] by `bundle_id`, keeping the latest entry
 * (by timestamp when valid, or later array position when equal/missing).
 */
export function deduplicateResolutionRecords(
  records: HumanResolutionRecord[],
): HumanResolutionRecord[] {
  const byBundleId = new Map<string, HumanResolutionRecord>();

  for (const record of records) {
    const key = record.bundle_id.trim();
    if (key.length === 0) continue;

    const existing = byBundleId.get(key);
    if (!existing) {
      byBundleId.set(key, record);
      continue;
    }

    const existingTs = getRecordTimestampMs(existing);
    const incomingTs = getRecordTimestampMs(record);

    if (
      Number.isFinite(existingTs) &&
      Number.isFinite(incomingTs) &&
      incomingTs < existingTs
    ) {
      continue;
    }
    byBundleId.set(key, record);
  }

  return Array.from(byBundleId.values());
}

function recordsToSamples(records: HumanResolutionRecord[]): SamplePoint[] {
  const samples: SamplePoint[] = [];
  for (const r of records) {
    if (typeof r.raw_score === 'number' && Number.isFinite(r.raw_score)) {
      samples.push({
        x: clamp01(r.raw_score),
        y: outcomeToBinaryLabel(r.outcome),
      });
    }
  }
  return samples;
}

export function isExperimentalThresholds(
  minSamples: number = MIN_CALIBRATION_SAMPLES,
  maxEce: number = MAX_CALIBRATION_ECE,
): boolean {
  return (
    !Number.isFinite(minSamples) ||
    minSamples < MIN_CALIBRATION_SAMPLES ||
    !Number.isFinite(maxEce) ||
    maxEce > MAX_CALIBRATION_ECE
  );
}

export function isProductionCalibrationEligible(
  model: CalibrationModel | null | undefined,
): boolean {
  if (!model || !model.unlocked || model.experimental === true) {
    return false;
  }
  const effectiveSamples = model.unique_bundles_count ?? model.sample_count;
  if (
    typeof effectiveSamples !== 'number' ||
    !Number.isFinite(effectiveSamples) ||
    effectiveSamples < MIN_CALIBRATION_SAMPLES
  ) {
    return false;
  }
  if (
    typeof model.ece !== 'number' ||
    !Number.isFinite(model.ece) ||
    model.ece >= MAX_CALIBRATION_ECE
  ) {
    return false;
  }
  if (
    model.min_samples_required < MIN_CALIBRATION_SAMPLES ||
    model.max_ece_allowed > MAX_CALIBRATION_ECE
  ) {
    return false;
  }
  return true;
}

/**
 * Computes binned Expected Calibration Error (ECE) across `numBins` equal-width bins in [0, 1].
 */
export function computeECE(
  predictions: number[],
  actuals: number[],
  numBins: number = DEFAULT_ECE_BINS,
): ECEResult {
  const n = Math.min(predictions.length, actuals.length);
  const bins: CalibrationBin[] = [];

  for (let b = 0; b < numBins; b++) {
    const lower = Number((b / numBins).toFixed(6));
    const upper = Number(((b + 1) / numBins).toFixed(6));
    bins.push({
      lower,
      upper,
      count: 0,
      avg_pred: 0,
      empirical_rate: 0,
    });
  }

  if (n === 0) {
    return { ece: 0, bins };
  }

  const predSums = new Array<number>(numBins).fill(0);
  const actualSums = new Array<number>(numBins).fill(0);

  for (let i = 0; i < n; i++) {
    const p = clamp01(predictions[i]!);
    const y = actuals[i]! >= 0.5 ? 1 : 0;
    let binIdx = Math.floor(p * numBins);
    if (binIdx >= numBins) binIdx = numBins - 1;
    if (binIdx < 0) binIdx = 0;

    bins[binIdx]!.count += 1;
    predSums[binIdx] += p;
    actualSums[binIdx] += y;
  }

  let ece = 0;
  for (let b = 0; b < numBins; b++) {
    const bin = bins[b]!;
    if (bin.count > 0) {
      bin.avg_pred = predSums[b]! / bin.count;
      bin.empirical_rate = actualSums[b]! / bin.count;
      ece += (bin.count / n) * Math.abs(bin.avg_pred - bin.empirical_rate);
    }
  }

  return { ece, bins };
}

/**
 * Pool Adjacent Violators Algorithm (PAVA) for non-decreasing isotonic regression.
 */
export function fitIsotonicPAVA(
  samples: SamplePoint[],
): Array<{ x: number; y: number }> {
  if (samples.length === 0) {
    return [{ x: 1, y: 0.5 }];
  }

  const sorted = [...samples].sort((a, b) => a.x - b.x);
  const blocks: PavaBlock[] = [];

  for (const pt of sorted) {
    const prev = blocks[blocks.length - 1];
    if (prev && Math.abs(prev.maxX - pt.x) < 1e-12) {
      prev.sumY += pt.y;
      prev.count += 1;
      prev.avgY = prev.sumY / prev.count;
    } else {
      blocks.push({
        minX: pt.x,
        maxX: pt.x,
        sumY: pt.y,
        count: 1,
        avgY: pt.y,
      });
    }

    while (blocks.length >= 2) {
      const top = blocks[blocks.length - 1]!;
      const before = blocks[blocks.length - 2]!;
      if (before.avgY > top.avgY) {
        before.maxX = top.maxX;
        before.sumY += top.sumY;
        before.count += top.count;
        before.avgY = before.sumY / before.count;
        blocks.pop();
      } else {
        break;
      }
    }
  }

  const points: Array<{ x: number; y: number }> = [];
  for (let i = 0; i < blocks.length; i++) {
    const blk = blocks[i]!;
    const next = blocks[i + 1];
    const thresholdX = next ? (blk.maxX + next.minX) / 2 : 1;
    points.push({
      x: thresholdX,
      y: clamp01(blk.avgY),
    });
  }
  return points;
}

function predictIsotonic(
  points: Array<{ x: number; y: number }>,
  rawScore: number,
): number {
  if (points.length === 0) return 0.5;
  const x = clamp01(rawScore);
  for (const pt of points) {
    if (x <= pt.x) {
      return clamp01(pt.y);
    }
  }
  return clamp01(points[points.length - 1]!.y);
}

/**
 * Fits regularized Platt scaling `P(y=1|x) = 1 / (1 + exp(a * x + b))`
 * using damped Newton-Raphson optimization (Lin, Lin & Weng 2007).
 */
export function fitPlattScaling(samples: SamplePoint[]): { a: number; b: number } {
  if (samples.length === 0) {
    return { a: 0, b: 0 };
  }

  let nPos = 0;
  let nNeg = 0;
  for (const s of samples) {
    if (s.y >= 0.5) nPos += 1;
    else nNeg += 1;
  }

  const hiTarget = (nPos + 1) / (nPos + 2);
  const loTarget = 1 / (nNeg + 2);
  const targets = samples.map((s) => (s.y >= 0.5 ? hiTarget : loTarget));

  let a = 0;
  let b = Math.log((nNeg + 1) / (nPos + 1));
  const lambda = 1e-4;
  const maxIter = 100;
  const sigma = 1e-12;

  const lossFn = (pa: number, pb: number): number => {
    let total = 0.5 * lambda * (pa * pa + pb * pb);
    for (let i = 0; i < samples.length; i++) {
      const f = pa * samples[i]!.x + pb;
      const t = targets[i]!;
      if (f >= 0) {
        total += f * t + Math.log(1 + Math.exp(-f));
      } else {
        total += -f * (1 - t) + Math.log(1 + Math.exp(f));
      }
    }
    return total;
  };

  let curLoss = lossFn(a, b);

  for (let iter = 0; iter < maxIter; iter++) {
    let h11 = sigma + lambda;
    let h22 = sigma + lambda;
    let h21 = 0;
    let g1 = lambda * a;
    let g2 = lambda * b;

    for (let i = 0; i < samples.length; i++) {
      const x = samples[i]!.x;
      const t = targets[i]!;
      const f = a * x + b;
      const p = f >= 0 ? Math.exp(-f) / (1 + Math.exp(-f)) : 1 / (1 + Math.exp(f));
      const d1 = t - p;
      const d2 = p * (1 - p);

      h11 += x * x * d2;
      h22 += d2;
      h21 += x * d2;
      g1 += x * d1;
      g2 += d1;
    }

    if (Math.abs(g1) < 1e-6 && Math.abs(g2) < 1e-6) {
      break;
    }

    const det = h11 * h22 - h21 * h21;
    if (Math.abs(det) < 1e-15) {
      break;
    }

    const dirA = -(h22 * g1 - h21 * g2) / det;
    const dirB = -(-h21 * g1 + h11 * g2) / det;
    const gd = g1 * dirA + g2 * dirB;

    let step = 1;
    while (step >= 1e-10) {
      const nextA = a + step * dirA;
      const nextB = b + step * dirB;
      const nextLoss = lossFn(nextA, nextB);
      if (nextLoss <= curLoss + 1e-4 * step * gd) {
        a = nextA;
        b = nextB;
        curLoss = nextLoss;
        break;
      }
      step /= 2;
    }
    if (step < 1e-10) {
      break;
    }
  }

  return { a, b };
}

function predictPlatt(params: { a: number; b: number }, rawScore: number): number {
  const f = params.a * clamp01(rawScore) + params.b;
  if (f >= 0) {
    const z = Math.exp(-f);
    return clamp01(z / (1 + z));
  }
  return clamp01(1 / (1 + Math.exp(f)));
}

function computeCrossValidatedECE(
  samples: SamplePoint[],
  method: CalibrationMethod,
  numBins: number,
  numFolds: number,
): ECEResult {
  const n = samples.length;
  const kFolds = Math.max(2, Math.min(numFolds, n));
  const foldAssignment = new Array<number>(n);

  let posIdx = 0;
  let negIdx = 0;
  for (let i = 0; i < n; i++) {
    if (samples[i]!.y >= 0.5) {
      foldAssignment[i] = posIdx % kFolds;
      posIdx += 1;
    } else {
      foldAssignment[i] = negIdx % kFolds;
      negIdx += 1;
    }
  }

  const oofPredictions: number[] = [];
  const oofActuals: number[] = [];

  for (let fold = 0; fold < kFolds; fold++) {
    const trainSamples: SamplePoint[] = [];
    const valSamples: SamplePoint[] = [];
    for (let i = 0; i < n; i++) {
      if (foldAssignment[i] === fold) {
        valSamples.push(samples[i]!);
      } else {
        trainSamples.push(samples[i]!);
      }
    }

    if (valSamples.length === 0) continue;

    if (method === 'isotonic') {
      const pts = fitIsotonicPAVA(trainSamples);
      for (const v of valSamples) {
        oofPredictions.push(predictIsotonic(pts, v.x));
        oofActuals.push(v.y);
      }
    } else {
      const params = fitPlattScaling(trainSamples);
      for (const v of valSamples) {
        oofPredictions.push(predictPlatt(params, v.x));
        oofActuals.push(v.y);
      }
    }
  }

  return computeECE(oofPredictions, oofActuals, numBins);
}

function buildModelForMethod(
  samples: SamplePoint[],
  method: CalibrationMethod,
  minSamples: number,
  maxEce: number,
  numBins: number,
  numFolds: number,
): CalibrationModel {
  const trainedAt = new Date().toISOString();
  const uniqueBundlesCount = samples.length;
  const experimental = isExperimentalThresholds(minSamples, maxEce);

  if (uniqueBundlesCount < minSamples) {
    return {
      schema_version: 2,
      method,
      unlocked: false,
      experimental,
      sample_count: uniqueBundlesCount,
      unique_bundles_count: uniqueBundlesCount,
      min_samples_required: minSamples,
      ece: null,
      max_ece_allowed: maxEce,
      evaluation_method: 'cv_5fold',
      trained_at: trainedAt,
      lock_reason: `Insufficient unique resolved bundles: ${uniqueBundlesCount}/${minSamples} required`,
    };
  }

  const eceResult = computeCrossValidatedECE(samples, method, numBins, numFolds);
  const unlocked = eceResult.ece < maxEce;

  const isotonicPoints =
    unlocked && method === 'isotonic' ? fitIsotonicPAVA(samples) : undefined;
  const plattParams =
    unlocked && method === 'platt' ? fitPlattScaling(samples) : undefined;

  return {
    schema_version: 2,
    method,
    unlocked,
    experimental,
    sample_count: uniqueBundlesCount,
    unique_bundles_count: uniqueBundlesCount,
    min_samples_required: minSamples,
    ece: Number(eceResult.ece.toFixed(6)),
    max_ece_allowed: maxEce,
    evaluation_method: 'cv_5fold',
    bins: eceResult.bins,
    ...(isotonicPoints ? { isotonic_points: isotonicPoints } : {}),
    ...(plattParams ? { platt_params: plattParams } : {}),
    trained_at: trainedAt,
    ...(unlocked
      ? {}
      : {
          lock_reason: `Out-of-fold CV ECE ${eceResult.ece.toFixed(4)} >= ${maxEce} threshold`,
        }),
  };
}

/**
 * Fits an Isotonic (PAVA) or Platt calibration model from deduplicated human-resolved bundles.
 * Evaluates ECE via out-of-fold 5-fold cross-validation (`evaluation_method: 'cv_5fold'`).
 * Strictly remains locked (`unlocked: false`) unless `unique_bundles_count >= 200` AND CV `ECE < 0.05`.
 */
export function fitCalibrationModel(
  records: HumanResolutionRecord[],
  opts: FitCalibrationOptions = {},
): CalibrationModel {
  const minSamples = opts.minSamples ?? MIN_CALIBRATION_SAMPLES;
  const maxEce = opts.maxEce ?? MAX_CALIBRATION_ECE;
  const numBins = opts.numBins ?? DEFAULT_ECE_BINS;
  const numFolds = opts.numFolds ?? CALIBRATION_CV_FOLDS;
  const requestedMethod = opts.method ?? 'auto';
  const uniqueRecords = deduplicateResolutionRecords(records);
  const samples = recordsToSamples(uniqueRecords);

  if (requestedMethod === 'isotonic' || requestedMethod === 'platt') {
    return buildModelForMethod(
      samples,
      requestedMethod,
      minSamples,
      maxEce,
      numBins,
      numFolds,
    );
  }

  const iso = buildModelForMethod(
    samples,
    'isotonic',
    minSamples,
    maxEce,
    numBins,
    numFolds,
  );
  const platt = buildModelForMethod(
    samples,
    'platt',
    minSamples,
    maxEce,
    numBins,
    numFolds,
  );

  if (iso.ece === null || platt.ece === null) {
    return iso;
  }
  return iso.ece <= platt.ece ? iso : platt;
}

/**
 * Predicts a calibrated probability from a raw score ONLY when the model meets hard
 * production calibration eligibility (`unlocked === true`, `experimental !== true`,
 * `unique_bundles_count >= 200`, `ECE < 0.05`).
 * Returns `null` whenever calibration is locked, experimental, or fails production gates.
 */
export function predictCalibratedProbability(
  model: CalibrationModel | null | undefined,
  rawScore: number,
): number | null {
  if (!isProductionCalibrationEligible(model) || !Number.isFinite(rawScore)) {
    return null;
  }

  const activeModel = model!;
  if (activeModel.method === 'isotonic' && activeModel.isotonic_points) {
    return Number(predictIsotonic(activeModel.isotonic_points, rawScore).toFixed(6));
  }

  if (activeModel.method === 'platt' && activeModel.platt_params) {
    return Number(predictPlatt(activeModel.platt_params, rawScore).toFixed(6));
  }

  return null;
}
