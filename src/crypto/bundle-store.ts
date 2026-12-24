import * as crypto from 'node:crypto';
import * as fsConstants from 'node:constants';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import {
  atomicWriteFile,
  getBundleArtifactsDir,
  getBundleFilePath,
  getBundleShardDir,
  getBundlesRootDir,
  getLegacyBundleArtifactsDir,
  getProjectLockPath,
  getProjectVerifyDir,
  normalizeBundleId,
  withProjectLock,
} from '../storage/index.js';
import type {
  BundleArtifactInput,
  BundleViewOptions,
  DSSEEnvelope,
  EvidenceBundle,
  KeypairInfo,
  WorkerSanitizedProjection,
} from '../types/index.js';
import { sanitizeBundleForWorker } from '../holdout/sanitizer.js';
import { signEvidenceBundle, verifyDSSEEnvelope } from './dsse.js';
import { ensureHostKeypair, loadHostPublicKey } from './keys.js';

export const MAX_BUNDLE_ARTIFACTS_BYTES = 50 * 1024 * 1024; // 50 MiB

export class BundleQuotaError extends Error {
  readonly totalBytes: number;
  readonly maxBytes: number;

  constructor(totalBytes: number, maxBytes: number = MAX_BUNDLE_ARTIFACTS_BYTES) {
    super(
      `Bundle artifact quota exceeded: ${totalBytes} bytes > ${maxBytes} bytes (50 MiB limit)`,
    );
    this.name = 'BundleQuotaError';
    this.totalBytes = totalBytes;
    this.maxBytes = maxBytes;
  }
}

export interface WriteSignedBundleOptions {
  hostDir?: string;
  keypair?: KeypairInfo;
  lockTimeoutMs?: number;
}

export interface WriteSignedBundleResult {
  envelope: DSSEEnvelope;
  bundle: EvidenceBundle;
  bundlePath: string;
  artifactPaths: string[];
}

export interface ReadBundleResult {
  envelope: DSSEEnvelope;
  bundle: EvidenceBundle;
  bundlePath: string;
}

export interface VerifyStoredBundleOptions {
  hostDir?: string;
  publicKeyPem?: string;
}

export interface VerifyStoredBundleResult {
  valid: boolean;
  reason?: string;
  bundle?: EvidenceBundle;
  envelope?: DSSEEnvelope;
  keyid?: string;
  verifiedArtifacts: string[];
}

function sha256Hex(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function validateRelativeArtifactSegments(rel: string, originalName: string): string {
  const segments = rel.split('/');
  for (const seg of segments) {
    if (seg.length === 0 || seg === '.' || seg === '..') {
      throw new Error(`Unsafe path segment in artifact name: "${originalName}"`);
    }
  }
  return segments.join('/');
}

function normalizeArtifactSubpath(name: string): string {
  const trimmed = name.trim();
  if (
    trimmed.length === 0 ||
    trimmed.includes('\0') ||
    trimmed.includes('\\') ||
    trimmed.startsWith('/')
  ) {
    throw new Error(`Invalid artifact name: "${name}"`);
  }

  const stripped = trimmed.startsWith('artifacts/')
    ? trimmed.slice('artifacts/'.length)
    : trimmed;

  if (stripped.length === 0) {
    throw new Error(`Invalid artifact name (empty subpath): "${name}"`);
  }

  return validateRelativeArtifactSegments(stripped, name);
}

async function assertNoSymlinksAlongPath(
  rootDir: string,
  targetPath: string,
): Promise<void> {
  const resolvedRoot = path.resolve(rootDir);
  const resolvedTarget = path.resolve(targetPath);
  const rel = path.relative(resolvedRoot, resolvedTarget);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(
      `Path escapes boundary "${resolvedRoot}": "${resolvedTarget}"`,
    );
  }

  const checkPath = async (p: string): Promise<void> => {
    try {
      const st = await fs.lstat(p);
      if (st.isSymbolicLink()) {
        throw new Error(`Symlink detected and rejected at: "${p}"`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return;
      }
      throw err;
    }
  };

  await checkPath(resolvedRoot);
  if (rel === '' || rel === '.') {
    return;
  }

  let current = resolvedRoot;
  for (const part of rel.split(path.sep)) {
    current = path.join(current, part);
    await checkPath(current);
  }
}

async function readRegularFileNoSymlink(
  boundaryRoot: string,
  filePath: string,
): Promise<Buffer> {
  await assertNoSymlinksAlongPath(boundaryRoot, filePath);

  const st = await fs.lstat(filePath);
  if (st.isSymbolicLink()) {
    throw new Error(`Symlink rejected: "${filePath}"`);
  }
  if (!st.isFile()) {
    throw new Error(`Non-regular file rejected: "${filePath}"`);
  }

  const noFollow =
    typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0;
  const flags = fsConstants.O_RDONLY | noFollow;

  const handle = await fs.open(filePath, flags);
  try {
    const fdStat = await handle.stat();
    if (!fdStat.isFile()) {
      throw new Error(`Non-regular file rejected on open: "${filePath}"`);
    }
    return await handle.readFile();
  } finally {
    await handle.close();
  }
}

/**
 * Writes an EvidenceBundle and its associated artifacts atomically under the project lockfile,
 * enforcing the 50 MiB per-bundle artifact quota, symlink-free artifact storage,
 * SHA-256 integrity digests, and in-toto DSSE v1 Ed25519 signing.
 */
export async function writeSignedBundle(
  projectDir: string,
  bundle: EvidenceBundle,
  artifacts: BundleArtifactInput[] = [],
  opts: WriteSignedBundleOptions = {},
): Promise<WriteSignedBundleResult> {
  const { id: canonicalEvId } = normalizeBundleId(bundle.id);

  const preparedArtifacts: Array<{
    subpath: string;
    relArtifactPath: string;
    buffer: Buffer;
    sha256: string;
    target: BundleArtifactInput['target'];
  }> = [];

  let totalBytes = 0;
  const seenNames = new Set<string>();

  for (const item of artifacts) {
    let subpath = normalizeArtifactSubpath(item.name);
    if (subpath.startsWith(`${canonicalEvId}/`)) {
      subpath = validateRelativeArtifactSegments(
        subpath.slice(`${canonicalEvId}/`.length),
        item.name,
      );
    }
    if (seenNames.has(subpath)) {
      throw new Error(`Duplicate artifact name in bundle: "${subpath}"`);
    }
    seenNames.add(subpath);

    const buffer = Buffer.isBuffer(item.content)
      ? item.content
      : Buffer.from(item.content, 'utf8');
    totalBytes += buffer.byteLength;
    if (totalBytes > MAX_BUNDLE_ARTIFACTS_BYTES) {
      throw new BundleQuotaError(totalBytes, MAX_BUNDLE_ARTIFACTS_BYTES);
    }

    preparedArtifacts.push({
      subpath,
      relArtifactPath: `artifacts/${canonicalEvId}/${subpath}`,
      buffer,
      sha256: sha256Hex(buffer),
      target: item.target,
    });
  }

  const bundleClone = structuredClone(bundle);

  for (const item of preparedArtifacts) {
    if (item.target.kind === 'probe') {
      const probe = bundleClone.probes.find(
        (p) => p.id === (item.target as { kind: 'probe'; probeId: string }).probeId,
      );
      if (!probe) {
        throw new Error(
          `Artifact target probe not found in bundle: "${item.target.probeId}"`,
        );
      }
      probe.log_artifact = item.relArtifactPath;
      probe.log_sha256 = item.sha256;
    } else {
      const finding = bundleClone.critic.findings.find(
        (f) => f.id === (item.target as { kind: 'finding'; findingId: string }).findingId,
      );
      if (!finding) {
        throw new Error(
          `Artifact target finding not found in bundle: "${item.target.findingId}"`,
        );
      }
      finding.proof_artifact = item.relArtifactPath;
      finding.proof_sha256 = item.sha256;
    }
  }

  const keypair = opts.keypair ?? (await ensureHostKeypair(opts.hostDir));
  const verifyDir = getProjectVerifyDir(projectDir);
  const bundlesRoot = getBundlesRootDir(projectDir);
  const shardDir = getBundleShardDir(projectDir, bundleClone.id);
  const artifactsDir = getBundleArtifactsDir(projectDir, bundleClone.id);
  const bundlePath = getBundleFilePath(projectDir, bundleClone.id);
  const lockPath = getProjectLockPath(projectDir);

  return withProjectLock(
    lockPath,
    async () => {
      await assertNoSymlinksAlongPath(projectDir, verifyDir);
      await fs.mkdir(verifyDir, { recursive: true });
      await assertNoSymlinksAlongPath(verifyDir, bundlesRoot);
      await fs.mkdir(bundlesRoot, { recursive: true });
      await assertNoSymlinksAlongPath(bundlesRoot, shardDir);
      await fs.mkdir(shardDir, { recursive: true });
      await assertNoSymlinksAlongPath(shardDir, artifactsDir);
      await fs.mkdir(artifactsDir, { recursive: true });

      const artifactPaths: string[] = [];
      for (const item of preparedArtifacts) {
        const destPath = path.resolve(artifactsDir, item.subpath);
        await assertNoSymlinksAlongPath(artifactsDir, destPath);
        await atomicWriteFile(destPath, item.buffer, 0o644);
        artifactPaths.push(destPath);
      }

      await assertNoSymlinksAlongPath(shardDir, bundlePath);
      const envelope = signEvidenceBundle(bundleClone, keypair);
      await atomicWriteFile(
        bundlePath,
        JSON.stringify(envelope, null, 2) + '\n',
        0o644,
      );

      return {
        envelope,
        bundle: bundleClone,
        bundlePath,
        artifactPaths,
      };
    },
    { timeoutMs: opts.lockTimeoutMs },
  );
}

/**
 * Reads a stored DSSE-signed EvidenceBundle from `.tobi-verify/bundles/<ab>/ev-<id>.dsse.json`.
 */
export async function readBundle(
  projectDir: string,
  evId: string,
): Promise<ReadBundleResult> {
  const verifyDir = getProjectVerifyDir(projectDir);
  const bundlePath = getBundleFilePath(projectDir, evId);
  const rawBuf = await readRegularFileNoSymlink(verifyDir, bundlePath);
  const envelope = JSON.parse(rawBuf.toString('utf8')) as DSSEEnvelope;

  if (!envelope || typeof envelope.payload !== 'string') {
    throw new Error(`Invalid DSSE envelope at "${bundlePath}"`);
  }

  const payloadJson = Buffer.from(envelope.payload, 'base64').toString('utf8');
  const bundle = JSON.parse(payloadJson) as EvidenceBundle;

  return {
    envelope,
    bundle,
    bundlePath,
  };
}

/**
 * Cryptographically verifies BOTH the DSSE Ed25519 signature AND every referenced
 * `log_sha256` / `proof_sha256` artifact on disk (rejecting missing, symlinked, or tampered files).
 */
export async function verifyStoredBundle(
  projectDir: string,
  evId: string,
  opts: VerifyStoredBundleOptions = {},
): Promise<VerifyStoredBundleResult> {
  const verifyDir = getProjectVerifyDir(projectDir);
  const shardDir = getBundleShardDir(projectDir, evId);
  const { id: canonicalEvId } = normalizeBundleId(evId);
  const artifactsDir = getBundleArtifactsDir(projectDir, evId);
  const legacyArtifactsDir = getLegacyBundleArtifactsDir(projectDir, evId);
  const bundlePath = getBundleFilePath(projectDir, evId);

  let envelope: DSSEEnvelope;
  try {
    const rawBuf = await readRegularFileNoSymlink(verifyDir, bundlePath);
    envelope = JSON.parse(rawBuf.toString('utf8')) as DSSEEnvelope;
  } catch (err) {
    return {
      valid: false,
      reason: `Failed to read bundle file: ${(err as Error).message}`,
      verifiedArtifacts: [],
    };
  }

  let publicKeyPem: string;
  try {
    publicKeyPem = opts.publicKeyPem ?? (await loadHostPublicKey(opts.hostDir));
  } catch (err) {
    return {
      valid: false,
      reason: `Failed to load host public key: ${(err as Error).message}`,
      verifiedArtifacts: [],
    };
  }

  const dsseResult = verifyDSSEEnvelope(envelope, publicKeyPem);
  if (!dsseResult.valid || !dsseResult.payload) {
    return {
      valid: false,
      reason: dsseResult.reason ?? 'DSSE verification failed',
      verifiedArtifacts: [],
    };
  }

  const bundle = dsseResult.payload;
  const artifactRefs: Array<{
    label: string;
    relPath?: string;
    expectedSha?: string;
  }> = [];

  for (const probe of bundle.probes ?? []) {
    if (probe.log_artifact !== undefined || probe.log_sha256 !== undefined) {
      artifactRefs.push({
        label: `probe:${probe.id}`,
        relPath: probe.log_artifact,
        expectedSha: probe.log_sha256,
      });
    }
  }

  for (const finding of bundle.critic?.findings ?? []) {
    if (finding.proof_artifact !== undefined || finding.proof_sha256 !== undefined) {
      artifactRefs.push({
        label: `finding:${finding.id}`,
        relPath: finding.proof_artifact,
        expectedSha: finding.proof_sha256,
      });
    }
  }

  const verifiedArtifacts: string[] = [];

  for (const ref of artifactRefs) {
    if (!ref.relPath || !ref.expectedSha) {
      return {
        valid: false,
        reason: `Incomplete artifact metadata for ${ref.label}`,
        verifiedArtifacts,
      };
    }

    let subpath: string;
    try {
      subpath = normalizeArtifactSubpath(ref.relPath);
    } catch (err) {
      return {
        valid: false,
        reason: `Invalid artifact path for ${ref.label}: ${(err as Error).message}`,
        verifiedArtifacts,
      };
    }

    if (!ref.relPath.startsWith('artifacts/')) {
      return {
        valid: false,
        reason: `Artifact path must reside under artifacts/ for ${ref.label}: "${ref.relPath}"`,
        verifiedArtifacts,
      };
    }

    const scopedPrefix = `artifacts/${canonicalEvId}/`;
    const isScoped = ref.relPath.startsWith(scopedPrefix);
    const baseArtifactsDir = isScoped ? artifactsDir : legacyArtifactsDir;
    const relativeSubpath = isScoped
      ? validateRelativeArtifactSegments(
          ref.relPath.slice(scopedPrefix.length),
          ref.relPath,
        )
      : subpath;

    const diskPath = path.resolve(baseArtifactsDir, relativeSubpath);
    try {
      await assertNoSymlinksAlongPath(shardDir, baseArtifactsDir);
      const bytes = await readRegularFileNoSymlink(baseArtifactsDir, diskPath);
      const actualSha = sha256Hex(bytes);
      if (actualSha !== ref.expectedSha.toLowerCase()) {
        return {
          valid: false,
          reason: `Artifact SHA-256 mismatch for ${ref.label} (${ref.relPath}): expected ${ref.expectedSha}, got ${actualSha}`,
          verifiedArtifacts,
        };
      }
      verifiedArtifacts.push(ref.relPath);
    } catch (err) {
      return {
        valid: false,
        reason: `Artifact verification failed for ${ref.label} (${ref.relPath}): ${(err as Error).message}`,
        verifiedArtifacts,
      };
    }
  }

  return {
    valid: true,
    bundle,
    envelope,
    keyid: dsseResult.keyid,
    verifiedArtifacts,
  };
}

/**
 * Formats an EvidenceBundle for human inspection (`--proven-only`) or
 * sanitized worker retry feedback (`--for-worker`, stripping secret holdout internals).
 */
export function formatBundleView(
  bundle: EvidenceBundle,
  opts: BundleViewOptions = {},
): EvidenceBundle | WorkerSanitizedProjection {
  if (opts.forWorker) {
    return sanitizeBundleForWorker(bundle, { provenOnly: opts.provenOnly });
  }

  const filteredFindings = opts.provenOnly
    ? bundle.critic.findings.filter((f) => f.grade === 'PROVEN')
    : [...bundle.critic.findings];

  return {
    ...bundle,
    critic: {
      ...bundle.critic,
      findings: filteredFindings,
    },
  };
}
