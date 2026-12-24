import * as crypto from 'node:crypto';
import type {
  DSSEEnvelope,
  DSSEVerifyResult,
  EvidenceBundle,
  KeypairInfo,
} from '../types/index.js';
import { computeKeyId } from './keys.js';

export const DSSE_PAYLOAD_TYPE = 'application/vnd.tobi-verify.evidence.v2+json';

function isValidBase64(value: string): boolean {
  if (value.length === 0 || value.length % 4 !== 0) {
    return false;
  }
  return /^[A-Za-z0-9+/]*={0,2}$/.test(value);
}

/**
 * Computes in-toto DSSE v1 Pre-Authentication Encoding (PAE):
 * "DSSEv1 " + byteLen(type) + " " + type + " " + byteLen(payload) + " " + payload
 */
export function pae(
  payloadType: string,
  payloadBytes: Uint8Array | Buffer | string,
): Buffer {
  const typeBuf = Buffer.from(payloadType, 'utf8');
  const payloadBuf = Buffer.isBuffer(payloadBytes)
    ? payloadBytes
    : typeof payloadBytes === 'string'
      ? Buffer.from(payloadBytes, 'utf8')
      : Buffer.from(payloadBytes);

  const header = Buffer.from(`DSSEv1 ${typeBuf.length} `, 'utf8');
  const middle = Buffer.from(` ${payloadBuf.length} `, 'utf8');
  return Buffer.concat([header, typeBuf, middle, payloadBuf]);
}

/**
 * Signs an EvidenceBundle using Ed25519 in an in-toto DSSE v1 envelope.
 */
export function signEvidenceBundle(
  bundle: EvidenceBundle,
  keypair: KeypairInfo,
): DSSEEnvelope {
  const payloadBytes = Buffer.from(JSON.stringify(bundle), 'utf8');
  const paeBytes = pae(DSSE_PAYLOAD_TYPE, payloadBytes);
  const sigBytes = crypto.sign(null, paeBytes, keypair.privateKeyPem);

  return {
    payloadType: DSSE_PAYLOAD_TYPE,
    payload: payloadBytes.toString('base64'),
    signatures: [
      {
        keyid: keypair.keyid,
        sig: sigBytes.toString('base64'),
      },
    ],
  };
}

/**
 * Verifies an in-toto DSSE v1 envelope against a PEM-encoded Ed25519 public key.
 */
export function verifyDSSEEnvelope(
  envelope: DSSEEnvelope,
  publicKeyPem: string,
): DSSEVerifyResult {
  if (!envelope || typeof envelope !== 'object') {
    return { valid: false, reason: 'Invalid DSSE envelope object' };
  }

  if (envelope.payloadType !== DSSE_PAYLOAD_TYPE) {
    return {
      valid: false,
      reason: `Unexpected payloadType: "${String(envelope.payloadType)}"`,
    };
  }

  if (typeof envelope.payload !== 'string' || !isValidBase64(envelope.payload)) {
    return { valid: false, reason: 'Invalid base64 payload in DSSE envelope' };
  }

  if (!Array.isArray(envelope.signatures) || envelope.signatures.length === 0) {
    return { valid: false, reason: 'DSSE envelope contains no signatures' };
  }

  let publicKey: crypto.KeyObject;
  let expectedKeyid: string;
  try {
    publicKey = crypto.createPublicKey(publicKeyPem);
    expectedKeyid = computeKeyId(publicKeyPem);
  } catch (err) {
    return {
      valid: false,
      reason: `Invalid public key: ${(err as Error).message}`,
    };
  }

  const payloadBytes = Buffer.from(envelope.payload, 'base64');
  const paeBytes = pae(envelope.payloadType, payloadBytes);

  let matchedValidSig = false;
  let lastErrorReason = 'No matching valid Ed25519 signature found';

  for (const sigEntry of envelope.signatures) {
    if (!sigEntry || typeof sigEntry.sig !== 'string' || !isValidBase64(sigEntry.sig)) {
      lastErrorReason = 'Malformed signature entry in DSSE envelope';
      continue;
    }

    if (typeof sigEntry.keyid === 'string' && sigEntry.keyid.length > 0 && sigEntry.keyid !== expectedKeyid) {
      lastErrorReason = `Key ID mismatch: expected ${expectedKeyid}, got ${sigEntry.keyid}`;
      continue;
    }

    const sigBytes = Buffer.from(sigEntry.sig, 'base64');
    if (sigBytes.length !== 64) {
      lastErrorReason = 'Invalid Ed25519 signature length';
      continue;
    }

    const ok = crypto.verify(null, paeBytes, publicKey, sigBytes);
    if (ok) {
      matchedValidSig = true;
      break;
    }
    lastErrorReason = 'Ed25519 signature verification failed';
  }

  if (!matchedValidSig) {
    return { valid: false, reason: lastErrorReason };
  }

  let parsedBundle: EvidenceBundle;
  try {
    parsedBundle = JSON.parse(payloadBytes.toString('utf8')) as EvidenceBundle;
  } catch (err) {
    return {
      valid: false,
      reason: `Decoded payload is not valid JSON: ${(err as Error).message}`,
    };
  }

  if (!parsedBundle || typeof parsedBundle !== 'object' || parsedBundle.schema_version !== 2) {
    return {
      valid: false,
      reason: 'Decoded payload is not a valid EvidenceBundle (schema_version !== 2)',
    };
  }

  return {
    valid: true,
    payload: parsedBundle,
    keyid: expectedKeyid,
  };
}
