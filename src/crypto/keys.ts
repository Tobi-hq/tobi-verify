import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import {
  getHostKeysDir,
  getHostPrivateKeyPath,
  getHostPublicKeyPath,
} from '../storage/paths.js';
import { atomicWriteFile, withProjectLock } from '../storage/lockfile.js';
import type { KeypairInfo } from '../types/index.js';

const PRIVATE_KEY_MODE = 0o600;
const PUBLIC_KEY_MODE = 0o644;

/**
 * Computes the SHA-256 hex fingerprint of a PEM-encoded public key's SPKI DER encoding.
 */
export function computeKeyId(publicKeyPem: string): string {
  const pubKey = crypto.createPublicKey(publicKeyPem);
  const spkiDer = pubKey.export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(spkiDer).digest('hex');
}

function derivePublicPemFromPrivate(privateKeyPem: string): string {
  const privKey = crypto.createPrivateKey(privateKeyPem);
  const pubKey = crypto.createPublicKey(privKey);
  return pubKey.export({ type: 'spki', format: 'pem' }).toString();
}

async function fileExists(filePath: string): Promise<boolean> {
  try {
    await fs.lstat(filePath);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return false;
    }
    throw err;
  }
}

/**
 * Ensures a host Ed25519 keypair exists under the out-of-repo host data directory.
 * Generates the keypair if missing and enforces 0600 (private) / 0644 (public) permissions.
 */
export async function ensureHostKeypair(hostDir?: string): Promise<KeypairInfo> {
  const keysDir = getHostKeysDir(hostDir);
  const privPath = getHostPrivateKeyPath(hostDir);
  const pubPath = getHostPublicKeyPath(hostDir);
  const lockPath = path.join(keysDir, 'keys.lock');

  return withProjectLock(lockPath, async () => {
    await fs.mkdir(keysDir, { recursive: true, mode: 0o700 });

    const privExists = await fileExists(privPath);
    const pubExists = await fileExists(pubPath);

    if (privExists) {
      const privateKeyPem = await fs.readFile(privPath, 'utf8');
      await fs.chmod(privPath, PRIVATE_KEY_MODE).catch(() => {});

      let publicKeyPem: string;
      if (pubExists) {
        publicKeyPem = await fs.readFile(pubPath, 'utf8');
        await fs.chmod(pubPath, PUBLIC_KEY_MODE).catch(() => {});
      } else {
        publicKeyPem = derivePublicPemFromPrivate(privateKeyPem);
        await atomicWriteFile(pubPath, publicKeyPem, PUBLIC_KEY_MODE);
      }

      return {
        privateKeyPem,
        publicKeyPem,
        keyid: computeKeyId(publicKeyPem),
      };
    }

    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    await atomicWriteFile(privPath, privateKey, PRIVATE_KEY_MODE);
    await atomicWriteFile(pubPath, publicKey, PUBLIC_KEY_MODE);

    return {
      privateKeyPem: privateKey,
      publicKeyPem: publicKey,
      keyid: computeKeyId(publicKey),
    };
  });
}

/**
 * Loads the host Ed25519 public key PEM from the host keys directory.
 */
export async function loadHostPublicKey(hostDir?: string): Promise<string> {
  const pubPath = getHostPublicKeyPath(hostDir);
  const publicKeyPem = await fs.readFile(pubPath, 'utf8');
  // Validate that the key parses as a valid public key.
  crypto.createPublicKey(publicKeyPem);
  return publicKeyPem;
}

/**
 * Loads both the host Ed25519 private and public keys along with keyid fingerprint.
 */
export async function loadHostKeypair(hostDir?: string): Promise<KeypairInfo> {
  const privPath = getHostPrivateKeyPath(hostDir);
  const pubPath = getHostPublicKeyPath(hostDir);

  const privateKeyPem = await fs.readFile(privPath, 'utf8');
  crypto.createPrivateKey(privateKeyPem);

  let publicKeyPem: string;
  if (await fileExists(pubPath)) {
    publicKeyPem = await fs.readFile(pubPath, 'utf8');
    crypto.createPublicKey(publicKeyPem);
  } else {
    publicKeyPem = derivePublicPemFromPrivate(privateKeyPem);
  }

  return {
    privateKeyPem,
    publicKeyPem,
    keyid: computeKeyId(publicKeyPem),
  };
}
