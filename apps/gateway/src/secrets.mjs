import crypto from 'node:crypto';

/**
 * Envelope encryption for tenant upstream credentials & webhook signing secrets
 * using AES-256-GCM with fresh 12-byte CSPRNG IVs and bound Associated Data (AAD).
 *
 * Security invariants:
 * - Never falls back to plaintext storage when the key is missing.
 * - Binding AAD to `${tenantId}:${resourceId}` prevents ciphertext transplantation
 *   across tenants or resources even with database write access.
 */

const ALGO = 'aes-256-gcm';
const IV_BYTES = 12;

export class SecretsError extends Error {
  /**
   * @param {string} message
   * @param {number} [statusCode]
   */
  constructor(message, statusCode = 500) {
    super(message);
    this.name = 'SecretsError';
    this.statusCode = statusCode;
  }
}

/**
 * Parses a 32-byte encryption key from hex (64 chars) or base64 (44 chars).
 * @param {string | undefined | null} rawKey
 * @returns {Buffer | null}
 */
export function parseEncryptionKey(rawKey) {
  if (!rawKey || !String(rawKey).trim()) return null;
  const trimmed = String(rawKey).trim();
  if (/^[a-f0-9]{64}$/i.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }
  const b64 = Buffer.from(trimmed, 'base64');
  if (b64.length === 32) {
    return b64;
  }
  throw new SecretsError('CREDENTIALS_ENCRYPTION_KEY must be a 32-byte hex (64 chars) or base64 key', 500);
}

/**
 * Encrypts a UTF-8 plaintext secret using AES-256-GCM with tenant+resource AAD.
 * @param {string} plaintext
 * @param {{ key: Buffer | null; aad: string; keyId?: string }} opts
 * @returns {{ ciphertext: Buffer; iv: Buffer; tag: Buffer; keyId: string }}
 */
export function encryptSecret(plaintext, { key, aad, keyId = 'v1' }) {
  if (!key || key.length !== 32) {
    throw new SecretsError(
      'CREDENTIALS_ENCRYPTION_KEY is not configured; refusing to store secrets without encryption',
      503
    );
  }
  if (typeof plaintext !== 'string' || !plaintext) {
    throw new SecretsError('Secret value must be a non-empty string', 400);
  }
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGO, key, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { ciphertext, iv, tag, keyId };
}

/**
 * Decrypts an AES-256-GCM envelope and verifies its authentication tag + AAD.
 * @param {{ ciphertext: Buffer; iv: Buffer; tag: Buffer }} envelope
 * @param {{ key: Buffer | null; aad: string }} opts
 * @returns {string}
 */
export function decryptSecret(envelope, { key, aad }) {
  if (!key || key.length !== 32) {
    throw new SecretsError('CREDENTIALS_ENCRYPTION_KEY is not configured', 503);
  }
  try {
    const decipher = crypto.createDecipheriv(ALGO, key, envelope.iv);
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(envelope.tag);
    const out = Buffer.concat([decipher.update(envelope.ciphertext), decipher.final()]);
    return out.toString('utf8');
  } catch {
    throw new SecretsError('Failed to decrypt secret (invalid key, corrupted data, or AAD mismatch)', 500);
  }
}

/**
 * Creates a convenient secret box bound to a parsed master key.
 * @param {string | undefined | null} rawKey
 * @param {string} [keyId]
 */
export function createSecretBox(rawKey, keyId = 'v1') {
  const key = parseEncryptionKey(rawKey);
  return {
    isConfigured: () => Boolean(key),
    keyId,
    /** @param {string} plaintext @param {string} aad */
    encrypt: (plaintext, aad) => encryptSecret(plaintext, { key, aad, keyId }),
    /** @param {{ ciphertext: Buffer; iv: Buffer; tag: Buffer }} envelope @param {string} aad */
    decrypt: (envelope, aad) => decryptSecret(envelope, { key, aad }),
  };
}
