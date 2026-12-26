import crypto from 'node:crypto';

const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;

/**
 * Computes the raw 32-byte SHA-256 digest of a UTF-8 string.
 * @param {string} value
 * @returns {Buffer}
 */
export function sha256Digest(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest();
  //convert pass into 32bytes
}

/**
 * Computes a lowercase hex SHA-256 hash of a credential token.
 * Useful when generating GATEWAY_AGENT_TOKEN_HASHES / GATEWAY_ADMIN_TOKEN_HASHES.
 * @param {string} token
 * @returns {string}
 */
export function hashToken(token) {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
  //covert 32bytes into 64characters, converts the digest into a hexadecimal string.
}

/**
 * Extracts a Bearer token from an Authorization header value.
 * Returns null if the header is missing, malformed, or uses a different scheme.
 * @param {string | string[] | undefined} headerValue
 * @returns {string | null}
 */
export function extractBearerToken(headerValue) {
  if (typeof headerValue !== 'string') return null;
  const match = headerValue.match(/^Bearer\s+([^\s]+)$/i);
  if (!match) return null;
  const token = match[1].trim();
  return token.length > 0 ? token : null;
}

/**
 * Parses a JSON token map `{ "<id>": "<secret-or-sha256>" }` from an env var.
 * Throws a descriptive error without printing secret values on malformed input.
 * @param {string | undefined} rawJson
 * @param {string} envName
 * @param {{ isHash?: boolean }} [options]
 * @returns {Array<{ id: string; digest: Buffer; authMethod: 'bearer_token' | 'bearer_hash'; rawLength?: number }>}
 */
export function parseCredentialMap(rawJson, envName, options = {}) {
  if (!rawJson || !rawJson.trim()) return [];
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error(`Invalid JSON in ${envName}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${envName} must be a JSON object mapping principal ID to token`);
  }

  /** @type {Array<{ id: string; digest: Buffer; authMethod: 'bearer_token' | 'bearer_hash'; rawLength?: number }>} */
  const entries = [];
  for (const [id, value] of Object.entries(parsed)) {
    const cleanId = id.trim();
    if (!cleanId) {
      throw new Error(`${envName} contains an empty principal ID`);
    }
    if (typeof value !== 'string' || !value.trim()) {
      throw new Error(`${envName} has an empty credential for principal '${cleanId}'`);
    }
    const secret = value.trim();
    if (options.isHash) {
      if (!SHA256_HEX_RE.test(secret)) {
        throw new Error(`${envName} credential for '${cleanId}' must be a 64-char hex SHA-256 hash`);
      }
      entries.push({
        id: cleanId,
        digest: Buffer.from(secret.toLowerCase(), 'hex'),
        authMethod: 'bearer_hash',
      });
    } else {
      entries.push({
        id: cleanId,
        digest: sha256Digest(secret),
        authMethod: 'bearer_token',
        rawLength: secret.length,
      });
    }
  }
  return entries;
}

/**
 * Constant-time lookup of a candidate token against a list of hashed credentials.
 * @param {string} token
 * @param {Array<{ id: string; digest: Buffer; authMethod: 'bearer_token' | 'bearer_hash' }>} credentials
 * @param {'agent' | 'admin'} role
 * @returns {import('./types.d.ts').AuthenticatedPrincipal | null}
 */
function verifyTokenAgainstList(token, credentials, role) {
  if (!token || credentials.length === 0) return null;
  const candidateDigest = sha256Digest(token);

  /** @type {import('./types.d.ts').AuthenticatedPrincipal | null} */
  let matched = null;
  // Iterate across all entries without early exit to avoid leaking list position via timing.
  for (const cred of credentials) {
    if (cred.digest.length === candidateDigest.length && crypto.timingSafeEqual(candidateDigest, cred.digest)) {
      matched = {
        id: cred.id,
        role,
        authMethod: cred.authMethod,
      };
    }
  }
  return matched;
}

/**
 * Verifies agent and admin Bearer credentials using SHA-256 digests and
 * constant-time comparison (`crypto.timingSafeEqual`).
 */
export class TokenAuthenticator {
  /**
   * @param {object} options
   * @param {Array<{ id: string; digest: Buffer; authMethod: 'bearer_token' | 'bearer_hash' }>} [options.agentCredentials]
   * @param {Array<{ id: string; digest: Buffer; authMethod: 'bearer_token' | 'bearer_hash' }>} [options.adminCredentials]
   */
  constructor({ agentCredentials = [], adminCredentials = [] } = {}) {
    this.agentCredentials = agentCredentials;
    this.adminCredentials = adminCredentials;
  }

  hasAgentCredentials() {
    return this.agentCredentials.length > 0;
  }

  hasAdminCredentials() {
    return this.adminCredentials.length > 0;
  }

  /**
   * @param {string | null | undefined} token
   * @returns {import('./types.d.ts').AuthenticatedPrincipal | null}
   */
  authenticateAgentToken(token) {
    if (!token) return null;
    return verifyTokenAgainstList(token, this.agentCredentials, 'agent');
  }

  /**
   * @param {string | null | undefined} token
   * @returns {import('./types.d.ts').AuthenticatedPrincipal | null}
   */
  authenticateAdminToken(token) {
    if (!token) return null;
    return verifyTokenAgainstList(token, this.adminCredentials, 'admin');
  }

  /**
   * @param {Record<string, string | string[] | undefined>} headers
   * @returns {import('./types.d.ts').AuthenticatedPrincipal | null}
   */
  authenticateAgentHeaders(headers) {
    return this.authenticateAgentToken(extractBearerToken(headers?.authorization));
  }

  /**
   * @param {Record<string, string | string[] | undefined>} headers
   * @returns {import('./types.d.ts').AuthenticatedPrincipal | null}
   */
  authenticateAdminHeaders(headers) {
    return this.authenticateAdminToken(extractBearerToken(headers?.authorization));
  }
}

/**
 * Convenience builder from plaintext maps (useful for unit tests and local tooling).
 * @param {{ agents?: Record<string, string>; admins?: Record<string, string> }} maps
 */
export function createAuthenticatorFromMaps({ agents = {}, admins = {} } = {}) {
  const agentCredentials = Object.entries(agents).map(([id, token]) => ({
    id,
    digest: sha256Digest(token),
    authMethod: /** @type {'bearer_token'} */ ('bearer_token'),
  }));
  const adminCredentials = Object.entries(admins).map(([id, token]) => ({
    id,
    digest: sha256Digest(token),
    authMethod: /** @type {'bearer_token'} */ ('bearer_token'),
  }));
  return new TokenAuthenticator({ agentCredentials, adminCredentials });
}
