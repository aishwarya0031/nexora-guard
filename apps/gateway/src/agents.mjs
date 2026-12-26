import crypto from 'node:crypto';
import { hashToken, sha256Digest } from './auth.mjs';

export const SAFE_AGENT_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;

/**
 * Typed error with HTTP status code for agent registry & policy admin operations.
 */
export class RegistryError extends Error {
  /**
   * @param {string} message
   * @param {number} statusCode
   * @param {string} [code]
   */
  constructor(message, statusCode = 400, code = 'REGISTRY_ERROR') {
    super(message);
    this.name = 'RegistryError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

/**
 * Generates a high-entropy CSPRNG agent credential token (`nxg_` + 256-bit base64url).
 * Returns both plaintext (to display once to the admin) and lowercase SHA-256 hex hash.
 */
export function generateAgentCredential() {
  const token = `nxg_${crypto.randomBytes(32).toString('base64url')}`;
  const tokenHash = hashToken(token).toLowerCase();
  return { token, tokenHash };
}

/**
 * Validates and sanitizes an agent ID.
 * @param {unknown} raw
 * @returns {string}
 */
export function assertValidAgentId(raw) {
  if (typeof raw !== 'string') {
    throw new RegistryError('agentId must be a non-empty string', 400, 'INVALID_AGENT_ID');
  }
  const clean = raw.trim();
  if (!SAFE_AGENT_ID_RE.test(clean) || clean.includes('..') || clean.includes('\0')) {
    throw new RegistryError(
      'Invalid agentId: must be 1-64 characters matching [a-zA-Z0-9][a-zA-Z0-9._-]*',
      400,
      'INVALID_AGENT_ID'
    );
  }
  return clean;
}

/**
 * @param {unknown} raw
 * @param {string} field
 * @param {number} maxLen
 * @param {boolean} [required]
 * @returns {string}
 */
function sanitizeTextField(raw, field, maxLen, required = false) {
  if (raw === undefined || raw === null) {
    if (required) throw new RegistryError(`${field} is required`, 400, 'INVALID_INPUT');
    return '';
  }
  if (typeof raw !== 'string') {
    throw new RegistryError(`${field} must be a string`, 400, 'INVALID_INPUT');
  }
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(raw)) {
    throw new RegistryError(`${field} contains invalid control characters`, 400, 'INVALID_INPUT');
  }
  const clean = raw.trim();
  if (required && !clean) {
    throw new RegistryError(`${field} cannot be empty`, 400, 'INVALID_INPUT');
  }
  if (clean.length > maxLen) {
    throw new RegistryError(`${field} exceeds maximum length of ${maxLen} characters`, 400, 'INVALID_INPUT');
  }
  return clean;
}

/**
 * Projects an internal agent record to a safe public/admin API representation.
 * NEVER includes `tokenHash` or any plaintext credential.
 * @param {object} row
 * @param {string} row.agentId
 * @param {string} row.displayName
 * @param {string} row.description
 * @param {'active' | 'disabled'} row.status
 * @param {string | null} row.tokenHash
 * @param {number} row.tokenVersion
 * @param {string | null} row.tokenRotatedAt
 * @param {string} row.createdAt
 * @param {string} row.updatedAt
 * @param {'registry' | 'env'} [source]
 */
export function toPublicAgent(row, source = 'registry') {
  return {
    agentId: row.agentId,
    displayName: row.displayName,
    description: row.description,
    status: row.status,
    hasToken: Boolean(row.tokenHash),
    tokenVersion: row.tokenVersion,
    tokenRotatedAt: row.tokenRotatedAt,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    source,
  };
}

/**
 * Constant-time lookup of a candidate plaintext token against internal agent records.
 * Scans every entry without early exit to avoid leaking position/existence via timing.
 * @param {string} token
 * @param {Array<{ agentId: string; status: 'active' | 'disabled'; tokenHash: string | null }>} records
 */
function matchAgentByTokenConstantTime(token, records) {
  if (!token || records.length === 0) return null;
  const candidateDigest = sha256Digest(token);
  /** @type {{ agentId: string; status: 'active' | 'disabled' } | null} */
  let matched = null;
  for (const rec of records) {
    if (!rec.tokenHash || !SHA256_HEX_RE.test(rec.tokenHash)) continue;
    const storedDigest = Buffer.from(rec.tokenHash, 'hex');
    if (
      storedDigest.length === candidateDigest.length &&
      crypto.timingSafeEqual(candidateDigest, storedDigest)
    ) {
      matched = { agentId: rec.agentId, status: rec.status };
    }
  }
  if (!matched || matched.status !== 'active') return null;
  return {
    id: matched.agentId,
    role: /** @type {'agent'} */ ('agent'),
    authMethod: /** @type {'registry_token'} */ ('registry_token'),
  };
}

/**
 * In-memory Agent Registry (for unit tests and non-persistent local mode).
 * Stores SHA-256 token hashes only — never plaintext credentials.
 */
export class InMemoryAgentRegistry {
  constructor() {
    /** @type {Map<string, { agentId: string; displayName: string; description: string; status: 'active' | 'disabled'; tokenHash: string | null; tokenVersion: number; tokenRotatedAt: string | null; createdAt: string; updatedAt: string }>} */
    this.agents = new Map();
  }

  /** @param {string} agentId */
  async has(agentId) {
    return this.agents.has(agentId);
  }

  /** @param {string} agentId */
  async get(agentId) {
    const rec = this.agents.get(agentId);
    return rec ? toPublicAgent(rec, 'registry') : null;
  }

  async list() {
    return Array.from(this.agents.values())
      .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt) || a.agentId.localeCompare(b.agentId))
      .map((rec) => toPublicAgent(rec, 'registry'));
  }

  /**
   * @param {{ agentId: string; displayName: string; description?: string }} input
   */
  async create(input) {
    const agentId = assertValidAgentId(input?.agentId);
    const displayName = sanitizeTextField(input?.displayName, 'displayName', 100, true);
    const description = sanitizeTextField(input?.description, 'description', 500, false);

    if (this.agents.has(agentId)) {
      throw new RegistryError(`Agent '${agentId}' already exists`, 409, 'AGENT_EXISTS');
    }

    const { token, tokenHash } = generateAgentCredential();
    const now = new Date().toISOString();
    const record = {
      agentId,
      displayName,
      description,
      status: /** @type {'active'} */ ('active'),
      tokenHash,
      tokenVersion: 1,
      tokenRotatedAt: now,
      createdAt: now,
      updatedAt: now,
    };
    this.agents.set(agentId, record);
    return { agent: toPublicAgent(record, 'registry'), token };
  }

  /**
   * @param {string} agentId
   * @param {{ displayName?: string; description?: string }} patch
   */
  async update(agentId, patch) {
    const cleanId = assertValidAgentId(agentId);
    const rec = this.agents.get(cleanId);
    if (!rec) throw new RegistryError(`Agent '${cleanId}' not found`, 404, 'AGENT_NOT_FOUND');

    if (patch?.displayName !== undefined) {
      rec.displayName = sanitizeTextField(patch.displayName, 'displayName', 100, true);
    }
    if (patch?.description !== undefined) {
      rec.description = sanitizeTextField(patch.description, 'description', 500, false);
    }
    rec.updatedAt = new Date().toISOString();
    return toPublicAgent(rec, 'registry');
  }

  /**
   * @param {string} agentId
   * @param {'active' | 'disabled'} status
   */
  async setStatus(agentId, status) {
    const cleanId = assertValidAgentId(agentId);
    if (status !== 'active' && status !== 'disabled') {
      throw new RegistryError("status must be 'active' or 'disabled'", 400, 'INVALID_STATUS');
    }
    const rec = this.agents.get(cleanId);
    if (!rec) throw new RegistryError(`Agent '${cleanId}' not found`, 404, 'AGENT_NOT_FOUND');
    rec.status = status;
    rec.updatedAt = new Date().toISOString();
    return toPublicAgent(rec, 'registry');
  }

  /** @param {string} agentId */
  async rotateToken(agentId) {
    const cleanId = assertValidAgentId(agentId);
    const rec = this.agents.get(cleanId);
    if (!rec) throw new RegistryError(`Agent '${cleanId}' not found`, 404, 'AGENT_NOT_FOUND');

    const { token, tokenHash } = generateAgentCredential();
    const now = new Date().toISOString();
    rec.tokenHash = tokenHash;
    rec.tokenVersion += 1;
    rec.tokenRotatedAt = now;
    rec.updatedAt = now;
    return { agent: toPublicAgent(rec, 'registry'), token };
  }

  /** @param {string} agentId */
  async revokeToken(agentId) {
    const cleanId = assertValidAgentId(agentId);
    const rec = this.agents.get(cleanId);
    if (!rec) throw new RegistryError(`Agent '${cleanId}' not found`, 404, 'AGENT_NOT_FOUND');

    rec.tokenHash = null;
    rec.tokenVersion += 1;
    rec.updatedAt = new Date().toISOString();
    return toPublicAgent(rec, 'registry');
  }

  /**
   * Authenticates a plaintext Bearer token against active registered agents.
   * @param {string | null | undefined} token
   */
  async authenticateToken(token) {
    if (!token) return null;
    return matchAgentByTokenConstantTime(token, Array.from(this.agents.values()));
  }
}

/**
 * Maps a PostgreSQL `agents` row to internal shape.
 * @param {Record<string, unknown>} row
 */
function mapPgAgentRow(row) {
  const iso = (v) => (v instanceof Date ? v.toISOString() : v ? String(v) : null);
  return {
    agentId: String(row.agent_id),
    displayName: String(row.display_name),
    description: String(row.description || ''),
    status: /** @type {'active' | 'disabled'} */ (row.status === 'disabled' ? 'disabled' : 'active'),
    tokenHash: typeof row.token_hash === 'string' ? row.token_hash.trim() : null,
    tokenVersion: Number(row.token_version || 1),
    tokenRotatedAt: iso(row.token_rotated_at),
    createdAt: iso(row.created_at) || new Date().toISOString(),
    updatedAt: iso(row.updated_at) || new Date().toISOString(),
  };
}

/**
 * PostgreSQL-backed persistent Agent Registry.
 * Stores SHA-256 token hashes only; never exposes `token_hash` in public projections.
 */
export class PostgresAgentRegistry {
  /**
   * @param {{ query: (text: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[] }> }} pool
   */
  constructor(pool) {
    this.pool = pool;
  }

  /** @param {string} agentId */
  async has(agentId) {
    const res = await this.pool.query('SELECT 1 FROM agents WHERE agent_id = $1', [agentId]);
    return res.rows.length > 0;
  }

  /** @param {string} agentId */
  async get(agentId) {
    const res = await this.pool.query(
      `SELECT agent_id, display_name, description, status, token_hash, token_version,
              token_rotated_at, created_at, updated_at
       FROM agents WHERE agent_id = $1`,
      [agentId]
    );
    if (res.rows.length === 0) return null;
    return toPublicAgent(mapPgAgentRow(res.rows[0]), 'registry');
  }

  async list() {
    const res = await this.pool.query(
      `SELECT agent_id, display_name, description, status, token_hash, token_version,
              token_rotated_at, created_at, updated_at
       FROM agents
       ORDER BY created_at DESC, agent_id ASC`
    );
    return res.rows.map((r) => toPublicAgent(mapPgAgentRow(r), 'registry'));
  }

  /**
   * @param {{ agentId: string; displayName: string; description?: string }} input
   */
  async create(input) {
    const agentId = assertValidAgentId(input?.agentId);
    const displayName = sanitizeTextField(input?.displayName, 'displayName', 100, true);
    const description = sanitizeTextField(input?.description, 'description', 500, false);

    const { token, tokenHash } = generateAgentCredential();
    const now = new Date().toISOString();
    try {
      const res = await this.pool.query(
        `INSERT INTO agents (
          agent_id, display_name, description, status, token_hash, token_version,
          token_rotated_at, created_at, updated_at
        ) VALUES ($1, $2, $3, 'active', $4, 1, $5, $5, $5)
        RETURNING agent_id, display_name, description, status, token_hash, token_version,
                  token_rotated_at, created_at, updated_at`,
        [agentId, displayName, description, tokenHash, now]
      );
      return { agent: toPublicAgent(mapPgAgentRow(res.rows[0]), 'registry'), token };
    } catch (err) {
      const code = /** @type {{ code?: string }} */ (err)?.code;
      if (code === '23505') {
        throw new RegistryError(`Agent '${agentId}' already exists`, 409, 'AGENT_EXISTS');
      }
      throw err;
    }
  }

  /**
   * @param {string} agentId
   * @param {{ displayName?: string; description?: string }} patch
   */
  async update(agentId, patch) {
    const cleanId = assertValidAgentId(agentId);
    const sets = ['updated_at = NOW()'];
    /** @type {unknown[]} */
    const params = [cleanId];

    if (patch?.displayName !== undefined) {
      params.push(sanitizeTextField(patch.displayName, 'displayName', 100, true));
      sets.push(`display_name = $${params.length}`);
    }
    if (patch?.description !== undefined) {
      params.push(sanitizeTextField(patch.description, 'description', 500, false));
      sets.push(`description = $${params.length}`);
    }

    const res = await this.pool.query(
      `UPDATE agents SET ${sets.join(', ')}
       WHERE agent_id = $1
       RETURNING agent_id, display_name, description, status, token_hash, token_version,
                 token_rotated_at, created_at, updated_at`,
      params
    );
    if (res.rows.length === 0) {
      throw new RegistryError(`Agent '${cleanId}' not found`, 404, 'AGENT_NOT_FOUND');
    }
    return toPublicAgent(mapPgAgentRow(res.rows[0]), 'registry');
  }

  /**
   * @param {string} agentId
   * @param {'active' | 'disabled'} status
   */
  async setStatus(agentId, status) {
    const cleanId = assertValidAgentId(agentId);
    if (status !== 'active' && status !== 'disabled') {
      throw new RegistryError("status must be 'active' or 'disabled'", 400, 'INVALID_STATUS');
    }
    const res = await this.pool.query(
      `UPDATE agents SET status = $2, updated_at = NOW()
       WHERE agent_id = $1
       RETURNING agent_id, display_name, description, status, token_hash, token_version,
                 token_rotated_at, created_at, updated_at`,
      [cleanId, status]
    );
    if (res.rows.length === 0) {
      throw new RegistryError(`Agent '${cleanId}' not found`, 404, 'AGENT_NOT_FOUND');
    }
    return toPublicAgent(mapPgAgentRow(res.rows[0]), 'registry');
  }

  /** @param {string} agentId */
  async rotateToken(agentId) {
    const cleanId = assertValidAgentId(agentId);
    const { token, tokenHash } = generateAgentCredential();
    const res = await this.pool.query(
      `UPDATE agents
       SET token_hash = $2,
           token_version = token_version + 1,
           token_rotated_at = NOW(),
           updated_at = NOW()
       WHERE agent_id = $1
       RETURNING agent_id, display_name, description, status, token_hash, token_version,
                 token_rotated_at, created_at, updated_at`,
      [cleanId, tokenHash]
    );
    if (res.rows.length === 0) {
      throw new RegistryError(`Agent '${cleanId}' not found`, 404, 'AGENT_NOT_FOUND');
    }
    return { agent: toPublicAgent(mapPgAgentRow(res.rows[0]), 'registry'), token };
  }

  /** @param {string} agentId */
  async revokeToken(agentId) {
    const cleanId = assertValidAgentId(agentId);
    const res = await this.pool.query(
      `UPDATE agents
       SET token_hash = NULL,
           token_version = token_version + 1,
           updated_at = NOW()
       WHERE agent_id = $1
       RETURNING agent_id, display_name, description, status, token_hash, token_version,
                 token_rotated_at, created_at, updated_at`,
      [cleanId]
    );
    if (res.rows.length === 0) {
      throw new RegistryError(`Agent '${cleanId}' not found`, 404, 'AGENT_NOT_FOUND');
    }
    return toPublicAgent(mapPgAgentRow(res.rows[0]), 'registry');
  }

  /**
   * Authenticates a plaintext Bearer token via SHA-256 hash lookup.
   * Uses constant-time digest comparison and rejects disabled or revoked agents.
   * @param {string | null | undefined} token
   */
  async authenticateToken(token) {
    if (!token) return null;
    const candidateHash = hashToken(token).toLowerCase();
    const res = await this.pool.query(
      `SELECT agent_id, status, token_hash
       FROM agents
       WHERE token_hash = $1`,
      [candidateHash]
    );
    if (res.rows.length === 0) return null;
    return matchAgentByTokenConstantTime(
      token,
      res.rows.map((r) => ({
        agentId: String(r.agent_id),
        status: /** @type {'active' | 'disabled'} */ (r.status === 'disabled' ? 'disabled' : 'active'),
        tokenHash: typeof r.token_hash === 'string' ? r.token_hash.trim() : null,
      }))
    );
  }
}
