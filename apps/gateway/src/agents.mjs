import crypto from 'node:crypto';
import { hashToken, sha256Digest } from './auth.mjs';
import { AUTH_INVALIDATE_CHANNEL } from './policy-sync.mjs';
import { DEFAULT_TENANT_ID, assertValidTenantId, withTenant } from './tenant-db.mjs';

export const SAFE_AGENT_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;
const NGK_LIVE_RE = /^ngk_live_([a-zA-Z0-9]{8})_([A-Za-z0-9_-]{32,})$/;

/**
 * Simple bounded LRU cache with TTL for authenticated API key lookups.
 * Stores `{ agentId, status, expiresAtMs, cachedUntilMs }` keyed by HMAC/SHA hash.
 */
class AuthLruCache {
  /** @param {{ maxSize?: number; ttlMs?: number }} [opts] */
  constructor({ maxSize = 10_000, ttlMs = 30_000 } = {}) {
    this.maxSize = maxSize;
    this.ttlMs = ttlMs;
    /** @type {Map<string, { agentId: string; tenantId?: string; status: 'active' | 'disabled'; expiresAt: string | null; cachedUntil: number }>} */
    this.map = new Map();
  }

  /** @param {string} keyHash */
  get(keyHash) {
    const entry = this.map.get(keyHash);
    if (!entry) return null;
    if (Date.now() > entry.cachedUntil) {
      this.map.delete(keyHash);
      return null;
    }
    // Promote to MRU
    this.map.delete(keyHash);
    this.map.set(keyHash, entry);
    return entry;
  }

  /**
   * @param {string} keyHash
   * @param {{ agentId: string; tenantId?: string; status: 'active' | 'disabled'; expiresAt: string | null }} val
   */
  set(keyHash, val) {
    if (this.map.has(keyHash)) this.map.delete(keyHash);
    while (this.map.size >= this.maxSize) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.map.delete(oldest);
    }
    this.map.set(keyHash, { ...val, cachedUntil: Date.now() + this.ttlMs });
  }

  /** @param {string} agentId */
  invalidateByAgent(agentId) {
    for (const [k, v] of this.map.entries()) {
      if (v.agentId === agentId) this.map.delete(k);
    }
  }

  clear() {
    this.map.clear();
  }
}

/**
 * Computes HMAC-SHA256 hex digest using the server pepper.
 * Falls back to plain SHA-256 only when pepper is empty (dev/tests; prod validates pepper required).
 * @param {string} token
 * @param {string} pepper
 */
export function computeKeyHash(token, pepper = '') {
  if (pepper) {
    return crypto.createHmac('sha256', pepper).update(token, 'utf8').digest('hex');
  }
  return hashToken(token).toLowerCase();
}

/**
 * Generates a high-entropy CSPRNG agent API key (`ngk_live_<8-char-prefix>_<32+-random>`).
 * Returns plaintext (shown ONCE to admin), indexed `keyPrefix`, peppered `keyHash`, and legacy `tokenHash`.
 * @param {string} [pepper]
 */
export function generateAgentCredential(pepper = '') {
  const prefix = crypto.randomBytes(6).toString('base64url').replace(/[^a-zA-Z0-9]/g, 'A').slice(0, 8);
  const secret = crypto.randomBytes(24).toString('base64url'); // 32 base64url chars (192 bits + 48 prefix)
  const token = `ngk_live_${prefix}_${secret}`;
  const keyHash = computeKeyHash(token, pepper);
  const tokenHash = hashToken(token).toLowerCase();
  return { token, tokenHash, keyPrefix: prefix, keyHash };
}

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
 * @param {Array<{ agentId: string; status: 'active' | 'disabled'; tokenHash: string | null; tenantId?: string }>} records
 */
function matchAgentByTokenConstantTime(token, records) {
  if (!token || records.length === 0) return null;
  const candidateDigest = sha256Digest(token);
  /** @type {{ agentId: string; status: 'active' | 'disabled'; tenantId?: string } | null} */
  let matched = null;
  for (const rec of records) {
    if (!rec.tokenHash || !SHA256_HEX_RE.test(rec.tokenHash)) continue;
    const storedDigest = Buffer.from(rec.tokenHash, 'hex');
    if (
      storedDigest.length === candidateDigest.length &&
      crypto.timingSafeEqual(candidateDigest, storedDigest)
    ) {
      matched = { agentId: rec.agentId, status: rec.status, tenantId: rec.tenantId };
    }
  }
  if (!matched || matched.status !== 'active') return null;
  return {
    id: matched.agentId,
    role: /** @type {'agent'} */ ('agent'),
    authMethod: /** @type {'registry_token'} */ ('registry_token'),
    ...(matched.tenantId ? { tenantId: matched.tenantId } : {}),
  };
}

/**
 * In-memory Agent Registry (for unit tests and non-persistent local mode).
 * Stores SHA-256 token hashes only — never plaintext credentials.
 */
export class InMemoryAgentRegistry {
  constructor() {
    /** @type {Map<string, { agentId: string; tenantId?: string; displayName: string; description: string; status: 'active' | 'disabled'; tokenHash: string | null; tokenVersion: number; tokenRotatedAt: string | null; createdAt: string; updatedAt: string }>} */
    this.agents = new Map();
  }

  /**
   * @param {string} agentId
   * @param {string | null | undefined} [tenantId]
   */
  _key(agentId, tenantId) {
    return `${tenantId ?? '_default'}:${agentId}`;
  }

  /**
   * @param {string} agentId
   * @param {{ tenantId?: string }} [options]
   */
  async has(agentId, options = {}) {
    return this.agents.has(this._key(agentId, options?.tenantId));
  }

  async hasAnyAgents() {
    return this.agents.size > 0;
  }

  /**
   * @param {string} agentId
   * @param {{ tenantId?: string }} [options]
   */
  async get(agentId, options = {}) {
    const rec = this.agents.get(this._key(agentId, options?.tenantId));
    return rec ? toPublicAgent(rec, 'registry') : null;
  }

  /** @param {{ tenantId?: string }} [options] */
  async list(options = {}) {
    const prefix = options?.tenantId !== undefined ? `${options.tenantId ?? '_default'}:` : null;
    return Array.from(this.agents.entries())
      .filter(([k]) => (prefix ? k.startsWith(prefix) : true))
      .map(([, rec]) => rec)
      .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt) || a.agentId.localeCompare(b.agentId))
      .map((rec) => toPublicAgent(rec, 'registry'));
  }

  /**
   * @param {{ agentId: string; displayName: string; description?: string; tenantId?: string }} input
   */
  async create(input) {
    const agentId = assertValidAgentId(input?.agentId);
    const displayName = sanitizeTextField(input?.displayName, 'displayName', 100, true);
    const description = sanitizeTextField(input?.description, 'description', 500, false);
    const key = this._key(agentId, input?.tenantId);

    if (this.agents.has(key)) {
      throw new RegistryError(`Agent '${agentId}' already exists`, 409, 'AGENT_EXISTS');
    }

    const { token, tokenHash } = generateAgentCredential();
    const now = new Date().toISOString();
    const record = {
      agentId,
      tenantId: input?.tenantId || DEFAULT_TENANT_ID,
      displayName,
      description,
      status: /** @type {'active'} */ ('active'),
      tokenHash,
      tokenVersion: 1,
      tokenRotatedAt: now,
      createdAt: now,
      updatedAt: now,
    };
    this.agents.set(key, record);
    return { agent: toPublicAgent(record, 'registry'), token };
  }

  /**
   * @param {string} agentId
   * @param {{ displayName?: string; description?: string; tenantId?: string }} patch
   */
  async update(agentId, patch) {
    const cleanId = assertValidAgentId(agentId);
    const rec = this.agents.get(this._key(cleanId, patch?.tenantId));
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
   * @param {{ tenantId?: string }} [options]
   */
  async setStatus(agentId, status, options = {}) {
    const cleanId = assertValidAgentId(agentId);
    if (status !== 'active' && status !== 'disabled') {
      throw new RegistryError("status must be 'active' or 'disabled'", 400, 'INVALID_STATUS');
    }
    const rec = this.agents.get(this._key(cleanId, options?.tenantId));
    if (!rec) throw new RegistryError(`Agent '${cleanId}' not found`, 404, 'AGENT_NOT_FOUND');
    rec.status = status;
    rec.updatedAt = new Date().toISOString();
    return toPublicAgent(rec, 'registry');
  }

  /**
   * @param {string} agentId
   * @param {{ tenantId?: string }} [options]
   */
  async rotateToken(agentId, options = {}) {
    const cleanId = assertValidAgentId(agentId);
    const rec = this.agents.get(this._key(cleanId, options?.tenantId));
    if (!rec) throw new RegistryError(`Agent '${cleanId}' not found`, 404, 'AGENT_NOT_FOUND');

    const { token, tokenHash } = generateAgentCredential();
    const now = new Date().toISOString();
    rec.tokenHash = tokenHash;
    rec.tokenVersion += 1;
    rec.tokenRotatedAt = now;
    rec.updatedAt = now;
    return { agent: toPublicAgent(rec, 'registry'), token };
  }

  /**
   * @param {string} agentId
   * @param {{ tenantId?: string }} [options]
   */
  async revokeToken(agentId, options = {}) {
    const cleanId = assertValidAgentId(agentId);
    const rec = this.agents.get(this._key(cleanId, options?.tenantId));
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
 * PostgreSQL-backed persistent Agent Registry with:
 * - Indexed `key_prefix` lookup + peppered HMAC-SHA256 `key_hash` (constant-time compare)
 * - In-memory LRU cache (TTL 30 s) keyed by key hash
 * - Redis pub/sub invalidation (`ng:auth:invalidate`) across replicas
 * - Async throttled `last_used_at` updates (max once/60s per agent)
 * - Cached `hasAnyAgents()` so `list()` is NEVER called on the request hot path
 * - Backward-compatible fallback to legacy SHA-256 `token_hash`
 */
export class PostgresAgentRegistry {
  /**
   * @param {{ query: (text: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[] }> }} pool
   * @param {{ apiKeyPepper?: string; cacheTtlMs?: number }} [options]
   */
  constructor(pool, options = {}) {
    this.pool = pool;
    this.apiKeyPepper = options.apiKeyPepper || '';
    this.authCache = new AuthLruCache({ maxSize: 10_000, ttlMs: options.cacheTtlMs ?? 30_000 });
    /** @type {Map<string, number>} */
    this.lastUsedWriteMs = new Map();
    /** @type {{ value: boolean; expiresAt: number } | null} */
    this._hasAnyCache = null;
    /** @type {any} */
    this.redisPub = null;
    /** @type {any} */
    this.redisSub = null;
    this._boundInvalidation = (ch, msg) => {
      if (ch !== AUTH_INVALIDATE_CHANNEL) return;
      try {
        const parsed = JSON.parse(String(msg || '{}'));
        if (parsed.agentId) this.authCache.invalidateByAgent(String(parsed.agentId));
        else this.authCache.clear();
        this._hasAnyCache = null;
      } catch {
        this.authCache.clear();
      }
    };
  }

  /**
   * @param {any} redisPub
   * @param {any} redisSub
   */
  attachRedis(redisPub, redisSub) {
    this.redisPub = redisPub || null;
    this.redisSub = redisSub || null;
    if (this.redisSub && typeof this.redisSub.on === 'function' && typeof this.redisSub.subscribe === 'function') {
      this.redisSub.on('message', this._boundInvalidation);
      this.redisSub.subscribe(AUTH_INVALIDATE_CHANNEL).catch(() => {});
    }
  }

  async detachRedis() {
    if (this.redisSub && typeof this.redisSub.unsubscribe === 'function') {
      await this.redisSub.unsubscribe(AUTH_INVALIDATE_CHANNEL).catch(() => {});
    }
  }

  /** @param {string} agentId */
  async _invalidate(agentId) {
    this.authCache.invalidateByAgent(agentId);
    this._hasAnyCache = null;
    if (this.redisPub && typeof this.redisPub.publish === 'function') {
      await this.redisPub
        .publish(AUTH_INVALIDATE_CHANNEL, JSON.stringify({ agentId, ts: Date.now() }))
        .catch(() => {});
    }
  }

  /** @param {string} agentId @param {string} [tenantId] */
  _touchLastUsedAsync(agentId, tenantId = DEFAULT_TENANT_ID) {
    const key = `${tenantId}:${agentId}`;
    const now = Date.now();
    const prev = this.lastUsedWriteMs.get(key) || 0;
    if (now - prev < 60_000) return;
    this.lastUsedWriteMs.set(key, now);
    withTenant(this.pool, tenantId, (client) =>
      client.query('UPDATE agents SET last_used_at = NOW() WHERE agent_id = $1', [agentId])
    ).catch(() => {});
  }

  _hasRealPool() {
    return Boolean(this.pool && typeof /** @type {any} */ (this.pool).connect === 'function');
  }

  async hasAnyAgents() {
    if (this._hasAnyCache && Date.now() < this._hasAnyCache.expiresAt) {
      return this._hasAnyCache.value;
    }
    const res = this._hasRealPool()
      ? await this.pool.query('SELECT has_any_registered_agents() AS any_agent')
      : await this.pool.query('SELECT EXISTS (SELECT 1 FROM agents LIMIT 1) AS any_agent');
    const value = Boolean(res.rows[0]?.any_agent);
    this._hasAnyCache = { value, expiresAt: Date.now() + 30_000 };
    return value;
  }

  /** @param {string} agentId @param {{ tenantId?: string }} [options] */
  async has(agentId, options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    if (this._hasRealPool()) {
      const res = await this.pool.query('SELECT is_agent_registered_in_tenant($1, $2) AS found', [tenantId, agentId]);
      return Boolean(res.rows[0]?.found);
    }
    const res = await this.pool.query('SELECT 1 FROM agents WHERE agent_id = $1', [agentId]);
    return res.rows.length > 0;
  }

  /** @param {string} agentId @param {{ tenantId?: string }} [options] */
  async get(agentId, options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    const res = await withTenant(this.pool, tenantId, (client) =>
      client.query(
        `SELECT tenant_id, agent_id, display_name, description, status, token_hash, token_version,
                token_rotated_at, created_at, updated_at
         FROM agents WHERE agent_id = $1`,
        [agentId]
      )
    );
    if (res.rows.length === 0) return null;
    return toPublicAgent(mapPgAgentRow(res.rows[0]), 'registry');
  }

  /** @param {{ tenantId?: string }} [options] */
  async list(options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    const res = await withTenant(this.pool, tenantId, (client) =>
      client.query(
        `SELECT tenant_id, agent_id, display_name, description, status, token_hash, token_version,
                token_rotated_at, created_at, updated_at
         FROM agents
         ORDER BY created_at DESC, agent_id ASC`
      )
    );
    return res.rows.map((r) => toPublicAgent(mapPgAgentRow(r), 'registry'));
  }

  /**
   * @param {{ agentId: string; displayName: string; description?: string; tenantId?: string }} input
   */
  async create(input) {
    const agentId = assertValidAgentId(input?.agentId);
    const displayName = sanitizeTextField(input?.displayName, 'displayName', 100, true);
    const description = sanitizeTextField(input?.description, 'description', 500, false);
    const tenantId = assertValidTenantId(input?.tenantId || DEFAULT_TENANT_ID);

    const { token, tokenHash, keyPrefix, keyHash } = generateAgentCredential(this.apiKeyPepper);
    const now = new Date().toISOString();
    try {
      const res = await withTenant(this.pool, tenantId, (client) =>
        client.query(
          `INSERT INTO agents (
            tenant_id, agent_id, display_name, description, status, token_hash, key_prefix, key_hash,
            token_version, token_rotated_at, created_at, updated_at
          ) VALUES ($1, $2, $3, $4, 'active', $5, $6, $7, 1, $8, $8, $8)
          RETURNING tenant_id, agent_id, display_name, description, status, token_hash, token_version,
                    token_rotated_at, created_at, updated_at`,
          [tenantId, agentId, displayName, description, tokenHash, keyPrefix, keyHash, now]
        )
      );
      await this._invalidate(agentId);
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
   * @param {{ displayName?: string; description?: string; tenantId?: string }} patch
   */
  async update(agentId, patch) {
    const cleanId = assertValidAgentId(agentId);
    const tenantId = assertValidTenantId(patch?.tenantId || DEFAULT_TENANT_ID);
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

    const res = await withTenant(this.pool, tenantId, (client) =>
      client.query(
        `UPDATE agents SET ${sets.join(', ')}
         WHERE agent_id = $1
         RETURNING tenant_id, agent_id, display_name, description, status, token_hash, token_version,
                   token_rotated_at, created_at, updated_at`,
        params
      )
    );
    if (res.rows.length === 0) {
      throw new RegistryError(`Agent '${cleanId}' not found`, 404, 'AGENT_NOT_FOUND');
    }
    return toPublicAgent(mapPgAgentRow(res.rows[0]), 'registry');
  }

  /**
   * @param {string} agentId
   * @param {'active' | 'disabled'} status
   * @param {{ tenantId?: string }} [options]
   */
  async setStatus(agentId, status, options = {}) {
    const cleanId = assertValidAgentId(agentId);
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    if (status !== 'active' && status !== 'disabled') {
      throw new RegistryError("status must be 'active' or 'disabled'", 400, 'INVALID_STATUS');
    }
    const res = await withTenant(this.pool, tenantId, (client) =>
      client.query(
        `UPDATE agents SET status = $2, updated_at = NOW()
         WHERE agent_id = $1
         RETURNING tenant_id, agent_id, display_name, description, status, token_hash, token_version,
                   token_rotated_at, created_at, updated_at`,
        [cleanId, status]
      )
    );
    if (res.rows.length === 0) {
      throw new RegistryError(`Agent '${cleanId}' not found`, 404, 'AGENT_NOT_FOUND');
    }
    await this._invalidate(cleanId);
    return toPublicAgent(mapPgAgentRow(res.rows[0]), 'registry');
  }

  /** @param {string} agentId @param {{ tenantId?: string }} [options] */
  async rotateToken(agentId, options = {}) {
    const cleanId = assertValidAgentId(agentId);
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    const { token, tokenHash, keyPrefix, keyHash } = generateAgentCredential(this.apiKeyPepper);
    const res = await withTenant(this.pool, tenantId, (client) =>
      client.query(
        `UPDATE agents
         SET token_hash = $2,
             key_prefix = $3,
             key_hash = $4,
             revoked_at = NULL,
             token_version = token_version + 1,
             token_rotated_at = NOW(),
             updated_at = NOW()
         WHERE agent_id = $1
         RETURNING tenant_id, agent_id, display_name, description, status, token_hash, token_version,
                   token_rotated_at, created_at, updated_at`,
        [cleanId, tokenHash, keyPrefix, keyHash]
      )
    );
    if (res.rows.length === 0) {
      throw new RegistryError(`Agent '${cleanId}' not found`, 404, 'AGENT_NOT_FOUND');
    }
    await this._invalidate(cleanId);
    return { agent: toPublicAgent(mapPgAgentRow(res.rows[0]), 'registry'), token };
  }

  /** @param {string} agentId @param {{ tenantId?: string }} [options] */
  async revokeToken(agentId, options = {}) {
    const cleanId = assertValidAgentId(agentId);
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    const res = await withTenant(this.pool, tenantId, (client) =>
      client.query(
        `UPDATE agents
         SET token_hash = NULL,
             key_prefix = NULL,
             key_hash = NULL,
             revoked_at = NOW(),
             token_version = token_version + 1,
             updated_at = NOW()
         WHERE agent_id = $1
         RETURNING tenant_id, agent_id, display_name, description, status, token_hash, token_version,
                   token_rotated_at, created_at, updated_at`,
        [cleanId]
      )
    );
    if (res.rows.length === 0) {
      throw new RegistryError(`Agent '${cleanId}' not found`, 404, 'AGENT_NOT_FOUND');
    }
    await this._invalidate(cleanId);
    return toPublicAgent(mapPgAgentRow(res.rows[0]), 'registry');
  }

  /**
   * Authenticates a plaintext API key using ONE indexed prefix lookup via the
   * SECURITY DEFINER `lookup_agent_by_key_prefix()` helper (never bypasses RLS for scans)
   * + constant-time HMAC-SHA256 comparison (with 30s LRU cache + Redis invalidation).
   * @param {string | null | undefined} token
   */
  async authenticateToken(token) {
    if (!token) return null;

    const ngkMatch = token.match(NGK_LIVE_RE);
    if (ngkMatch) {
      const prefix = ngkMatch[1];
      const keyHash = computeKeyHash(token, this.apiKeyPepper);
      const cached = this.authCache.get(keyHash);
      if (cached) {
        if (cached.status !== 'active') return null;
        if (cached.expiresAt && Date.now() > Date.parse(cached.expiresAt)) return null;
        const cachedTenantId = cached.tenantId || DEFAULT_TENANT_ID;
        this._touchLastUsedAsync(cached.agentId, cachedTenantId);
        return {
          id: cached.agentId,
          tenantId: cachedTenantId,
          role: /** @type {'agent'} */ ('agent'),
          authMethod: /** @type {'registry_token'} */ ('registry_token'),
        };
      }

      const res = this._hasRealPool()
        ? await this.pool.query('SELECT * FROM lookup_agent_by_key_prefix($1)', [prefix])
        : await this.pool.query(
            `SELECT agent_id, status, key_hash, expires_at, revoked_at
             FROM agents
             WHERE key_prefix = $1 AND revoked_at IS NULL`,
            [prefix]
          );
      if (res.rows.length === 0) return null;
      const row = res.rows[0];
      if (row.revoked_at) return null;
      const storedHash = typeof row.key_hash === 'string' ? row.key_hash.trim() : '';
      if (!SHA256_HEX_RE.test(storedHash)) return null;
      const expectedBuf = Buffer.from(storedHash, 'hex');
      const actualBuf = Buffer.from(keyHash, 'hex');
      if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
        return null;
      }
      const agentId = String(row.agent_id);
      const tenantId = row.tenant_id ? String(row.tenant_id) : DEFAULT_TENANT_ID;
      const status = /** @type {'active' | 'disabled'} */ (row.status === 'disabled' ? 'disabled' : 'active');
      const expiresAt = row.expires_at instanceof Date ? row.expires_at.toISOString() : row.expires_at ? String(row.expires_at) : null;
      this.authCache.set(keyHash, { agentId, tenantId, status, expiresAt });
      if (status !== 'active') return null;
      if (expiresAt && Date.now() > Date.parse(expiresAt)) return null;
      this._touchLastUsedAsync(agentId, tenantId);
      return {
        id: agentId,
        tenantId,
        role: /** @type {'agent'} */ ('agent'),
        authMethod: /** @type {'registry_token'} */ ('registry_token'),
      };
    }

    // Legacy v1.0.0 SHA-256 `token_hash` fallback
    const candidateHash = hashToken(token).toLowerCase();
    const res = this._hasRealPool()
      ? await this.pool.query('SELECT * FROM lookup_agent_by_legacy_token_hash($1)', [candidateHash])
      : await this.pool.query(
          `SELECT agent_id, status, token_hash
           FROM agents
           WHERE token_hash = $1`,
          [candidateHash]
        );
    if (res.rows.length === 0) return null;
    const matched = matchAgentByTokenConstantTime(
      token,
      res.rows.map((r) => ({
        agentId: String(r.agent_id),
        status: /** @type {'active' | 'disabled'} */ (r.status === 'disabled' ? 'disabled' : 'active'),
        tokenHash: typeof r.token_hash === 'string' ? r.token_hash.trim() : null,
      }))
    );
    if (!matched) return null;
    const matchedRow = res.rows.find((r) => String(r.agent_id) === matched.id);
    return {
      ...matched,
      tenantId: matchedRow?.tenant_id ? String(matchedRow.tenant_id) : DEFAULT_TENANT_ID,
    };
  }
}
