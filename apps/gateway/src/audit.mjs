import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { sha256Canonical } from './policy.mjs';
import { DEFAULT_TENANT_ID, assertValidTenantId, withTenant } from './tenant-db.mjs';
import { createLogger } from './http/logger.mjs';

const GENESIS_HASH = '0'.repeat(64);
const defaultAuditLogger = createLogger();

/**
 * Computes the tamper-evident SHA-256 chain hash for an audit record.
 * Modifying or deleting any earlier row breaks verification of all subsequent rows.
 * @param {Omit<import('./types.d.ts').AuditEntry, 'entryHash'>} entryWithoutHash
 */
export function computeAuditHash(entryWithoutHash) {
  return sha256Canonical(entryWithoutHash);
}

/**
 * Async generator yielding audit entries in ascending sequence order using
 * keyset pagination (`WHERE seq > $1 ORDER BY seq ASC LIMIT $2`).
 * Constant memory even for millions of rows — never executes unbounded SELECT *.
 * @param {{ query: (text: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[] }> }} pool
 * @param {{ afterSeq?: number; batchSize?: number; tenantId?: string }} [options]
 */
export async function* iterateAuditEntries(pool, { afterSeq = 0, batchSize = 500, tenantId = DEFAULT_TENANT_ID } = {}) {
  const safeBatch = Math.min(Math.max(Math.trunc(Number(batchSize) || 500), 1), 2000);
  const safeTenantId = assertValidTenantId(tenantId);
  let cursor = Math.max(Math.trunc(Number(afterSeq) || 0), 0);
  while (true) {
    const rows = await withTenant(pool, safeTenantId, async (client) => {
      const res = await client.query(
        'SELECT * FROM audit_logs WHERE seq > $1 ORDER BY seq ASC LIMIT $2',
        [cursor, safeBatch]
      );
      return res.rows;
    });
    if (rows.length === 0) break;
    for (const row of rows) {
      const entry = mapPgAuditRow(row);
      cursor = entry.seq;
      yield entry;
    }
    if (rows.length < safeBatch) break;
  }
}

/**
 * Maps a PostgreSQL `audit_logs` row to `AuditEntry`.
 * @param {Record<string, unknown>} row
 * @returns {import('./types.d.ts').AuditEntry}
 */
function mapPgAuditRow(row) {
  return {
    id: String(row.id),
    seq: Number(row.seq),
    timestamp: row.timestamp instanceof Date ? row.timestamp.toISOString() : String(row.timestamp),
    sessionId: String(row.session_id),
    agentId: String(row.agent_id),
    serverId: String(row.server_id),
    toolName: String(row.tool_name),
    argsHash: String(row.args_hash),
    argsRedacted: row.args_redacted,
    decision: /** @type {import('./types.d.ts').Decision} */ (String(row.decision)),
    riskLevel: /** @type {import('./types.d.ts').RiskLevel} */ (String(row.risk_level)),
    reason: String(row.reason),
    latencyMs: Number(row.latency_ms),
    approvalId: row.approval_id === null || row.approval_id === undefined ? null : String(row.approval_id),
    guardrailFlags: /** @type {import('./types.d.ts').GuardrailFinding[]} */ (row.guardrail_flags || []),
    redactions: /** @type {import('./types.d.ts').RedactionSummary} */ (row.redactions || { count: 0, categories: {} }),
    resultSummary: row.result_summary === null || row.result_summary === undefined ? null : String(row.result_summary),
    metadata: /** @type {Record<string, unknown>} */ (row.metadata || {}),
    prevHash: String(row.prev_hash),
    entryHash: String(row.entry_hash),
  };
}

/**
 * Streams and verifies the PostgreSQL audit hash chain incrementally in bounded batches.
 * Persists per-tenant `last_verified_seq` / `last_verified_head_hash` in
 * `tenant_audit_verification_state` when present.
 * Persistence failures are logged and metered (`ng_audit_checkpoint_persist_failures_total`)
 * without failing the integrity verification result.
 * @param {PostgresAuditStore} store
 * @param {{ batchSize?: number; tenantId?: string; logger?: { error?: (obj: object, msg?: string) => void } | null; metrics?: { auditCheckpointPersistFailuresTotal?: { inc: () => void } } | null }} [options]
 */
export async function verifyAuditChainStreaming(
  store,
  { batchSize = 500, tenantId = DEFAULT_TENANT_ID, logger = null, metrics = null } = {}
) {
  let expectedPrevHash = GENESIS_HASH;
  let count = 0;
  let lastSeq = 0;

  for await (const entry of iterateAuditEntries(store.pool, { afterSeq: 0, batchSize, tenantId })) {
    if (entry.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        brokenAtIndex: count,
        auditId: entry.id,
        reason: `prevHash mismatch at seq ${entry.seq}`,
      };
    }
    const { entryHash, ...rest } = entry;
    const recomputed = computeAuditHash(rest);
    if (recomputed !== entryHash) {
      return {
        valid: false,
        brokenAtIndex: count,
        auditId: entry.id,
        reason: `entryHash mismatch at seq ${entry.seq}`,
      };
    }
    expectedPrevHash = entryHash;
    lastSeq = entry.seq;
    count += 1;
  }

  // Best-effort persist per-tenant verification checkpoint (table exists after migration 010).
  if (typeof store.recordVerificationState === 'function') {
    try {
      await store.recordVerificationState(lastSeq, expectedPrevHash, { tenantId });
    } catch (err) {
      const activeLogger = logger || defaultAuditLogger;
      if (activeLogger && typeof activeLogger.error === 'function') {
        activeLogger.error(
          {
            err: err instanceof Error ? { name: err.name, message: err.message } : { message: String(err) },
            tenantId,
            lastSeq,
          },
          'audit_checkpoint_persist_failed'
        );
      }
      metrics?.auditCheckpointPersistFailuresTotal?.inc?.();
    }
  }
  return { valid: true, count, headHash: expectedPrevHash, lastVerifiedSeq: lastSeq };
}

/**
 * Verifies integrity of an ordered array of audit entries.
 * @param {import('./types.d.ts').AuditEntry[]} entries
 */
export function verifyAuditChain(entries) {
  let expectedPrevHash = GENESIS_HASH;
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (entry.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        brokenAtIndex: i,
        auditId: entry.id,
        reason: `prevHash mismatch at seq ${entry.seq}`,
      };
    }
    const { entryHash, ...rest } = entry;
    const recomputed = computeAuditHash(rest);
    if (recomputed !== entryHash) {
      return {
        valid: false,
        brokenAtIndex: i,
        auditId: entry.id,
        reason: `entryHash mismatch at seq ${entry.seq}`,
      };
    }
    expectedPrevHash = entryHash;
  }
  return { valid: true, count: entries.length, headHash: expectedPrevHash };
}

/**
 * In-memory append-only audit store (default for unit tests and local demo).
 */
export class InMemoryAuditStore {
  constructor() {
    /** @type {import('./types.d.ts').AuditEntry[]} */
    this.entries = [];
  }

  /**
   * @param {Omit<import('./types.d.ts').AuditEntry, 'id' | 'seq' | 'timestamp' | 'prevHash' | 'entryHash'>} record
   * @returns {Promise<import('./types.d.ts').AuditEntry>}
   */
  /**
   * @param {Omit<import('./types.d.ts').AuditEntry, 'id' | 'seq' | 'timestamp' | 'prevHash' | 'entryHash'>} record
   * @param {{ tenantId?: string }} [_options]
   */
  /**
   * @param {Omit<import('./types.d.ts').AuditEntry, 'id' | 'seq' | 'timestamp' | 'prevHash' | 'entryHash'>} record
   * @param {{ tenantId?: string }} [options]
   */
  async append(record, options = {}) {
    const seq = this.entries.length + 1;
    const prevHash = this.entries.length === 0 ? GENESIS_HASH : this.entries[this.entries.length - 1].entryHash;
    const tenantId = options.tenantId || DEFAULT_TENANT_ID;
    const base = {
      id: `aud_${crypto.randomUUID()}`,
      seq,
      timestamp: new Date().toISOString(),
      ...record,
      prevHash,
    };
    const entry = Object.freeze({
      ...base,
      entryHash: computeAuditHash(base),
    });
    this.entries.push(entry);
    if (!this._entryTenants) this._entryTenants = new Map();
    this._entryTenants.set(entry.id, tenantId);
    return entry;
  }

  /**
   * @param {{ limit?: number; sessionId?: string; decision?: string; since?: string; tenantId?: string }} [filters]
   */
  async list(filters = {}) {
    let result = this.entries;
    if (filters.tenantId && this._entryTenants) {
      result = result.filter((e) => (this._entryTenants.get(e.id) || DEFAULT_TENANT_ID) === filters.tenantId);
    }
    if (filters.sessionId) result = result.filter((e) => e.sessionId === filters.sessionId);
    if (filters.decision) result = result.filter((e) => e.decision === filters.decision);
    if (filters.since) {
      const sinceMs = Date.parse(filters.since);
      if (Number.isFinite(sinceMs)) {
        result = result.filter((e) => Date.parse(e.timestamp) >= sinceMs);
      }
    }
    const limit = Math.min(Math.max(Number(filters.limit || 100), 1), 1000);
    return result.slice(-limit).reverse();
  }

  /**
   * Tenant- and time-scoped tool-call metrics computed from persisted audit entries.
   * Excludes `gateway-admin` entries so only agent tool calls appear in KPIs.
   * @param {{ tenantId?: string; since?: string }} [filters]
   */
  async getMetrics(filters = {}) {
    const tenantId = filters.tenantId || DEFAULT_TENANT_ID;
    const sinceMs = filters.since ? Date.parse(filters.since) : NaN;
    let totalCalls = 0;
    let allowed = 0;
    let denied = 0;
    let pendingApproval = 0;
    let approvedAndExecuted = 0;
    let rateLimited = 0;
    let blockedGuardrail = 0;
    let guardrailFlags = 0;
    let totalRedactions = 0;
    /** @type {number[]} */
    const latencies = [];
    for (const e of this.entries) {
      const rowTenant = (this._entryTenants && this._entryTenants.get(e.id)) || DEFAULT_TENANT_ID;
      if (rowTenant !== tenantId) continue;
      if (e.serverId === 'gateway-admin') continue;
      if (Number.isFinite(sinceMs) && Date.parse(e.timestamp) < sinceMs) continue;
      totalCalls += 1;
      if (e.decision === 'allowed') allowed += 1;
      if (e.decision === 'denied') denied += 1;
      if (e.decision === 'pending_approval') pendingApproval += 1;
      if (e.decision === 'approved_and_executed') approvedAndExecuted += 1;
      if (e.decision === 'rate_limited') rateLimited += 1;
      if (e.decision === 'blocked_guardrail') blockedGuardrail += 1;
      guardrailFlags += Array.isArray(e.guardrailFlags) ? e.guardrailFlags.length : 0;
      totalRedactions += Number(e.redactions?.count || 0);
      if (typeof e.latencyMs === 'number' && Number.isFinite(e.latencyMs)) latencies.push(e.latencyMs);
    }
    latencies.sort((a, b) => a - b);
    const pct = (p) => {
      if (latencies.length === 0) return 0;
      return Number(latencies[Math.min(latencies.length - 1, Math.floor(p * latencies.length))].toFixed(3));
    };
    return {
      totalCalls,
      allowed,
      denied,
      pendingApproval,
      approvedAndExecuted,
      rateLimited,
      blockedGuardrail,
      guardrailFlags,
      totalRedactions,
      latencyMs: { p50: pct(0.5), p95: pct(0.95), p99: pct(0.99) },
    };
  }

  async allOrdered() {
    return [...this.entries];
  }
}

/**
 * File-backed JSONL append-only audit store (for single-node local persistence).
 */
export class JsonlAuditStore extends InMemoryAuditStore {
  /**
   * @param {string} filePath
   */
  constructor(filePath) {
    super();
    this.filePath = filePath;
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    if (fs.existsSync(filePath)) {
      const lines = fs.readFileSync(filePath, 'utf8').split('\n').filter(Boolean);
      this.entries = lines.map((line) => Object.freeze(JSON.parse(line)));
    }
  }

  /**
   * @param {Omit<import('./types.d.ts').AuditEntry, 'id' | 'seq' | 'timestamp' | 'prevHash' | 'entryHash'>} record
   * @param {{ tenantId?: string }} [_options]
   */
  async append(record, _options = {}) {
    const entry = await super.append(record);
    fs.appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, { encoding: 'utf8', flag: 'a' });
    return entry;
  }
}

/**
 * Postgres-backed append-only audit store.
 * Requires the schema from infra/postgres/001_init.sql which installs a
 * BEFORE UPDATE OR DELETE trigger rejecting any mutation.
 */
/**
 * @typedef {{ query: (text: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[] }>; release: () => void }} PgClientLike
 * @typedef {{ query: (text: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[] }>; connect: () => Promise<PgClientLike> }} PgPoolLike
 */

export class PostgresAuditStore {
  /**
   * @param {PgPoolLike} pool pg.Pool instance
   */
  constructor(pool) {
    this.pool = pool;
  }

  async append(record, options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);

      // Per-tenant row lock on audit_chain_heads eliminates global cross-tenant serialization
      // while preserving strictly linear per-tenant SHA-256 hash chaining.
      let prevSeq = 0;
      let prevHash = GENESIS_HASH;
      if (typeof this.pool.query === 'function' && options.useLegacyAdvisoryLock) {
        await client.query('SELECT pg_advisory_xact_lock(741852963)');
        const prevRes = await client.query('SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1');
        prevSeq = prevRes.rows.length > 0 ? Number(prevRes.rows[0].seq) : 0;
        prevHash = prevRes.rows.length > 0 ? String(prevRes.rows[0].entry_hash) : GENESIS_HASH;
      } else {
        await client.query(
          `INSERT INTO audit_chain_heads (tenant_id, seq, head_hash)
           VALUES ($1, 0, $2)
           ON CONFLICT (tenant_id) DO NOTHING`,
          [tenantId, GENESIS_HASH]
        );
        const headRes = await client.query(
          'SELECT seq, head_hash FROM audit_chain_heads WHERE tenant_id = $1 FOR UPDATE',
          [tenantId]
        );
        prevSeq = headRes.rows.length > 0 ? Number(headRes.rows[0].seq) : 0;
        prevHash = headRes.rows.length > 0 ? String(headRes.rows[0].head_hash) : GENESIS_HASH;
      }

      const base = {
        id: `aud_${crypto.randomUUID()}`,
        seq: prevSeq + 1,
        timestamp: new Date().toISOString(),
        ...record,
        prevHash,
      };
      const entryHash = computeAuditHash(base);

      await client.query(
        `INSERT INTO audit_logs (
          tenant_id, id, seq, timestamp, session_id, agent_id, server_id, tool_name,
          args_hash, args_redacted, decision, risk_level, reason, latency_ms,
          approval_id, guardrail_flags, redactions, result_summary, metadata,
          prev_hash, entry_hash
        ) VALUES (
          $1,$2,$3,$4,$5,$6,$7,$8,
          $9,$10,$11,$12,$13,$14,
          $15,$16,$17,$18,$19,
          $20,$21
        )`,
        [
          tenantId,
          base.id,
          base.seq,
          base.timestamp,
          base.sessionId,
          base.agentId,
          base.serverId,
          base.toolName,
          base.argsHash,
          JSON.stringify(base.argsRedacted),
          base.decision,
          base.riskLevel,
          base.reason,
          base.latencyMs,
          base.approvalId,
          JSON.stringify(base.guardrailFlags),
          JSON.stringify(base.redactions),
          base.resultSummary,
          JSON.stringify(base.metadata),
          base.prevHash,
          entryHash,
        ]
      );
      if (!options.useLegacyAdvisoryLock) {
        await client.query(
          `UPDATE audit_chain_heads
           SET seq = $2, head_hash = $3, updated_at = NOW()
           WHERE tenant_id = $1`,
          [tenantId, base.seq, entryHash]
        );
      }
      await client.query('COMMIT');
      return Object.freeze({ ...base, entryHash });
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async list(filters = {}) {
    const tenantId = assertValidTenantId(filters.tenantId || DEFAULT_TENANT_ID);
    const clauses = [];
    const params = [];
    if (filters.sessionId) {
      params.push(filters.sessionId);
      clauses.push(`session_id = $${params.length}`);
    }
    if (filters.decision) {
      params.push(filters.decision);
      clauses.push(`decision = $${params.length}`);
    }
    if (filters.since) {
      params.push(filters.since);
      clauses.push(`timestamp >= $${params.length}::timestamptz`);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(Number(filters.limit || 100), 1), 1000);
    params.push(limit);
    const rows = await withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query(
        `SELECT * FROM audit_logs ${where} ORDER BY seq DESC LIMIT $${params.length}`,
        params
      );
      return res.rows;
    });
    return rows.map(mapPgAuditRow);
  }

  /**
   * Tenant- and time-scoped tool-call metrics aggregated inside PostgreSQL RLS.
   * Excludes `gateway-admin` entries so only agent tool calls appear in KPIs.
   * @param {{ tenantId?: string; since?: string }} [filters]
   */
  async getMetrics(filters = {}) {
    const tenantId = assertValidTenantId(filters.tenantId || DEFAULT_TENANT_ID);
    const clauses = [`server_id <> 'gateway-admin'`];
    const params = [];
    if (filters.since) {
      params.push(filters.since);
      clauses.push(`timestamp >= $${params.length}::timestamptz`);
    }
    const where = `WHERE ${clauses.join(' AND ')}`;
    const row = await withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query(
        `SELECT
           COUNT(*)::int AS total_calls,
           COUNT(*) FILTER (WHERE decision = 'allowed')::int AS allowed,
           COUNT(*) FILTER (WHERE decision = 'denied')::int AS denied,
           COUNT(*) FILTER (WHERE decision = 'pending_approval')::int AS pending_approval,
           COUNT(*) FILTER (WHERE decision = 'approved_and_executed')::int AS approved_and_executed,
           COUNT(*) FILTER (WHERE decision = 'rate_limited')::int AS rate_limited,
           COUNT(*) FILTER (WHERE decision = 'blocked_guardrail')::int AS blocked_guardrail,
           COALESCE(SUM(CASE WHEN jsonb_typeof(guardrail_flags) = 'array' THEN jsonb_array_length(guardrail_flags) ELSE 0 END), 0)::int AS guardrail_flags,
           COALESCE(SUM(COALESCE((redactions->>'count')::int, 0)), 0)::int AS total_redactions,
           COALESCE(percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms), 0)::double precision AS p50,
           COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms), 0)::double precision AS p95,
           COALESCE(percentile_cont(0.99) WITHIN GROUP (ORDER BY latency_ms), 0)::double precision AS p99
         FROM audit_logs
         ${where}`,
        params
      );
      return res.rows[0] || {};
    });
    return {
      totalCalls: Number(row.total_calls || 0),
      allowed: Number(row.allowed || 0),
      denied: Number(row.denied || 0),
      pendingApproval: Number(row.pending_approval || 0),
      approvedAndExecuted: Number(row.approved_and_executed || 0),
      rateLimited: Number(row.rate_limited || 0),
      blockedGuardrail: Number(row.blocked_guardrail || 0),
      guardrailFlags: Number(row.guardrail_flags || 0),
      totalRedactions: Number(row.total_redactions || 0),
      latencyMs: {
        p50: Number(Number(row.p50 || 0).toFixed(3)),
        p95: Number(Number(row.p95 || 0).toFixed(3)),
        p99: Number(Number(row.p99 || 0).toFixed(3)),
      },
    };
  }

  /**
   * Returns all audit rows in ascending sequence order for hash-chain verification.
   * @param {{ tenantId?: string }} [options]
   */
  async allOrdered(options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    const rows = await withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query('SELECT * FROM audit_logs ORDER BY seq ASC');
      return res.rows;
    });
    return rows.map(mapPgAuditRow);
  }

  async ping() {
    await this.pool.query('SELECT 1');
    return true;
  }

  /**
   * Returns the stored `entry_hash` for a specific sequence number within a tenant.
   * Used by Ed25519 checkpoint integrity verification without full-table scans.
   * @param {number} seq
   * @param {{ tenantId?: string }} [options]
   */
  async getHashAtSeq(seq, options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    const rows = await withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query('SELECT entry_hash FROM audit_logs WHERE seq = $1 LIMIT 1', [Number(seq)]);
      return res.rows;
    });
    return rows.length > 0 ? String(rows[0].entry_hash).toLowerCase() : null;
  }

  /**
   * Keyset-paginated async iterator over `audit_logs` (constant memory).
   * @param {{ afterSeq?: number; batchSize?: number }} [options]
   */
  iterate(options = {}) {
    return iterateAuditEntries(this.pool, options);
  }

  /**
   * Persists the latest verified audit chain checkpoint for a tenant.
   * Updates are monotonic: older sequence numbers (or conflicting hashes at the same seq)
   * never overwrite a newer verified checkpoint.
   * @param {number} lastSeq
   * @param {string} headHash
   * @param {{ tenantId?: string }} [options]
   */
  async recordVerificationState(lastSeq, headHash, options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    await withTenant(this.pool, tenantId, async (client) => {
      await client.query(
        `INSERT INTO tenant_audit_verification_state (tenant_id, last_verified_seq, last_verified_head_hash, last_verified_at)
         VALUES ($1, $2, $3, NOW())
         ON CONFLICT (tenant_id) DO UPDATE
         SET last_verified_seq = EXCLUDED.last_verified_seq,
             last_verified_head_hash = EXCLUDED.last_verified_head_hash,
             last_verified_at = NOW()
         WHERE EXCLUDED.last_verified_seq > tenant_audit_verification_state.last_verified_seq
            OR (
              EXCLUDED.last_verified_seq = tenant_audit_verification_state.last_verified_seq
              AND EXCLUDED.last_verified_head_hash = tenant_audit_verification_state.last_verified_head_hash
            )`,
        [tenantId, lastSeq, headHash]
      );
    });
  }

  /**
   * Returns the latest persisted verified audit chain checkpoint for a tenant.
   * @param {{ tenantId?: string }} [options]
   */
  async getVerificationState(options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    const rows = await withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query(
        'SELECT last_verified_seq, last_verified_head_hash, last_verified_at FROM tenant_audit_verification_state WHERE tenant_id = $1',
        [tenantId]
      );
      return res.rows;
    });
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      lastVerifiedSeq: Number(r.last_verified_seq || 0),
      lastVerifiedHeadHash: String(r.last_verified_head_hash || GENESIS_HASH),
      lastVerifiedAt: r.last_verified_at instanceof Date ? r.last_verified_at.toISOString() : String(r.last_verified_at || ''),
    };
  }
}
