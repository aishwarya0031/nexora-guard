import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { sha256Canonical } from './policy.mjs';
import { DEFAULT_TENANT_ID, assertValidTenantId, withTenant } from './tenant-db.mjs';

const GENESIS_HASH = '0'.repeat(64);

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
 * Persists `last_verified_seq` / `last_verified_head_hash` in `audit_verification_state` when present.
 * @param {PostgresAuditStore} store
 * @param {{ batchSize?: number; tenantId?: string }} [options]
 */
export async function verifyAuditChainStreaming(store, { batchSize = 500, tenantId = DEFAULT_TENANT_ID } = {}) {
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

  // Best-effort persist verification checkpoint (table exists after migration 004).
  if (typeof store.recordVerificationState === 'function') {
    await store.recordVerificationState(lastSeq, expectedPrevHash).catch(() => {});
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
  async append(record, _options = {}) {
    const seq = this.entries.length + 1;
    const prevHash = this.entries.length === 0 ? GENESIS_HASH : this.entries[this.entries.length - 1].entryHash;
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
    return entry;
  }

  /**
   * @param {{ limit?: number; sessionId?: string; decision?: string }} [filters]
   */
  async list(filters = {}) {
    let result = this.entries;
    if (filters.sessionId) result = result.filter((e) => e.sessionId === filters.sessionId);
    if (filters.decision) result = result.filter((e) => e.decision === filters.decision);
    const limit = Math.min(Math.max(Number(filters.limit || 100), 1), 1000);
    return result.slice(-limit).reverse();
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
   * @param {number} lastSeq
   * @param {string} headHash
   */
  async recordVerificationState(lastSeq, headHash) {
    await this.pool.query(
      `INSERT INTO audit_verification_state (id, last_verified_seq, last_verified_head_hash, last_verified_at)
       VALUES (1, $1, $2, NOW())
       ON CONFLICT (id) DO UPDATE
       SET last_verified_seq = EXCLUDED.last_verified_seq,
           last_verified_head_hash = EXCLUDED.last_verified_head_hash,
           last_verified_at = NOW()`,
      [lastSeq, headHash]
    );
  }

  async getVerificationState() {
    const res = await this.pool.query(
      'SELECT last_verified_seq, last_verified_head_hash, last_verified_at FROM audit_verification_state WHERE id = 1'
    );
    if (res.rows.length === 0) return null;
    const r = res.rows[0];
    return {
      lastVerifiedSeq: Number(r.last_verified_seq || 0),
      lastVerifiedHeadHash: String(r.last_verified_head_hash || GENESIS_HASH),
      lastVerifiedAt: r.last_verified_at instanceof Date ? r.last_verified_at.toISOString() : String(r.last_verified_at || ''),
    };
  }
}
