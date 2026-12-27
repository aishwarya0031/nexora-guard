import crypto from 'node:crypto';
import { DEFAULT_TENANT_ID, assertValidTenantId, withTenant } from './tenant-db.mjs';

/**
 * Error with HTTP status mapping for approval state violations.
 */
export class ApprovalError extends Error {
  /**
   * @param {string} message
   * @param {number} statusCode
   */
  constructor(message, statusCode) {
    super(message);
    this.name = 'ApprovalError';
    this.statusCode = statusCode;
  }
}

/**
 * Maps a PostgreSQL `approvals` row to the gateway ApprovalRequest shape.
 * @param {Record<string, any>} row
 * @returns {import('./types.d.ts').ApprovalRequest}
 */
function mapApprovalRow(row) {
  return {
    id: row.id,
    status: row.status,
    createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at,
    expiresAt: row.expires_at instanceof Date ? row.expires_at.toISOString() : row.expires_at,
    resolvedAt: row.resolved_at
      ? row.resolved_at instanceof Date
        ? row.resolved_at.toISOString()
        : row.resolved_at
      : null,
    resolvedBy: row.resolved_by ?? null,
    resolutionNote: row.resolution_note ?? null,
    sessionId: row.session_id,
    agentId: row.agent_id,
    serverId: row.server_id,
    toolName: row.tool_name,
    argsHash: row.args_hash,
    argsRedacted: row.args_redacted,
    riskLevel: row.risk_level,
    reason: row.reason,
    guardrailFlags: row.guardrail_flags ?? [],
  };
}

/**
 * Human Approval Inbox store (in-memory; for local dev and unit tests).
 *
 * Security invariants:
 * - Each approval request is bound to `argsHash = sha256(agentId, serverId, toolName, canonicalArgs)`.
 * - An approved request is single-use (`approved` -> `consumed`) so it cannot be replayed.
 * - Reviewer identity is mandatory and must come from authenticated context.
 * - Expired approvals are automatically rejected.
 */
export class ApprovalInbox {
  /**
   * @param {{ ttlMs?: number }} [options]
   */
  constructor(options = {}) {
    this.ttlMs = options.ttlMs ?? 5 * 60 * 1000;
    /** @type {Map<string, import('./types.d.ts').ApprovalRequest>} */
    this.requests = new Map();
  }

  /**
   * @param {Omit<import('./types.d.ts').ApprovalRequest, 'id' | 'status' | 'createdAt' | 'expiresAt' | 'resolvedAt' | 'resolvedBy' | 'resolutionNote'>} input
   * @returns {import('./types.d.ts').ApprovalRequest}
   */
  create(input) {
    const now = Date.now();
    const request = {
      id: `apr_${crypto.randomUUID()}`,
      status: /** @type {'pending'} */ ('pending'),
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + this.ttlMs).toISOString(),
      resolvedAt: null,
      resolvedBy: null,
      resolutionNote: null,
      ...input,
    };
    this.requests.set(request.id, request);
    return { ...request };
  }

  /**
   * @param {string} id
   */
  get(id) {
    const req = this.requests.get(id);
    if (!req) return null;
    if (req.status === 'pending' && Date.now() > Date.parse(req.expiresAt)) {
      req.status = 'expired';
    }
    return { ...req };
  }

  /**
   * @param {{ status?: string }} [filter]
   */
  list(filter = {}) {
    const all = [];
    for (const req of this.requests.values()) {
      if (req.status === 'pending' && Date.now() > Date.parse(req.expiresAt)) {
        req.status = 'expired';
      }
      if (!filter.status || req.status === filter.status) {
        all.push({ ...req });
      }
    }
    return all.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  }

  /**
   * Human reviewer resolves a pending approval request.
   * @param {string} id
   * @param {{ decision: 'approve' | 'reject'; reviewer: string; note?: string }} resolution
   */
  resolve(id, resolution) {
    const reviewer = typeof resolution?.reviewer === 'string' ? resolution.reviewer.trim() : '';
    if (!reviewer) {
      throw new ApprovalError('Authenticated reviewer identity is required to resolve an approval', 401);
    }
    if (!['approve', 'reject'].includes(resolution?.decision)) {
      throw new ApprovalError("decision must be 'approve' or 'reject'", 400);
    }
    const req = this.requests.get(id);
    if (!req) {
      throw new ApprovalError(`Approval request not found: ${id}`, 404);
    }
    if (req.status === 'pending' && Date.now() > Date.parse(req.expiresAt)) {
      req.status = 'expired';
    }
    if (req.status !== 'pending') {
      throw new ApprovalError(`Approval request ${id} is no longer pending (status: ${req.status})`, 409);
    }
    req.status = resolution.decision === 'approve' ? 'approved' : 'rejected';
    req.resolvedAt = new Date().toISOString();
    req.resolvedBy = reviewer;
    req.resolutionNote = resolution.note ? String(resolution.note).slice(0, 1000) : null;
    return { ...req };
  }

  /**
   * Validates and atomically consumes a single-use approval bound to exact call parameters.
   * @param {string} id
   * @param {string} argsHash
   */
  consumeIfValid(id, argsHash) {
    const req = this.requests.get(id);
    if (!req) {
      return { valid: false, reason: `Approval ${id} does not exist` };
    }
    if (Date.now() > Date.parse(req.expiresAt)) {
      req.status = 'expired';
      return { valid: false, reason: `Approval ${id} has expired` };
    }
    if (req.status === 'consumed') {
      return { valid: false, reason: `Approval ${id} has already been used (single-use)` };
    }
    if (req.status === 'rejected') {
      return { valid: false, reason: `Approval ${id} was rejected by ${req.resolvedBy}` };
    }
    if (req.status !== 'approved') {
      return { valid: false, reason: `Approval ${id} is still ${req.status}` };
    }
    if (req.argsHash !== argsHash) {
      return {
        valid: false,
        reason: `Argument tampering detected: approval ${id} does not match request arguments hash`,
      };
    }
    req.status = 'consumed';
    return { valid: true, approval: { ...req } };
  }
}

/**
 * PostgreSQL-backed persistent Approval Inbox.
 * Requires the `approvals` table from `infra/postgres/001_init.sql`.
 *
 * Uses atomic conditional UPDATE statements so concurrent gateway replicas
 * cannot double-resolve or double-consume the same single-use approval.
 */
export class PostgresApprovalInbox {
  /**
   * @param {{ query: (text: string, params?: unknown[]) => Promise<{ rows: any[] }> }} pool
   * @param {{ ttlMs?: number }} [options]
   */
  constructor(pool, options = {}) {
    this.pool = pool;
    this.ttlMs = options.ttlMs ?? 5 * 60 * 1000;
  }

  /**
   * @param {Omit<import('./types.d.ts').ApprovalRequest, 'id' | 'status' | 'createdAt' | 'expiresAt' | 'resolvedAt' | 'resolvedBy' | 'resolutionNote'>} input
   * @returns {Promise<import('./types.d.ts').ApprovalRequest>}
   */
  /**
   * @param {Omit<import('./types.d.ts').ApprovalRequest, 'id' | 'status' | 'createdAt' | 'expiresAt' | 'resolvedAt' | 'resolvedBy' | 'resolutionNote'> & { tenantId?: string }} input
   * @param {{ tenantId?: string }} [options]
   * @returns {Promise<import('./types.d.ts').ApprovalRequest>}
   */
  async create(input, options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || input.tenantId || DEFAULT_TENANT_ID);
    const id = `apr_${crypto.randomUUID()}`;
    const createdAt = new Date().toISOString();
    const expiresAt = new Date(Date.now() + this.ttlMs).toISOString();

    const row = await withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query(
        `INSERT INTO approvals (
          tenant_id, id, status, created_at, expires_at, resolved_at, resolved_by, resolution_note,
          session_id, agent_id, server_id, tool_name, args_hash, args_redacted,
          risk_level, reason, guardrail_flags
        ) VALUES (
          $1, $2, 'pending', $3, $4, NULL, NULL, NULL,
          $5, $6, $7, $8, $9, $10,
          $11, $12, $13
        ) RETURNING *`,
        [
          tenantId,
          id,
          createdAt,
          expiresAt,
          input.sessionId,
          input.agentId,
          input.serverId,
          input.toolName,
          input.argsHash,
          JSON.stringify(input.argsRedacted ?? {}),
          input.riskLevel,
          input.reason,
          JSON.stringify(input.guardrailFlags ?? []),
        ]
      );
      return res.rows[0];
    });
    return mapApprovalRow(row);
  }

  /**
   * @param {string} id
   * @param {{ tenantId?: string }} [options]
   * @returns {Promise<import('./types.d.ts').ApprovalRequest | null>}
   */
  async get(id, options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    const row = await withTenant(this.pool, tenantId, async (client) => {
      await client.query(
        `UPDATE approvals
         SET status = 'expired'
         WHERE id = $1 AND status = 'pending' AND expires_at <= NOW()`,
        [id]
      );
      const rowRes = await client.query('SELECT * FROM approvals WHERE id = $1', [id]);
      return rowRes.rows[0] || null;
    });
    return row ? mapApprovalRow(row) : null;
  }

  /**
   * @param {{ status?: string; limit?: number; tenantId?: string }} [filter]
   * @returns {Promise<import('./types.d.ts').ApprovalRequest[]>}
   */
  async list(filter = {}) {
    const tenantId = assertValidTenantId(filter.tenantId || DEFAULT_TENANT_ID);
    const rows = await withTenant(this.pool, tenantId, async (client) => {
      await client.query(
        `UPDATE approvals
         SET status = 'expired'
         WHERE status = 'pending' AND expires_at <= NOW()`
      );
      const params = [];
      let where = '';
      if (filter.status) {
        params.push(filter.status);
        where = `WHERE status = $${params.length}`;
      }
      const limit = Math.min(Math.max(Number(filter.limit || 200), 1), 1000);
      params.push(limit);
      const res = await client.query(
        `SELECT * FROM approvals ${where} ORDER BY created_at DESC LIMIT $${params.length}`,
        params
      );
      return res.rows;
    });
    return rows.map(mapApprovalRow);
  }

  /**
   * Atomically resolves a pending, non-expired approval request.
   * @param {string} id
   * @param {{ decision: 'approve' | 'reject'; reviewer: string; note?: string; tenantId?: string }} resolution
   * @returns {Promise<import('./types.d.ts').ApprovalRequest>}
   */
  async resolve(id, resolution) {
    const reviewer = typeof resolution?.reviewer === 'string' ? resolution.reviewer.trim() : '';
    if (!reviewer) {
      throw new ApprovalError('Authenticated reviewer identity is required to resolve an approval', 401);
    }
    if (!['approve', 'reject'].includes(resolution?.decision)) {
      throw new ApprovalError("decision must be 'approve' or 'reject'", 400);
    }

    const tenantId = assertValidTenantId(resolution.tenantId || DEFAULT_TENANT_ID);
    const nextStatus = resolution.decision === 'approve' ? 'approved' : 'rejected';
    const note = resolution.note ? String(resolution.note).slice(0, 1000) : null;

    const updated = await withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query(
        `UPDATE approvals
         SET status = $2,
             resolved_at = NOW(),
             resolved_by = $3,
             resolution_note = $4
         WHERE id = $1
           AND status = 'pending'
           AND expires_at > NOW()
         RETURNING *`,
        [id, nextStatus, reviewer, note]
      );
      return res.rows[0] || null;
    });

    if (updated) {
      return mapApprovalRow(updated);
    }

    // Diagnose why the conditional update affected 0 rows.
    const existing = await this.get(id, { tenantId });
    if (!existing) {
      throw new ApprovalError(`Approval request not found: ${id}`, 404);
    }
    throw new ApprovalError(`Approval request ${id} is no longer pending (status: ${existing.status})`, 409);
  }

  /**
   * Atomically verifies and consumes a single-use approval bound to exact `argsHash`.
   * Prevents TOCTOU double-execution across concurrent gateway replicas.
   * @param {string} id
   * @param {string} argsHash
   * @param {{ tenantId?: string }} [options]
   */
  async consumeIfValid(id, argsHash, options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    const consumed = await withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query(
        `UPDATE approvals
         SET status = 'consumed'
         WHERE id = $1
           AND status = 'approved'
           AND args_hash = $2
           AND expires_at > NOW()
         RETURNING *`,
        [id, argsHash]
      );
      return res.rows[0] || null;
    });

    if (consumed) {
      return { valid: true, approval: mapApprovalRow(consumed) };
    }

    const existing = await this.get(id, { tenantId });
    if (!existing) {
      return { valid: false, reason: `Approval ${id} does not exist` };
    }
    if (existing.status === 'expired' || Date.now() > Date.parse(existing.expiresAt)) {
      return { valid: false, reason: `Approval ${id} has expired` };
    }
    if (existing.status === 'consumed') {
      return { valid: false, reason: `Approval ${id} has already been used (single-use)` };
    }
    if (existing.status === 'rejected') {
      return { valid: false, reason: `Approval ${id} was rejected by ${existing.resolvedBy}` };
    }
    if (existing.status !== 'approved') {
      return { valid: false, reason: `Approval ${id} is still ${existing.status}` };
    }
    if (existing.argsHash !== argsHash) {
      return {
        valid: false,
        reason: `Argument tampering detected: approval ${id} does not match request arguments hash`,
      };
    }
    return { valid: false, reason: `Approval ${id} could not be consumed` };
  }
}
