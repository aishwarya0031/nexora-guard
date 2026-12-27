import { sha256Canonical } from './policy.mjs';
import { DEFAULT_TENANT_ID, assertValidTenantId, withTenant } from './tenant-db.mjs';

/**
 * Tool Pinning (MCP rug-pull defense).
 *
 * Computes `sha256(canonical({ name, description, inputSchema }))` per upstream tool.
 * If an upstream server silently mutates a tool's description or schema (e.g. injecting
 * hidden instructions telling an agent to exfiltrate data), the tool transitions to
 * `needs_review` and invocations are BLOCKED until an admin explicitly approves the new pin.
 */

/**
 * @param {{ toolName: string; description?: string; inputSchema?: Record<string, unknown> }} tool
 * @returns {string}
 */
export function computeToolPinHash(tool) {
  return sha256Canonical({
    name: String(tool.toolName || ''),
    description: String(tool.description || ''),
    inputSchema: tool.inputSchema || {},
  });
}

export class InMemoryToolPinStore {
  constructor() {
    /** @type {Map<string, any>} */
    this.pins = new Map();
  }

  /**
   * @param {string} tenantId
   * @param {string} serverId
   * @param {{ toolName: string; description?: string; inputSchema?: Record<string, unknown> }} tool
   */
  async verifyOrPin(tenantId, serverId, tool) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const key = `${tid}:${serverId}:${tool.toolName}`;
    const hash = computeToolPinHash(tool);
    const now = new Date().toISOString();
    const existing = this.pins.get(key);

    if (!existing) {
      const row = {
        tenantId: tid,
        serverId,
        toolName: tool.toolName,
        schemaHash: hash,
        pendingSchemaHash: null,
        description: String(tool.description || ''),
        pendingDescription: null,
        inputSchema: tool.inputSchema || {},
        pendingInputSchema: null,
        status: 'pinned',
        approvedBy: 'auto-first-seen',
        approvedAt: now,
        createdAt: now,
        updatedAt: now,
      };
      this.pins.set(key, row);
      return { ok: true, status: 'pinned', pin: { ...row }, newlyPinned: true };
    }

    if (existing.status === 'blocked') {
      return { ok: false, status: 'blocked', code: 'TOOL_PIN_BLOCKED', pin: { ...existing } };
    }

    if (existing.schemaHash !== hash) {
      existing.status = 'needs_review';
      existing.pendingSchemaHash = hash;
      existing.pendingDescription = String(tool.description || '');
      existing.pendingInputSchema = tool.inputSchema || {};
      existing.updatedAt = now;
      return { ok: false, status: 'needs_review', code: 'TOOL_PIN_CHANGED', pin: { ...existing } };
    }

    if (existing.status === 'needs_review') {
      return { ok: false, status: 'needs_review', code: 'TOOL_PIN_CHANGED', pin: { ...existing } };
    }

    return { ok: true, status: 'pinned', pin: { ...existing }, newlyPinned: false };
  }

  /**
   * @param {string} tenantId
   * @param {string} serverId
   * @param {string} toolName
   * @param {string} reviewerId
   */
  async approvePin(tenantId, serverId, toolName, reviewerId) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const key = `${tid}:${serverId}:${toolName}`;
    const existing = this.pins.get(key);
    if (!existing) return null;
    const now = new Date().toISOString();
    if (existing.pendingSchemaHash) {
      existing.schemaHash = existing.pendingSchemaHash;
      existing.description = existing.pendingDescription ?? existing.description;
      existing.inputSchema = existing.pendingInputSchema ?? existing.inputSchema;
      existing.pendingSchemaHash = null;
      existing.pendingDescription = null;
      existing.pendingInputSchema = null;
    }
    existing.status = 'pinned';
    existing.approvedBy = reviewerId;
    existing.approvedAt = now;
    existing.updatedAt = now;
    return { ...existing };
  }

  /**
   * @param {string} tenantId
   * @param {{ status?: string; serverId?: string }} [filters]
   */
  async list(tenantId, filters = {}) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    return Array.from(this.pins.values())
      .filter((p) => p.tenantId === tid)
      .filter((p) => !filters.status || p.status === filters.status)
      .filter((p) => !filters.serverId || p.serverId === filters.serverId)
      .map((p) => ({ ...p }));
  }
}

/** @param {Record<string, unknown>} r */
function mapPinRow(r) {
  const iso = (v) => (v instanceof Date ? v.toISOString() : v ? String(v) : null);
  return {
    tenantId: String(r.tenant_id),
    serverId: String(r.server_id),
    toolName: String(r.tool_name),
    schemaHash: String(r.schema_hash),
    pendingSchemaHash: r.pending_schema_hash ? String(r.pending_schema_hash) : null,
    description: String(r.description || ''),
    pendingDescription: r.pending_description !== null && r.pending_description !== undefined ? String(r.pending_description) : null,
    inputSchema: r.input_schema && typeof r.input_schema === 'object' ? r.input_schema : {},
    pendingInputSchema: r.pending_input_schema && typeof r.pending_input_schema === 'object' ? r.pending_input_schema : null,
    status: String(r.status),
    approvedBy: r.approved_by ? String(r.approved_by) : null,
    approvedAt: iso(r.approved_at),
    createdAt: iso(r.created_at),
    updatedAt: iso(r.updated_at),
  };
}

export class PostgresToolPinStore {
  /** @param {any} pool */
  constructor(pool) {
    this.pool = pool;
  }

  /**
   * @param {string} tenantId
   * @param {string} serverId
   * @param {{ toolName: string; description?: string; inputSchema?: Record<string, unknown> }} tool
   */
  async verifyOrPin(tenantId, serverId, tool) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const hash = computeToolPinHash(tool);
    return withTenant(this.pool, tid, async (client) => {
      const existingRes = await client.query(
        'SELECT * FROM tool_pins WHERE server_id = $1 AND tool_name = $2 FOR UPDATE',
        [serverId, tool.toolName]
      );
      if (existingRes.rows.length === 0) {
        const ins = await client.query(
          `INSERT INTO tool_pins (
            tenant_id, server_id, tool_name, schema_hash, description, input_schema,
            status, approved_by, approved_at
          ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, 'pinned', 'auto-first-seen', NOW())
          RETURNING *`,
          [tid, serverId, tool.toolName, hash, String(tool.description || ''), JSON.stringify(tool.inputSchema || {})]
        );
        return { ok: true, status: 'pinned', pin: mapPinRow(ins.rows[0]), newlyPinned: true };
      }

      const existing = mapPinRow(existingRes.rows[0]);
      if (existing.status === 'blocked') {
        return { ok: false, status: 'blocked', code: 'TOOL_PIN_BLOCKED', pin: existing };
      }
      if (existing.schemaHash !== hash) {
        const upd = await client.query(
          `UPDATE tool_pins
           SET status = 'needs_review',
               pending_schema_hash = $3,
               pending_description = $4,
               pending_input_schema = $5::jsonb,
               updated_at = NOW()
           WHERE server_id = $1 AND tool_name = $2
           RETURNING *`,
          [serverId, tool.toolName, hash, String(tool.description || ''), JSON.stringify(tool.inputSchema || {})]
        );
        return { ok: false, status: 'needs_review', code: 'TOOL_PIN_CHANGED', pin: mapPinRow(upd.rows[0]) };
      }
      if (existing.status === 'needs_review') {
        return { ok: false, status: 'needs_review', code: 'TOOL_PIN_CHANGED', pin: existing };
      }
      return { ok: true, status: 'pinned', pin: existing, newlyPinned: false };
    });
  }

  /**
   * @param {string} tenantId
   * @param {string} serverId
   * @param {string} toolName
   * @param {string} reviewerId
   */
  async approvePin(tenantId, serverId, toolName, reviewerId) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    return withTenant(this.pool, tid, async (client) => {
      const upd = await client.query(
        `UPDATE tool_pins
         SET schema_hash = COALESCE(pending_schema_hash, schema_hash),
             description = COALESCE(pending_description, description),
             input_schema = COALESCE(pending_input_schema, input_schema),
             pending_schema_hash = NULL,
             pending_description = NULL,
             pending_input_schema = NULL,
             status = 'pinned',
             approved_by = $3,
             approved_at = NOW(),
             updated_at = NOW()
         WHERE server_id = $1 AND tool_name = $2
         RETURNING *`,
        [serverId, toolName, reviewerId]
      );
      return upd.rows.length > 0 ? mapPinRow(upd.rows[0]) : null;
    });
  }

  /**
   * @param {string} tenantId
   * @param {{ status?: string; serverId?: string }} [filters]
   */
  async list(tenantId, filters = {}) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    return withTenant(this.pool, tid, async (client) => {
      const clauses = [];
      /** @type {unknown[]} */
      const params = [];
      if (filters.status) {
        params.push(filters.status);
        clauses.push(`status = $${params.length}`);
      }
      if (filters.serverId) {
        params.push(filters.serverId);
        clauses.push(`server_id = $${params.length}`);
      }
      const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
      const res = await client.query(
        `SELECT * FROM tool_pins ${where} ORDER BY updated_at DESC`,
        params
      );
      return res.rows.map(mapPinRow);
    });
  }
}
