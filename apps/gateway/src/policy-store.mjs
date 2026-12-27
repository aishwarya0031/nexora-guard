import crypto from 'node:crypto';
import { RegistryError } from './agents.mjs';
import { DEFAULT_TENANT_ID, assertValidTenantId, withTenant } from './tenant-db.mjs';

const SAFE_PATTERN_RE = /^[a-zA-Z0-9][a-zA-Z0-9._*-]{0,63}$|^\*$/;
const VALID_ACTIONS = new Set(['allow', 'require_approval', 'deny']);
const VALID_RISKS = new Set(['low', 'medium', 'high', 'critical']);
const SAFE_RULE_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;

/**
 * Validates a tool or server glob pattern.
 * @param {unknown} raw
 * @param {string} field
 * @returns {string}
 */
function assertPattern(raw, field) {
  if (typeof raw !== 'string') {
    throw new RegistryError(`${field} must be a non-empty string`, 400, 'INVALID_PATTERN');
  }
  const clean = raw.trim();
  if (!SAFE_PATTERN_RE.test(clean) || clean.includes('..') || clean.includes('\0')) {
    throw new RegistryError(
      `Invalid ${field} pattern '${clean.slice(0, 32)}': expected '*', or 1-64 chars [a-zA-Z0-9._*-]`,
      400,
      'INVALID_PATTERN'
    );
  }
  return clean;
}

/**
 * Validates an optional agentId scope on a policy rule (`null` = global rule).
 * @param {unknown} raw
 * @returns {string | null}
 */
function assertOptionalAgentScope(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  if (typeof raw !== 'string') {
    throw new RegistryError('agentId must be a string or null', 400, 'INVALID_AGENT_SCOPE');
  }
  const clean = raw.trim();
  if (!clean) return null;
  if (clean === '*') {
    throw new RegistryError("Use null/omit agentId for global rules instead of '*'", 400, 'INVALID_AGENT_SCOPE');
  }
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(clean) || clean.includes('..') || clean.includes('\0')) {
    throw new RegistryError('Invalid agentId scope on policy rule', 400, 'INVALID_AGENT_SCOPE');
  }
  return clean;
}

/**
 * Validates optional rate limit settings.
 * @param {unknown} raw
 * @returns {{ maxRequests: number; windowSeconds: number } | null}
 */
function assertRateLimit(raw) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new RegistryError('rateLimit must be an object with maxRequests and windowSeconds', 400, 'INVALID_RATE_LIMIT');
  }
  const obj = /** @type {Record<string, unknown>} */ (raw);
  const maxRequests = Number(obj.maxRequests);
  const windowSeconds = Number(obj.windowSeconds);
  if (!Number.isInteger(maxRequests) || maxRequests < 1 || maxRequests > 100_000) {
    throw new RegistryError('rateLimit.maxRequests must be an integer between 1 and 100000', 400, 'INVALID_RATE_LIMIT');
  }
  if (!Number.isInteger(windowSeconds) || windowSeconds < 1 || windowSeconds > 86_400) {
    throw new RegistryError('rateLimit.windowSeconds must be an integer between 1 and 86400', 400, 'INVALID_RATE_LIMIT');
  }
  return { maxRequests, windowSeconds };
}

/**
 * Validates full creation payload for a dynamic policy rule.
 * Guardrails (`redactOutput`, `scanOutputForInjection`, `quarantineOnHighInjection`)
 * are strictly locked ON for admin-created dynamic rules and cannot be disabled.
 * @param {Record<string, unknown>} input
 */
function validateNewRuleInput(input) {
  const agentId = assertOptionalAgentScope(input.agentId);
  const server = assertPattern(input.server, 'server');
  const tool = assertPattern(input.tool, 'tool');
  const action = String(input.action || '').trim();
  if (!VALID_ACTIONS.has(action)) {
    throw new RegistryError("action must be 'allow', 'require_approval', or 'deny'", 400, 'INVALID_ACTION');
  }
  const riskLevel = String(input.riskLevel || (action === 'allow' ? 'low' : action === 'deny' ? 'high' : 'medium')).trim();
  if (!VALID_RISKS.has(riskLevel)) {
    throw new RegistryError("riskLevel must be 'low', 'medium', 'high', or 'critical'", 400, 'INVALID_RISK');
  }
  const reason = typeof input.reason === 'string' ? input.reason.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').trim().slice(0, 300) : '';
  const rateLimit = assertRateLimit(input.rateLimit);
  const priorityRaw = input.priority === undefined ? 100 : Number(input.priority);
  if (!Number.isInteger(priorityRaw) || priorityRaw < 1 || priorityRaw > 10000) {
    throw new RegistryError('priority must be an integer between 1 and 10000', 400, 'INVALID_PRIORITY');
  }

  // Never allow disabling output guardrails via dynamic policy rules.
  if (
    input.redactOutput === false ||
    input.scanOutputForInjection === false ||
    input.quarantineOnHighInjection === false
  ) {
    throw new RegistryError(
      'Dynamic policy rules cannot disable redaction, injection scanning, or quarantine guardrails',
      400,
      'GUARDRAIL_WEAKENING_FORBIDDEN'
    );
  }

  return {
    agentId,
    server,
    tool,
    action: /** @type {'allow' | 'require_approval' | 'deny'} */ (action),
    riskLevel: /** @type {'low' | 'medium' | 'high' | 'critical'} */ (riskLevel),
    reason,
    rateLimit,
    priority: priorityRaw,
    redactOutput: true,
    scanOutputForInjection: true,
    quarantineOnHighInjection: true,
  };
}

/**
 * Converts a stored dynamic policy rule record into the `PolicyEngine` rule shape.
 * @param {ReturnType<typeof mapPgRuleRow>} rec
 * @returns {import('./types.d.ts').PolicyRule}
 */
export function toEngineRule(rec) {
  return {
    ...(rec.tenantId ? { tenantId: rec.tenantId } : {}),
    server: rec.server,
    tool: rec.tool,
    ...(rec.agentId ? { agents: [rec.agentId] } : {}),
    action: rec.action,
    riskLevel: rec.riskLevel,
    reason: rec.reason || undefined,
    ...(rec.rateLimit ? { rateLimit: rec.rateLimit } : {}),
    redactOutput: rec.redactOutput,
    scanOutputForInjection: rec.scanOutputForInjection,
    quarantineOnHighInjection: rec.quarantineOnHighInjection,
  };
}

/**
 * @param {Record<string, unknown>} row
 */
function mapPgRuleRow(row) {
  const iso = (v) => (v instanceof Date ? v.toISOString() : v ? String(v) : new Date().toISOString());
  const rateLimit =
    row.rate_limit_max !== null && row.rate_limit_max !== undefined && row.rate_limit_window_seconds !== null && row.rate_limit_window_seconds !== undefined
      ? {
          maxRequests: Number(row.rate_limit_max),
          windowSeconds: Number(row.rate_limit_window_seconds),
        }
      : null;
  return {
    id: String(row.id),
    tenantId: row.tenant_id ? String(row.tenant_id) : DEFAULT_TENANT_ID,
    agentId: typeof row.agent_id === 'string' && row.agent_id.trim() ? row.agent_id.trim() : null,
    server: String(row.server_pattern),
    tool: String(row.tool_pattern),
    action: /** @type {'allow' | 'require_approval' | 'deny'} */ (String(row.action)),
    riskLevel: /** @type {'low' | 'medium' | 'high' | 'critical'} */ (String(row.risk_level)),
    reason: String(row.reason || ''),
    rateLimit,
    redactOutput: Boolean(row.redact_output),
    scanOutputForInjection: Boolean(row.scan_output_for_injection),
    quarantineOnHighInjection: Boolean(row.quarantine_on_high_injection),
    enabled: Boolean(row.enabled),
    priority: Number(row.priority ?? 100),
    createdBy: String(row.created_by),
    updatedBy: String(row.updated_by),
    createdAt: iso(row.created_at),
    updatedAt: iso(row.updated_at),
  };
}

/**
 * In-memory dynamic policy rule store (for unit tests and non-persistent mode).
 */
export class InMemoryPolicyStore {
  constructor() {
    /** @type {Map<string, ReturnType<typeof mapPgRuleRow>>} */
    this.rules = new Map();
    this.version = 1;
  }

  async getVersion() {
    return this.version;
  }

  /** @param {{ agentId?: string; includeDisabled?: boolean }} [filters] */
  async list(filters = {}) {
    let items = Array.from(this.rules.values());
    if (!filters.includeDisabled) items = items.filter((r) => r.enabled);
    if (filters.agentId) items = items.filter((r) => r.agentId === filters.agentId);
    items.sort((a, b) => a.priority - b.priority || Date.parse(a.createdAt) - Date.parse(b.createdAt));
    return items.map((r) => ({ ...r, rateLimit: r.rateLimit ? { ...r.rateLimit } : null }));
  }

  /** @param {string} id */
  async get(id) {
    const rec = this.rules.get(id);
    return rec ? { ...rec, rateLimit: rec.rateLimit ? { ...rec.rateLimit } : null } : null;
  }

  /**
   * @param {Record<string, unknown>} input
   * @param {string} actorId
   * @param {{ tenantId?: string }} [options]
   */
  async create(input, actorId, options = {}) {
    const validated = validateNewRuleInput(input);
    const now = new Date().toISOString();
    const rec = {
      id: `pol_${crypto.randomUUID()}`,
      tenantId: String(options.tenantId || input.tenantId || DEFAULT_TENANT_ID),
      ...validated,
      enabled: true,
      createdBy: actorId,
      updatedBy: actorId,
      createdAt: now,
      updatedAt: now,
    };
    this.rules.set(rec.id, rec);
    this.version += 1;
    return { ...rec, rateLimit: rec.rateLimit ? { ...rec.rateLimit } : null };
  }

  /**
   * @param {string} id
   * @param {Record<string, unknown>} patch
   * @param {string} actorId
   */
  async update(id, patch, actorId) {
    if (!SAFE_RULE_ID_RE.test(id)) throw new RegistryError('Invalid rule id', 400, 'INVALID_RULE_ID');
    const rec = this.rules.get(id);
    if (!rec) throw new RegistryError(`Policy rule '${id}' not found`, 404, 'RULE_NOT_FOUND');

    if (
      patch.redactOutput === false ||
      patch.scanOutputForInjection === false ||
      patch.quarantineOnHighInjection === false
    ) {
      throw new RegistryError(
        'Dynamic policy rules cannot disable redaction, injection scanning, or quarantine guardrails',
        400,
        'GUARDRAIL_WEAKENING_FORBIDDEN'
      );
    }

    if (patch.action !== undefined) {
      const action = String(patch.action).trim();
      if (!VALID_ACTIONS.has(action)) {
        throw new RegistryError("action must be 'allow', 'require_approval', or 'deny'", 400, 'INVALID_ACTION');
      }
      rec.action = /** @type {'allow' | 'require_approval' | 'deny'} */ (action);
    }
    if (patch.riskLevel !== undefined) {
      const riskLevel = String(patch.riskLevel).trim();
      if (!VALID_RISKS.has(riskLevel)) {
        throw new RegistryError("riskLevel must be 'low', 'medium', 'high', or 'critical'", 400, 'INVALID_RISK');
      }
      rec.riskLevel = /** @type {'low' | 'medium' | 'high' | 'critical'} */ (riskLevel);
    }
    if (patch.reason !== undefined) {
      rec.reason = typeof patch.reason === 'string' ? patch.reason.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').trim().slice(0, 300) : '';
    }
    if (patch.rateLimit !== undefined) {
      rec.rateLimit = assertRateLimit(patch.rateLimit);
    }
    if (patch.enabled !== undefined) {
      rec.enabled = Boolean(patch.enabled);
    }
    if (patch.priority !== undefined) {
      const p = Number(patch.priority);
      if (!Number.isInteger(p) || p < 1 || p > 10000) {
        throw new RegistryError('priority must be an integer between 1 and 10000', 400, 'INVALID_PRIORITY');
      }
      rec.priority = p;
    }
    rec.updatedBy = actorId;
    rec.updatedAt = new Date().toISOString();
    this.version += 1;
    return { ...rec, rateLimit: rec.rateLimit ? { ...rec.rateLimit } : null };
  }

  /**
   * Soft-revokes a policy rule (`enabled = false`).
   * @param {string} id
   * @param {string} actorId
   */
  async revoke(id, actorId) {
    return this.update(id, { enabled: false }, actorId);
  }

  async listEnabledEngineRules() {
    const active = await this.list({ includeDisabled: false });
    return active.map(toEngineRule);
  }
}

/**
 * PostgreSQL-backed persistent dynamic policy rule store.
 * Compatible with least-privilege `nexora_app` role (no DELETE privilege required).
 */
export class PostgresPolicyStore {
  /**
   * @param {{ query: (text: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[] }> }} pool
   */
  constructor(pool) {
    this.pool = pool;
  }

  /** @param {{ agentId?: string; includeDisabled?: boolean; tenantId?: string }} [filters] */
  async list(filters = {}) {
    const tenantId = assertValidTenantId(filters.tenantId || DEFAULT_TENANT_ID);
    const clauses = [];
    /** @type {unknown[]} */
    const params = [];
    if (!filters.includeDisabled) clauses.push('enabled = TRUE');
    if (filters.agentId) {
      params.push(filters.agentId);
      clauses.push(`agent_id = $${params.length}`);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const res = await withTenant(this.pool, tenantId, (client) =>
      client.query(
        `SELECT * FROM policy_rules ${where} ORDER BY priority ASC, created_at ASC`,
        params
      )
    );
    return res.rows.map(mapPgRuleRow);
  }

  /** @param {string} id @param {{ tenantId?: string }} [options] */
  async get(id, options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    const res = await withTenant(this.pool, tenantId, (client) =>
      client.query('SELECT * FROM policy_rules WHERE id = $1', [id])
    );
    if (res.rows.length === 0) return null;
    return mapPgRuleRow(res.rows[0]);
  }

  async getVersion() {
    const res = await this.pool.query('SELECT version FROM policy_versions WHERE id = 1');
    return res.rows.length > 0 ? Number(res.rows[0].version || 1) : 1;
  }

  /**
   * Bumps `policy_versions` inside an existing transaction (or pool) so replicas
   * converge deterministically via Redis pub/sub or polling fallback.
   * @param {{ query: (text: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[] }> }} runner
   * @param {string} actorId
   */
  async _bumpVersion(runner, actorId) {
    const res = await runner.query(
      `INSERT INTO policy_versions (id, version, updated_at, updated_by)
       VALUES (1, 2, NOW(), $1)
       ON CONFLICT (id) DO UPDATE
       SET version = policy_versions.version + 1,
           updated_at = NOW(),
           updated_by = EXCLUDED.updated_by
       RETURNING version`,
      [actorId]
    );
    return Number(res.rows[0]?.version || 1);
  }

  /**
   * @param {Record<string, unknown>} input
   * @param {string} actorId
   * @param {{ tenantId?: string }} [options]
   */
  async create(input, actorId, options = {}) {
    const v = validateNewRuleInput(input);
    const tenantId = assertValidTenantId(String(options.tenantId || input.tenantId || DEFAULT_TENANT_ID));
    const id = `pol_${crypto.randomUUID()}`;
    const now = new Date().toISOString();
    const res = await withTenant(this.pool, tenantId, (client) =>
      client.query(
        `INSERT INTO policy_rules (
          tenant_id, id, agent_id, server_pattern, tool_pattern, action, risk_level, reason,
          rate_limit_max, rate_limit_window_seconds,
          redact_output, scan_output_for_injection, quarantine_on_high_injection,
          enabled, priority, created_by, updated_by, created_at, updated_at
        ) VALUES (
          $1, $2, $3, $4, $5, $6, $7, $8,
          $9, $10,
          TRUE, TRUE, TRUE,
          TRUE, $11, $12, $12, $13, $13
        ) RETURNING *`,
        [
          tenantId,
          id,
          v.agentId,
          v.server,
          v.tool,
          v.action,
          v.riskLevel,
          v.reason,
          v.rateLimit ? v.rateLimit.maxRequests : null,
          v.rateLimit ? v.rateLimit.windowSeconds : null,
          v.priority,
          actorId,
          now,
        ]
      )
    );
    const rule = mapPgRuleRow(res.rows[0]);
    await this._bumpVersion(this.pool, actorId).catch(() => {});
    return rule;
  }

  /**
   * @param {string} id
   * @param {Record<string, unknown>} patch
   * @param {string} actorId
   */
  async update(id, patch, actorId) {
    if (!SAFE_RULE_ID_RE.test(id)) throw new RegistryError('Invalid rule id', 400, 'INVALID_RULE_ID');
    if (
      patch.redactOutput === false ||
      patch.scanOutputForInjection === false ||
      patch.quarantineOnHighInjection === false
    ) {
      throw new RegistryError(
        'Dynamic policy rules cannot disable redaction, injection scanning, or quarantine guardrails',
        400,
        'GUARDRAIL_WEAKENING_FORBIDDEN'
      );
    }

    const sets = ['updated_at = NOW()', 'updated_by = $2'];
    /** @type {unknown[]} */
    const params = [id, actorId];

    if (patch.action !== undefined) {
      const action = String(patch.action).trim();
      if (!VALID_ACTIONS.has(action)) {
        throw new RegistryError("action must be 'allow', 'require_approval', or 'deny'", 400, 'INVALID_ACTION');
      }
      params.push(action);
      sets.push(`action = $${params.length}`);
    }
    if (patch.riskLevel !== undefined) {
      const riskLevel = String(patch.riskLevel).trim();
      if (!VALID_RISKS.has(riskLevel)) {
        throw new RegistryError("riskLevel must be 'low', 'medium', 'high', or 'critical'", 400, 'INVALID_RISK');
      }
      params.push(riskLevel);
      sets.push(`risk_level = $${params.length}`);
    }
    if (patch.reason !== undefined) {
      const cleanReason = typeof patch.reason === 'string'
        ? patch.reason.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').trim().slice(0, 300)
        : '';
      params.push(cleanReason);
      sets.push(`reason = $${params.length}`);
    }
    if (patch.rateLimit !== undefined) {
      const rl = assertRateLimit(patch.rateLimit);
      params.push(rl ? rl.maxRequests : null);
      sets.push(`rate_limit_max = $${params.length}`);
      params.push(rl ? rl.windowSeconds : null);
      sets.push(`rate_limit_window_seconds = $${params.length}`);
    }
    if (patch.enabled !== undefined) {
      params.push(Boolean(patch.enabled));
      sets.push(`enabled = $${params.length}`);
    }
    if (patch.priority !== undefined) {
      const p = Number(patch.priority);
      if (!Number.isInteger(p) || p < 1 || p > 10000) {
        throw new RegistryError('priority must be an integer between 1 and 10000', 400, 'INVALID_PRIORITY');
      }
      params.push(p);
      sets.push(`priority = $${params.length}`);
    }

    const tenantId = assertValidTenantId(String(patch.tenantId || DEFAULT_TENANT_ID));
    const res = await withTenant(this.pool, tenantId, (client) =>
      client.query(`UPDATE policy_rules SET ${sets.join(', ')} WHERE id = $1 RETURNING *`, params)
    );
    if (res.rows.length === 0) {
      throw new RegistryError(`Policy rule '${id}' not found`, 404, 'RULE_NOT_FOUND');
    }
    const rule = mapPgRuleRow(res.rows[0]);
    await this._bumpVersion(this.pool, actorId).catch(() => {});
    return rule;
  }

  /**
   * Soft-revokes a policy rule (`enabled = false`).
   * @param {string} id
   * @param {string} actorId
   * @param {{ tenantId?: string }} [options]
   */
  async revoke(id, actorId, options = {}) {
    return this.update(id, { enabled: false, tenantId: options.tenantId }, actorId);
  }

  /** @param {{ tenantId?: string }} [options] */
  async listEnabledEngineRules(options = {}) {
    if (options.tenantId) {
      const active = await this.list({ includeDisabled: false, tenantId: options.tenantId });
      return active.map(toEngineRule);
    }
    // Load enabled rules across all tenants strictly inside per-tenant RLS transactions
    // so PolicyEngine enforces each tenant's own dynamic rules without relaxing FORCE RLS.
    const tRes = await this.pool.query('SELECT id FROM tenants ORDER BY created_at ASC');
    const allRules = [];
    for (const row of tRes.rows) {
      const tid = row?.id ? String(row.id) : null;
      if (!tid) continue;
      const rules = await this.list({ includeDisabled: false, tenantId: tid });
      allRules.push(...rules.map(toEngineRule));
    }
    return allRules;
  }
}
