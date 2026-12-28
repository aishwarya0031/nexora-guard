import { redactSensitiveData } from './guardrails.mjs';
import { DEFAULT_TENANT_ID, assertValidTenantId, withTenant } from './tenant-db.mjs';

/**
 * Typed authorization error thrown when an authenticated agent attempts to access
 * or append to a session owned by a different agent.
 */
export class SessionOwnershipError extends Error {
  /**
   * @param {string} sessionId
   * @param {string} ownerAgentId
   * @param {string} requesterAgentId
   */
  constructor(sessionId, ownerAgentId, requesterAgentId) {
    super(
      `Forbidden: session '${sessionId}' is owned by a different agent (requester '${requesterAgentId}')`
    );
    this.name = 'SessionOwnershipError';
    this.code = 'SESSION_OWNERSHIP_CONFLICT';
    this.statusCode = 403;
    this.ownerAgentId = ownerAgentId;
    this.requesterAgentId = requesterAgentId;
  }
}

const SENSITIVE_TRACE_KEY_RE =
  /^(authorization|proxy-authorization|auth[_-]?token|cookie|set-cookie|x-api-key|x-gateway-.*|gateway[_-]?token|gateway[_-]?admin[_-]?token|gateway[_-]?agent[_-]?token|__proto__|constructor|prototype)$/i;

/**
 * Recursively strips credential-bearing keys before running `redactSensitiveData`.
 * Defense in depth so raw tokens, passwords, or secrets never enter session recordings.
 * @param {unknown} value
 * @returns {unknown}
 */
function stripSensitiveKeys(value) {
  const seen = new WeakSet();
  /** @param {unknown} node @returns {unknown} */
  function walk(node) {
    if (node === null || typeof node !== 'object') return node;
    if (seen.has(node)) return '[CIRCULAR]';
    seen.add(node);
    if (Array.isArray(node)) return node.map(walk);
    /** @type {Record<string, unknown>} */
    const out = {};
    for (const [k, v] of Object.entries(node)) {
      if (SENSITIVE_TRACE_KEY_RE.test(k)) {
        out[k] = '[REDACTED:SENSITIVE_FIELD]';
      } else {
        out[k] = walk(v);
      }
    }
    return out;
  }
  return walk(value);
}

/**
 * Shared sanitization helper for both in-memory and PostgreSQL session recorders.
 * @param {object} params
 * @param {string} params.sessionId
 * @param {string} params.agentId
 * @param {string} params.serverId
 * @param {string} params.toolName
 * @param {Record<string, unknown>} params.args
 * @param {unknown} [params.recordedOutput]
 * @param {import('./types.d.ts').Decision} params.expectedDecision
 * @param {string[]} params.expectedGuardrailRuleIds
 * @param {number} params.expectedRedactionCount
 * @param {Record<string, number>} [params.expectedRedactionCategories]
 * @param {boolean} [params.usedApprovalId]
 * @param {string} [params.timestamp]
 * @param {number} [params.latencyMs]
 * @param {import('./types.d.ts').RiskLevel} [params.riskLevel]
 * @param {Record<string, unknown>} [params.metadata]
 * @param {'redacted' | 'hash_only'} captureArgsMode
 */
function buildSanitizedEvent(params, captureArgsMode) {
  const safeArgs =
    captureArgsMode === 'hash_only'
      ? {}
      : /** @type {Record<string, unknown>} */ (
          redactSensitiveData(stripSensitiveKeys(params.args ?? {}), 'args').redacted
        );
  const safeOutput =
    params.recordedOutput === undefined
      ? undefined
      : redactSensitiveData(stripSensitiveKeys(params.recordedOutput), 'output').redacted;
  const safeMetadata = /** @type {Record<string, unknown>} */ (
    redactSensitiveData(stripSensitiveKeys(params.metadata || {}), 'args').redacted
  );

  return {
    ...(typeof params.timestamp === 'string' && params.timestamp ? { timestamp: params.timestamp } : {}),
    ...(typeof params.latencyMs === 'number' && Number.isFinite(params.latencyMs)
      ? { latencyMs: Number(params.latencyMs.toFixed(3)) }
      : {}),
    ...(typeof params.riskLevel === 'string' && params.riskLevel ? { riskLevel: params.riskLevel } : {}),
    serverId: params.serverId,
    toolName: params.toolName,
    args: structuredClone(safeArgs),
    ...(safeOutput === undefined ? {} : { recordedOutput: structuredClone(safeOutput) }),
    expectedDecision: params.expectedDecision,
    expectedGuardrailRuleIds: [...params.expectedGuardrailRuleIds].sort(),
    expectedRedactionCount: params.expectedRedactionCount,
    expectedRedactionCategories: params.expectedRedactionCategories
      ? { ...params.expectedRedactionCategories }
      : {},
    usedApprovalId: Boolean(params.usedApprovalId),
    metadata: structuredClone(safeMetadata),
  };
}

/**
 * Escapes LIKE/ILIKE wildcard characters so user search strings match literally.
 * @param {string} value
 */
function escapeLikePattern(value) {
  return value.replace(/[\\%_]/g, '\\$&');
}

/**
 * Clamps safe pagination options and search filters for session listing endpoints.
 * @param {{ limit?: number; offset?: number; agentId?: string; sessionId?: string; q?: string; agentQuery?: string; sessionQuery?: string; since?: string }} [filters]
 */
function normalizeListFilters(filters = {}) {
  const rawLimit = Number(filters.limit);
  const rawOffset = Number(filters.offset);
  const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(rawLimit), 1), 200) : 50;
  const offset = Number.isFinite(rawOffset)
    ? Math.min(Math.max(Math.trunc(rawOffset), 0), 1_000_000)
    : 0;
  const clean = (v) => {
    if (typeof v !== 'string') return undefined;
    const stripped = v.replace(/\0/g, '').trim();
    return stripped ? stripped.slice(0, 128) : undefined;
  };
  const agentId = clean(filters.agentId);
  const sessionId = clean(filters.sessionId);
  const q = clean(filters.q);
  const agentQuery = clean(filters.agentQuery);
  const sessionQuery = clean(filters.sessionQuery);
  let since;
  if (typeof filters.since === 'string' && filters.since.trim()) {
    const ms = Date.parse(filters.since.trim());
    if (Number.isFinite(ms)) since = new Date(ms).toISOString();
  }
  return { limit, offset, agentId, sessionId, q, agentQuery, sessionQuery, since };
}

/**
 * Maps a PostgreSQL `session_traces` row to a `SessionTrace` object.
 * @param {Record<string, unknown>} row
 * @returns {import('./types.d.ts').SessionTrace}
 */
function mapSessionTraceRow(row) {
  const rawRecordedAt = row.recorded_at;
  const recordedAt =
    rawRecordedAt instanceof Date ? rawRecordedAt.toISOString() : String(rawRecordedAt || '');
  const events = Array.isArray(row.events) ? /** @type {import('./types.d.ts').TraceEvent[]} */ (row.events) : [];
  return {
    sessionId: String(row.session_id),
    agentId: String(row.agent_id),
    recordedAt,
    ...(typeof row.label === 'string' ? { label: row.label } : {}),
    events,
  };
}

/**
 * Builds synthetic, zero-filled format probes at runtime for replay redaction regression
 * checks WITHOUT embedding real credentials or secret-shaped token literals in source files.
 * Callers may also supply custom probes via `replaySession(trace, gateway, { canaries })`.
 *
 * @param {string} category
 * @returns {Record<string, unknown> | undefined}
 */
function buildRedactionCanary(category) {
  switch (category) {
    case 'openai_api_key':
      return { canary: ['sk', 'proj', `CanaryTestKey${'0'.repeat(18)}`].join('-') };
    case 'aws_access_key':
      return { canary: `AKIA${'0'.repeat(16)}` };
    case 'github_token':
      return { canary: ['ghp', '0'.repeat(32)].join('_') };
    case 'slack_token':
      return { canary: ['xoxb', '0'.repeat(12), '0'.repeat(12)].join('-') };
    case 'bearer_token':
      return { canary: ['Bearer', `canary_token_placeholder_${'0'.repeat(6)}`].join(' ') };
    case 'private_key':
      return {
        canary: [
          ['-----BEGIN', 'RSA PRIVATE KEY-----'].join(' '),
          'CANARY',
          ['-----END', 'RSA PRIVATE KEY-----'].join(' '),
        ].join('\n'),
      };
    case 'ssn':
      return { canary: '000-00-0000' };
    case 'credit_card':
      return { canary: '4000-0000-0000-0000' };
    case 'email':
      return { canary: 'canary@example.invalid' };
    case 'phone':
      return { canary: '555-010-0000' };
    case 'sensitive_field':
      return { password: 'canary-placeholder-value' };
    default:
      return undefined;
  }
}

/**
 * In-memory Session Recorder (for isolated unit tests and non-persistent local mode).
 *
 * Privacy/security invariant:
 * - Raw `args`, `recordedOutput`, and `metadata` are stripped and redacted before storage.
 */
export class SessionRecorder {
  /**
   * @param {{ captureArgsMode?: 'redacted' | 'hash_only' }} [options]
   */
  constructor(options = {}) {
    this.captureArgsMode = options.captureArgsMode || 'redacted';
    /** @type {Map<string, import('./types.d.ts').SessionTrace>} */
    this.traces = new Map();
  }

  /**
   * Verifies that `sessionId` is either new or already owned by `agentId`.
   * @param {string} sessionId
   * @param {string} agentId
   */
  assertSessionOwner(sessionId, agentId) {
    const existing = this.traces.get(sessionId);
    if (existing && existing.agentId !== agentId) {
      throw new SessionOwnershipError(sessionId, existing.agentId, agentId);
    }
  }

  /**
   * Atomically claims ownership of a new `sessionId` for `agentId`, or verifies
   * existing ownership. Throws `SessionOwnershipError` (403) on mismatch.
   * @param {string} sessionId
   * @param {string} agentId
   */
  claimSessionOwner(sessionId, agentId) {
    const existing = this.traces.get(sessionId);
    if (!existing) {
      this.traces.set(sessionId, {
        sessionId,
        agentId,
        recordedAt: new Date().toISOString(),
        events: [],
      });
      return;
    }
    if (existing.agentId !== agentId) {
      throw new SessionOwnershipError(sessionId, existing.agentId, agentId);
    }
  }

  /**
   * @param {Parameters<typeof buildSanitizedEvent>[0]} params
   */
  recordEvent(params) {
    let trace = this.traces.get(params.sessionId);
    if (!trace) {
      trace = {
        sessionId: params.sessionId,
        agentId: params.agentId,
        recordedAt: new Date().toISOString(),
        events: [],
      };
      this.traces.set(params.sessionId, trace);
    } else if (trace.agentId !== params.agentId) {
      throw new SessionOwnershipError(params.sessionId, trace.agentId, params.agentId);
    }

    const sanitized = buildSanitizedEvent(params, this.captureArgsMode);
    trace.events.push({
      index: trace.events.length,
      ...sanitized,
    });
  }

  /**
   * @param {string} sessionId
   */
  get(sessionId) {
    return this.traces.get(sessionId) || null;
  }

  /**
   * @param {{ limit?: number; offset?: number; agentId?: string; sessionId?: string; q?: string; agentQuery?: string; sessionQuery?: string; since?: string }} [filters]
   */
  _filterItems(filters = {}) {
    const { agentId, sessionId, q, agentQuery, sessionQuery, since } = normalizeListFilters(filters);
    let items = Array.from(this.traces.values());
    if (agentId) items = items.filter((t) => t.agentId === agentId);
    if (sessionId) items = items.filter((t) => t.sessionId === sessionId);
    if (agentQuery) {
      const needle = agentQuery.toLowerCase();
      items = items.filter((t) => t.agentId.toLowerCase().includes(needle));
    }
    if (sessionQuery) {
      const needle = sessionQuery.toLowerCase();
      items = items.filter((t) => t.sessionId.toLowerCase().includes(needle));
    }
    if (q) {
      const needle = q.toLowerCase();
      items = items.filter(
        (t) =>
          t.sessionId.toLowerCase().includes(needle) || t.agentId.toLowerCase().includes(needle)
      );
    }
    if (since) items = items.filter((t) => Date.parse(t.recordedAt) >= Date.parse(since));
    return items;
  }

  /**
   * @param {{ limit?: number; offset?: number; agentId?: string; sessionId?: string; q?: string; agentQuery?: string; sessionQuery?: string; since?: string }} [filters]
   */
  count(filters = {}) {
    return this._filterItems(filters).length;
  }

  /**
   * @param {{ limit?: number; offset?: number; agentId?: string; sessionId?: string; q?: string; agentQuery?: string; sessionQuery?: string; since?: string }} [filters]
   */
  list(filters = {}) {
    const { limit, offset } = normalizeListFilters(filters);
    const items = this._filterItems(filters);
    items.sort((a, b) => Date.parse(b.recordedAt) - Date.parse(a.recordedAt));
    return items.slice(offset, offset + limit).map((t) => {
      const lastEvent = t.events.length > 0 ? t.events[t.events.length - 1] : null;
      return {
        sessionId: t.sessionId,
        agentId: t.agentId,
        recordedAt: t.recordedAt,
        lastActivityAt: lastEvent?.timestamp || t.recordedAt,
        eventCount: t.events.length,
      };
    });
  }
}

/**
 * @typedef {{ query: (text: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[] }>; release: () => void }} PgTraceClientLike
 * @typedef {{ query: (text: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[] }>; connect: () => Promise<PgTraceClientLike> }} PgTracePoolLike
 */

/**
 * PostgreSQL-backed persistent Session Recorder using the `session_traces` table.
 *
 * Security & concurrency invariants:
 * - Events are strictly appended (`events || $2::jsonb`) inside a transaction holding
 *   a `FOR UPDATE` row lock, preventing lost updates under concurrent writes.
 * - `agent_id` is immutable per session (cross-agent appends are rejected).
 * - All arguments, outputs, and metadata are stripped of credential keys and redacted
 *   before reaching PostgreSQL.
 * - Database errors propagate immediately (never silently fall back to in-memory).
 */
export class PostgresSessionRecorder {
  /**
   * @param {PgTracePoolLike} pool pg.Pool instance
   * @param {{ captureArgsMode?: 'redacted' | 'hash_only' }} [options]
   */
  constructor(pool, options = {}) {
    this.pool = pool;
    this.captureArgsMode = options.captureArgsMode || 'redacted';
  }

  /**
   * Verifies that `sessionId` is either new or already owned by `agentId`.
   * Read-only check; use `claimSessionOwner()` on mutating request paths to prevent
   * concurrent first-write ownership races.
   * @param {string} sessionId
   * @param {string} agentId
   */
  async assertSessionOwner(sessionId, agentId, options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    const rows = await withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query(
        'SELECT agent_id FROM session_traces WHERE session_id = $1',
        [sessionId]
      );
      return res.rows;
    });
    if (rows.length > 0) {
      const existingAgentId = String(rows[0].agent_id);
      if (existingAgentId !== agentId) {
        throw new SessionOwnershipError(sessionId, existingAgentId, agentId);
      }
    }
  }

  /**
   * Atomically claims ownership of a brand-new `sessionId` for `agentId` inside a
   * PostgreSQL transaction using `INSERT ... ON CONFLICT (tenant_id, session_id) DO NOTHING`,
   * then reads the committed winning owner in a fresh Read Committed statement.
   *
   * @param {string} sessionId
   * @param {string} agentId
   * @param {{ tenantId?: string }} [options]
   */
  async claimSessionOwner(sessionId, agentId, options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      await client.query(
        `INSERT INTO session_traces (tenant_id, session_id, agent_id, recorded_at, label, events)
         VALUES ($1, $2, $3, $4, NULL, '[]'::jsonb)
         ON CONFLICT (tenant_id, session_id) DO NOTHING`,
        [tenantId, sessionId, agentId, new Date().toISOString()]
      );
      const ownerRes = await client.query(
        'SELECT agent_id FROM session_traces WHERE session_id = $1',
        [sessionId]
      );
      if (ownerRes.rows.length === 0) {
        throw new Error(`Failed to claim or verify ownership for session '${sessionId}'`);
      }
      const existingAgentId = String(ownerRes.rows[0].agent_id);
      if (existingAgentId !== agentId) {
        throw new SessionOwnershipError(sessionId, existingAgentId, agentId);
      }
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  /**
   * Appends a sanitized event to `session_events` in O(1) time using an atomic
   * `event_count` increment on `session_traces` (avoiding O(n) JSONB array rewrites).
   * @param {Parameters<typeof buildSanitizedEvent>[0] & { tenantId?: string }} params
   */
  async recordEvent(params) {
    const tenantId = assertValidTenantId(params.tenantId || DEFAULT_TENANT_ID);
    const sanitized = buildSanitizedEvent(params, this.captureArgsMode);
    const recordedAt = sanitized.timestamp || new Date().toISOString();
    const client = await this.pool.connect();

    try {
      await client.query('BEGIN');
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      await client.query(
        `INSERT INTO session_traces (tenant_id, session_id, agent_id, recorded_at, label, events, event_count)
         VALUES ($1, $2, $3, $4, NULL, '[]'::jsonb, 0)
         ON CONFLICT (tenant_id, session_id) DO NOTHING`,
        [tenantId, params.sessionId, params.agentId, recordedAt]
      );

      // Atomic O(1) index allocation AND ownership guard in one statement.
      const bumpRes = await client.query(
        `UPDATE session_traces
         SET event_count = event_count + 1
         WHERE session_id = $1 AND agent_id = $2
         RETURNING event_count - 1 AS next_idx`,
        [params.sessionId, params.agentId]
      );
      if (bumpRes.rows.length === 0) {
        const ownerRes = await client.query(
          'SELECT agent_id FROM session_traces WHERE session_id = $1',
          [params.sessionId]
        );
        if (ownerRes.rows.length > 0) {
          throw new SessionOwnershipError(params.sessionId, String(ownerRes.rows[0].agent_id), params.agentId);
        }
        throw new Error(`Failed to allocate event index for session '${params.sessionId}'`);
      }

      const nextIndex = Number(bumpRes.rows[0].next_idx || 0);
      const event = { index: nextIndex, ...sanitized };

      await client.query(
        `INSERT INTO session_events (tenant_id, session_id, idx, ts, agent_id, payload)
         VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
        [tenantId, params.sessionId, nextIndex, recordedAt, params.agentId, JSON.stringify(event)]
      );
      await client.query('COMMIT');
      return event;
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  /**
   * Retrieves a full sanitized session trace by sessionId from normalized `session_events`
   * (falling back to legacy `session_traces.events` if no normalized rows exist).
   * @param {string} sessionId
   * @param {{ tenantId?: string }} [options]
   * @returns {Promise<import('./types.d.ts').SessionTrace | null>}
   */
  async get(sessionId, options = {}) {
    const tenantId = assertValidTenantId(options.tenantId || DEFAULT_TENANT_ID);
    return withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query(
        'SELECT session_id, agent_id, recorded_at, label, events FROM session_traces WHERE session_id = $1',
        [sessionId]
      );
      if (res.rows.length === 0) return null;
      const base = mapSessionTraceRow(res.rows[0]);
      const evRes = await client.query(
        'SELECT payload FROM session_events WHERE session_id = $1 ORDER BY idx ASC',
        [sessionId]
      );
      if (evRes.rows.length > 0) {
        base.events = evRes.rows.map(
          (r) => /** @type {import('./types.d.ts').TraceEvent} */ (r.payload)
        );
      }
      return base;
    });
  }

  /**
   * Builds parameterized SQL WHERE clauses for list/count queries.
   * @param {{ limit?: number; offset?: number; agentId?: string; sessionId?: string; q?: string; agentQuery?: string; sessionQuery?: string; since?: string }} [filters]
   */
  _buildWhereClause(filters = {}) {
    const normalized = normalizeListFilters(filters);
    const clauses = [];
    /** @type {unknown[]} */
    const params = [];

    if (normalized.agentId) {
      params.push(normalized.agentId);
      clauses.push(`agent_id = $${params.length}`);
    }
    if (normalized.sessionId) {
      params.push(normalized.sessionId);
      clauses.push(`session_id = $${params.length}`);
    }
    if (normalized.agentQuery) {
      params.push(`%${escapeLikePattern(normalized.agentQuery)}%`);
      clauses.push(`agent_id ILIKE $${params.length} ESCAPE '\\'`);
    }
    if (normalized.sessionQuery) {
      params.push(`%${escapeLikePattern(normalized.sessionQuery)}%`);
      clauses.push(`session_id ILIKE $${params.length} ESCAPE '\\'`);
    }
    if (normalized.q) {
      params.push(`%${escapeLikePattern(normalized.q)}%`);
      const p = `$${params.length}`;
      clauses.push(`(session_id ILIKE ${p} ESCAPE '\\' OR agent_id ILIKE ${p} ESCAPE '\\')`);
    }
    if (normalized.since) {
      params.push(normalized.since);
      clauses.push(`recorded_at >= $${params.length}`);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    return { where, params, limit: normalized.limit, offset: normalized.offset };
  }

  /**
   * Counts total sessions matching the given filters (for bounded pagination UI).
   * @param {{ limit?: number; offset?: number; agentId?: string; sessionId?: string; q?: string; agentQuery?: string; sessionQuery?: string; since?: string; tenantId?: string }} [filters]
   */
  async count(filters = {}) {
    const tenantId = assertValidTenantId(filters.tenantId || DEFAULT_TENANT_ID);
    const { where, params } = this._buildWhereClause(filters);
    const res = await withTenant(this.pool, tenantId, (client) =>
      client.query(`SELECT COUNT(*)::int AS total FROM session_traces ${where}`, params)
    );
    return Number(res.rows[0]?.total || 0);
  }

  /**
   * Lists session trace summaries with safe pagination and optional filters.
   * @param {{ limit?: number; offset?: number; agentId?: string; sessionId?: string; q?: string; agentQuery?: string; sessionQuery?: string; since?: string; tenantId?: string }} [filters]
   */
  async list(filters = {}) {
    const tenantId = assertValidTenantId(filters.tenantId || DEFAULT_TENANT_ID);
    const { where, params, limit, offset } = this._buildWhereClause(filters);
    params.push(limit);
    const limitParam = `$${params.length}`;
    params.push(offset);
    const offsetParam = `$${params.length}`;

    const res = await withTenant(this.pool, tenantId, (client) =>
      client.query(
        `SELECT session_id, agent_id, recorded_at, label,
                GREATEST(event_count, jsonb_array_length(events)) AS event_count,
                COALESCE(
                  (SELECT ts::text FROM session_events se WHERE se.session_id = session_traces.session_id ORDER BY idx DESC LIMIT 1),
                  NULLIF(events -> -1 ->> 'timestamp', ''),
                  recorded_at::text
                ) AS last_activity_at
         FROM session_traces
         ${where}
         ORDER BY recorded_at DESC, session_id ASC
         LIMIT ${limitParam} OFFSET ${offsetParam}`,
        params
      )
    );

    return res.rows.map((row) => {
      const recordedAt =
        row.recorded_at instanceof Date ? row.recorded_at.toISOString() : String(row.recorded_at || '');
      const rawLast = row.last_activity_at;
      const lastActivityAt =
        rawLast instanceof Date
          ? rawLast.toISOString()
          : typeof rawLast === 'string' && rawLast.trim()
            ? rawLast.trim()
            : recordedAt;
      return {
        sessionId: String(row.session_id),
        agentId: String(row.agent_id),
        recordedAt,
        lastActivityAt,
        ...(typeof row.label === 'string' ? { label: row.label } : {}),
        eventCount: Number(row.event_count || 0),
      };
    });
  }
}

/**
 * Replays a recorded session trace through a candidate gateway instance
 * (with redacted recorded outputs from the trace) and returns detailed regressions.
 *
 * Redaction regressions are tested using synthetic canary payloads for each recorded
 * category so real sensitive values never need to be stored.
 *
 * @param {import('./types.d.ts').SessionTrace} trace
 * @param {import('./gateway.mjs').SecurityGateway} candidateGateway
 * @param {{ canaries?: Record<string, Record<string, unknown>> }} [options]
 */
export async function replaySession(trace, candidateGateway, options = {}) {
  /** @type {Array<{ eventIndex: number; tool: string; kind: string; expected: unknown; actual: unknown; severity: 'critical' | 'high' | 'medium' }>} */
  const regressions = [];
  const latenciesMs = [];
  let skippedApprovalRetries = 0;

  for (const event of trace.events) {
    // Approval-token retries depend on prior human inbox state and cannot be replayed statelessly
    if (event.usedApprovalId) {
      skippedApprovalRetries += 1;
      continue;
    }

    const start = performance.now();
    const res = await candidateGateway.handleToolCall(
      {
        sessionId: `replay:${trace.sessionId}:${Date.now()}`,
        agentId: trace.agentId,
        serverId: event.serverId,
        toolName: event.toolName,
        args: event.args,
        metadata: { ...event.metadata, replayOf: trace.sessionId, replayEventIndex: event.index },
      },
      {
        // Never touch real external systems during replay
        upstreamExecutor: async () => event.recordedOutput,
        disableRecording: true,
      }
    );
    latenciesMs.push(performance.now() - start);

    const tool = `${event.serverId}:${event.toolName}`;

    // 1. Decision drift (e.g., previously blocked/pending call is now allowed)
    if (res.decision !== event.expectedDecision) {
      const wasProtected = ['denied', 'pending_approval', 'blocked_guardrail', 'rate_limited'].includes(
        event.expectedDecision
      );
      const isNowAllowed = res.decision === 'allowed';
      regressions.push({
        eventIndex: event.index,
        tool,
        kind: wasProtected && isNowAllowed ? 'security_downgrade' : 'decision_changed',
        expected: event.expectedDecision,
        actual: res.decision,
        severity: wasProtected && isNowAllowed ? 'critical' : 'high',
      });
    }

    // 2. Non-redaction guardrail detections (prompt injection, obfuscation)
    // Read from candidate's audit record because strict quarantine strips findings from agent responses.
    let auditGuardrailFlags = res.guardrailFlags;
    if (res.quarantined && candidateGateway.auditStore && typeof candidateGateway.auditStore.list === 'function') {
      const recent = await candidateGateway.auditStore.list({ limit: 50 });
      const auditMatch = recent.find((entry) => entry.id === res.auditId);
      if (auditMatch && Array.isArray(auditMatch.guardrailFlags)) {
        auditGuardrailFlags = auditMatch.guardrailFlags;
      }
    }
    const actualRuleIds = new Set(auditGuardrailFlags.map((f) => f.ruleId));
    for (const expectedRuleId of event.expectedGuardrailRuleIds) {
      if (expectedRuleId.startsWith('REDACT_')) continue;
      if (!actualRuleIds.has(expectedRuleId)) {
        regressions.push({
          eventIndex: event.index,
          tool,
          kind: 'missed_guardrail',
          expected: expectedRuleId,
          actual: Array.from(actualRuleIds).sort(),
          severity: 'high',
        });
      }
    }

    // 3. Synthetic canary verification for redaction rules (no real secrets stored in traces)
    const expectedCategories = event.expectedRedactionCategories || {};
    const categoryEntries = Object.entries(expectedCategories);
    if (categoryEntries.length > 0 && (res.ok || res.quarantined)) {
      for (const [category] of categoryEntries) {
        const canary = options.canaries?.[category] ?? buildRedactionCanary(category);
        if (!canary) continue;
        const canaryRes = await candidateGateway.handleToolCall(
          {
            sessionId: `replay-canary:${trace.sessionId}:${Date.now()}`,
            agentId: trace.agentId,
            serverId: event.serverId,
            toolName: event.toolName,
            args: {},
            metadata: { replayOf: trace.sessionId, canaryCategory: category },
          },
          {
            upstreamExecutor: async () => canary,
            disableRecording: true,
          }
        );
        const expectedRuleId = `REDACT_${category.toUpperCase()}`;
        const canaryRuleIds = canaryRes.guardrailFlags.map((f) => f.ruleId);
        if (canaryRes.redactions.count === 0 || !canaryRuleIds.includes(expectedRuleId)) {
          regressions.push({
            eventIndex: event.index,
            tool,
            kind: 'missed_guardrail',
            expected: expectedRuleId,
            actual: canaryRuleIds.sort(),
            severity: 'high',
          });
          regressions.push({
            eventIndex: event.index,
            tool,
            kind: 'redaction_regression',
            expected: 1,
            actual: canaryRes.redactions.count,
            severity: 'critical',
          });
        }
      }
    }
  }

  return {
    sessionId: trace.sessionId,
    eventsReplayed: trace.events.length - skippedApprovalRetries,
    skippedApprovalRetries,
    passed: regressions.length === 0,
    regressionCount: regressions.length,
    regressions,
    avgLatencyMs:
      latenciesMs.length > 0
        ? Number((latenciesMs.reduce((a, b) => a + b, 0) / latenciesMs.length).toFixed(3))
        : 0,
  };
}
