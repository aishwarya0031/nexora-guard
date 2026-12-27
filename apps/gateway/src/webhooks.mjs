import crypto from 'node:crypto';
import { assertSafeOutboundUrl } from './ssrf.mjs';
import { DEFAULT_TENANT_ID, assertValidTenantId, withTenant } from './tenant-db.mjs';

/**
 * Signed approval webhooks with SSRF protection, exponential backoff retries,
 * and dead-letter tracking.
 *
 * Security invariant:
 * - Webhook payloads NEVER include raw tool arguments or upstream secrets.
 *   Only safe summary metadata + dashboard review link are emitted.
 */

/**
 * Builds HMAC-SHA256 webhook signature header (`t=<unixSec>,v1=<hex>`).
 * @param {string} secret
 * @param {number} timestampSec
 * @param {string} rawBody
 */
export function signWebhookPayload(secret, timestampSec, rawBody) {
  const mac = crypto
    .createHmac('sha256', secret)
    .update(`${timestampSec}.${rawBody}`, 'utf8')
    .digest('hex');
  return `t=${timestampSec},v1=${mac}`;
}

/**
 * Verifies a `t=<unixSec>,v1=<hex>` signature header in constant time with replay window.
 * @param {string} secret
 * @param {string} header
 * @param {string} rawBody
 * @param {number} [toleranceSec]
 * @param {number} [nowSec]
 */
export function verifyWebhookSignature(secret, header, rawBody, toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof header !== 'string' || !header) return false;
  const parts = Object.fromEntries(
    header.split(',').map((p) => {
      const i = p.indexOf('=');
      return i > 0 ? [p.slice(0, i).trim(), p.slice(i + 1).trim()] : ['', ''];
    })
  );
  const ts = Number(parts.t);
  const sigHex = parts.v1 || '';
  if (!Number.isInteger(ts) || !/^[a-f0-9]{64}$/i.test(sigHex)) return false;
  if (Math.abs(nowSec - ts) > toleranceSec) return false;
  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${ts}.${rawBody}`, 'utf8')
    .digest();
  const actual = Buffer.from(sigHex, 'hex');
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

/**
 * Computes exponential backoff delay (1s, 4s, 16s, 64s, ... capped at 15 min).
 * @param {number} attempts
 */
export function computeBackoffMs(attempts) {
  return Math.min(1000 * Math.pow(4, Math.max(0, attempts - 1)), 15 * 60 * 1000);
}

/**
 * Builds a safe, argument-free approval webhook payload.
 * @param {import('./types.d.ts').ApprovalRequest} approval
 * @param {string} [dashboardBaseUrl]
 */
export function buildApprovalWebhookPayload(approval, dashboardBaseUrl = 'http://localhost:5173') {
  return {
    event: `approval.${approval.status}`,
    approvalId: approval.id,
    status: approval.status,
    agentId: approval.agentId,
    serverId: approval.serverId,
    toolName: approval.toolName,
    riskLevel: approval.riskLevel,
    reason: String(approval.reason || '').slice(0, 240),
    createdAt: approval.createdAt,
    expiresAt: approval.expiresAt,
    reviewUrl: `${dashboardBaseUrl.replace(/\/$/, '')}/?approval=${encodeURIComponent(approval.id)}`,
  };
}

export class InMemoryWebhookStore {
  constructor() {
    /** @type {Map<string, any>} */
    this.endpoints = new Map();
    /** @type {Map<string, any>} */
    this.deliveries = new Map();
  }

  /** @param {string} tenantId @param {{ name: string; url: string; events?: string[]; secret?: string }} input */
  async createEndpoint(tenantId, input) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const id = crypto.randomUUID();
    const secret = input.secret || `whsec_${crypto.randomBytes(24).toString('base64url')}`;
    const now = new Date().toISOString();
    const row = {
      id,
      tenantId: tid,
      name: String(input.name || 'Approval Webhook').trim().slice(0, 120),
      url: String(input.url).trim(),
      secret,
      events: Array.isArray(input.events) && input.events.length > 0 ? input.events : ['approval.pending'],
      enabled: true,
      createdAt: now,
      updatedAt: now,
    };
    this.endpoints.set(id, row);
    const { secret: _omit, ...pub } = row;
    return { endpoint: pub, signingSecret: secret };
  }

  /** @param {string} tenantId */
  async listEndpoints(tenantId) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    return Array.from(this.endpoints.values())
      .filter((e) => e.tenantId === tid)
      .map(({ secret: _omit, ...pub }) => ({ ...pub }));
  }

  /** @param {string} tenantId @param {string} id */
  async deleteEndpoint(tenantId, id) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const existing = this.endpoints.get(id);
    if (!existing || existing.tenantId !== tid) return false;
    this.endpoints.delete(id);
    return true;
  }

  /** @param {string} tenantId @param {string} eventType @param {Record<string, unknown>} payload */
  async enqueueEvent(tenantId, eventType, payload) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const created = [];
    for (const ep of this.endpoints.values()) {
      if (ep.tenantId !== tid || !ep.enabled) continue;
      if (!ep.events.includes('*') && !ep.events.includes(eventType)) continue;
      const d = {
        id: crypto.randomUUID(),
        tenantId: tid,
        endpointId: ep.id,
        eventType,
        payload,
        status: 'pending',
        attempts: 0,
        maxAttempts: 5,
        lastStatusCode: null,
        lastError: null,
        nextRetryAt: new Date().toISOString(),
        deliveredAt: null,
        createdAt: new Date().toISOString(),
      };
      this.deliveries.set(d.id, d);
      created.push({ ...d });
    }
    return created;
  }

  /** @param {string} tenantId */
  async listDeliveries(tenantId) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    return Array.from(this.deliveries.values())
      .filter((d) => d.tenantId === tid)
      .map((d) => ({ ...d }));
  }

  /**
   * Attempts delivery of all due webhook deliveries for `tenantId`.
   * @param {string} tenantId
   * @param {{ fetchFn?: typeof fetch; ssrfAllowlist?: string[]; lookupFn?: (host: string) => Promise<Array<{ address: string }>>; nowMs?: number }} [opts]
   */
  async processDue(tenantId, opts = {}) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const fetchFn = opts.fetchFn || globalThis.fetch;
    const nowMs = opts.nowMs ?? Date.now();
    const results = [];

    for (const d of this.deliveries.values()) {
      if (d.tenantId !== tid) continue;
      if (d.status !== 'pending' && d.status !== 'retrying') continue;
      if (Date.parse(d.nextRetryAt) > nowMs) continue;
      const ep = this.endpoints.get(d.endpointId);
      if (!ep) {
        d.status = 'dead_letter';
        d.lastError = 'Endpoint deleted';
        results.push({ id: d.id, status: d.status });
        continue;
      }

      d.attempts += 1;
      try {
        await assertSafeOutboundUrl(ep.url, {
          allowlist: opts.ssrfAllowlist,
          lookupFn: opts.lookupFn,
        });
        const body = JSON.stringify(d.payload);
        const tsSec = Math.floor(nowMs / 1000);
        const sig = signWebhookPayload(ep.secret, tsSec, body);
        const res = await fetchFn(ep.url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Nexora-Event': d.eventType,
            'X-Nexora-Signature': sig,
          },
          body,
          signal: AbortSignal.timeout(5000),
        });
        d.lastStatusCode = res.status;
        if (res.ok) {
          d.status = 'delivered';
          d.deliveredAt = new Date(nowMs).toISOString();
          d.lastError = null;
        } else {
          throw new Error(`HTTP ${res.status}`);
        }
      } catch (err) {
        d.lastError = err instanceof Error ? err.message.slice(0, 240) : 'delivery error';
        if (d.attempts >= d.maxAttempts) {
          d.status = 'dead_letter';
        } else {
          d.status = 'retrying';
          d.nextRetryAt = new Date(nowMs + computeBackoffMs(d.attempts)).toISOString();
        }
      }
      results.push({ id: d.id, status: d.status, attempts: d.attempts });
    }
    return results;
  }
}

export class PostgresWebhookStore {
  /**
   * @param {any} pool
   * @param {ReturnType<import('./secrets.mjs').createSecretBox>} secretBox
   */
  constructor(pool, secretBox) {
    this.pool = pool;
    this.secretBox = secretBox;
  }

  /** @param {string} tenantId @param {{ name: string; url: string; events?: string[]; secret?: string }} input */
  async createEndpoint(tenantId, input) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const id = crypto.randomUUID();
    const secret = input.secret || `whsec_${crypto.randomBytes(24).toString('base64url')}`;
    const env = this.secretBox.encrypt(secret, `${tid}:webhook:${id}`);
    const events = Array.isArray(input.events) && input.events.length > 0 ? input.events : ['approval.pending'];
    const row = await withTenant(this.pool, tid, async (client) => {
      const res = await client.query(
        `INSERT INTO webhook_endpoints (
          id, tenant_id, name, url, secret_encrypted, secret_iv, secret_tag, secret_key_id, events, enabled
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE)
        RETURNING id, tenant_id, name, url, events, enabled, created_at, updated_at`,
        [id, tid, String(input.name || 'Approval Webhook').trim().slice(0, 120), String(input.url).trim(), env.ciphertext, env.iv, env.tag, env.keyId, events]
      );
      return res.rows[0];
    });
    return {
      endpoint: {
        id: String(row.id),
        tenantId: String(row.tenant_id),
        name: String(row.name),
        url: String(row.url),
        events: row.events,
        enabled: Boolean(row.enabled),
        createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : String(row.created_at),
      },
      signingSecret: secret,
    };
  }

  /** @param {string} tenantId */
  async listEndpoints(tenantId) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    return withTenant(this.pool, tid, async (client) => {
      const res = await client.query(
        'SELECT id, tenant_id, name, url, events, enabled, created_at, updated_at FROM webhook_endpoints ORDER BY created_at DESC'
      );
      return res.rows.map((r) => ({
        id: String(r.id),
        tenantId: String(r.tenant_id),
        name: String(r.name),
        url: String(r.url),
        events: r.events,
        enabled: Boolean(r.enabled),
        createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
      }));
    });
  }

  /** @param {string} tenantId @param {string} id */
  async deleteEndpoint(tenantId, id) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    return withTenant(this.pool, tid, async (client) => {
      const res = await client.query('DELETE FROM webhook_endpoints WHERE id = $1 RETURNING id', [id]);
      return res.rows.length > 0;
    });
  }

  /** @param {string} tenantId @param {string} eventType @param {Record<string, unknown>} payload */
  async enqueueEvent(tenantId, eventType, payload) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    return withTenant(this.pool, tid, async (client) => {
      const eps = await client.query(
        'SELECT id, events FROM webhook_endpoints WHERE enabled = TRUE'
      );
      const created = [];
      for (const ep of eps.rows) {
        const events = Array.isArray(ep.events) ? ep.events : [];
        if (!events.includes('*') && !events.includes(eventType)) continue;
        const id = crypto.randomUUID();
        const res = await client.query(
          `INSERT INTO webhook_deliveries (id, tenant_id, endpoint_id, event_type, payload, status, max_attempts)
           VALUES ($1, $2, $3, $4, $5::jsonb, 'pending', 5)
           RETURNING id, endpoint_id, event_type, status, attempts, max_attempts, created_at`,
          [id, tid, ep.id, eventType, JSON.stringify(payload)]
        );
        created.push(res.rows[0]);
      }
      return created;
    });
  }

  /** @param {string} tenantId */
  async listDeliveries(tenantId) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    return withTenant(this.pool, tid, async (client) => {
      const res = await client.query(
        'SELECT id, endpoint_id, event_type, status, attempts, max_attempts, last_status_code, last_error, next_retry_at, delivered_at, created_at FROM webhook_deliveries ORDER BY created_at DESC LIMIT 200'
      );
      return res.rows;
    });
  }
}
