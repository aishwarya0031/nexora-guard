import crypto from 'node:crypto';
import { assertSafeOutboundUrl } from './ssrf.mjs';
import { DEFAULT_TENANT_ID, assertValidTenantId, withTenant } from './tenant-db.mjs';

/**
 * Signed approval webhooks with SSRF protection, deterministic idempotency keys,
 * exponential backoff with jitter, dead-letter tracking, and a continuous worker.
 *
 * Security invariants:
 * - Webhook payloads NEVER include raw tool arguments or upstream secrets.
 *   Only safe summary metadata + dashboard review link are emitted.
 * - Multi-replica Postgres workers claim due rows atomically with
 *   `FOR UPDATE SKIP LOCKED` to prevent duplicate concurrent deliveries.
 */

const DEFAULT_MAX_ATTEMPTS = 5;
const DEFAULT_TIMEOUT_MS = 5000;
const CLAIM_LEASE_MS = 30_000;

/**
 * Generates a deterministic RFC-4122-shaped UUID from an idempotency key so
 * repeated enqueue calls for the same logical event deduplicate cleanly without
 * requiring an extra schema column.
 * @param {string} scope
 * @param {string} key
 */
function deterministicDeliveryId(scope, key) {
  const hash = crypto.createHash('sha256').update(`${scope}:${key}`, 'utf8').digest('hex');
  return `${hash.slice(0, 8)}-${hash.slice(8, 12)}-5${hash.slice(13, 16)}-a${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
}

/**
 * Redacts credentials/query strings from delivery error summaries before persisting.
 * @param {unknown} err
 */
function sanitizeDeliveryError(err) {
  const raw = err instanceof Error ? err.message : String(err || 'delivery error');
  return raw
    .replace(/https?:\/\/\S+/gi, '[url]')
    .replace(/Bearer\s+\S+/gi, 'Bearer [REDACTED]')
    .slice(0, 240);
}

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
 * Computes exponential backoff delay (1s, 4s, 16s, 64s, ... capped at 15 min)
 * with equal jitter (50%–100% of base delay) to prevent thundering-herd retries.
 * @param {number} attempts
 * @param {{ jitterFn?: () => number; maxDelayMs?: number }} [opts]
 */
export function computeBackoffMs(attempts, opts = {}) {
  const maxDelayMs = opts.maxDelayMs ?? 15 * 60 * 1000;
  const base = Math.min(1000 * Math.pow(4, Math.max(0, attempts - 1)), maxDelayMs);
  const rawRand = opts.jitterFn ? Number(opts.jitterFn()) : Math.random();
  const clamped = Number.isFinite(rawRand) ? Math.min(Math.max(rawRand, 0), 1) : 1;
  return Math.round(base * (0.5 + 0.5 * clamped));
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

/**
 * Dispatches one signed webhook delivery with SSRF guard, timeout, and idempotency headers.
 * @param {{
 *   deliveryId: string;
 *   eventType: string;
 *   payload: unknown;
 *   url: string;
 *   secret: string;
 *   fetchFn?: typeof fetch;
 *   ssrfAllowlist?: string[];
 *   allowHttp?: boolean;
 *   lookupFn?: (host: string) => Promise<Array<{ address: string }>>;
 *   timeoutMs?: number;
 *   signal?: AbortSignal;
 *   nowMs?: number;
 * }} params
 */
async function sendSignedWebhook(params) {
  const fetchFn = params.fetchFn || globalThis.fetch;
  const nowMs = params.nowMs ?? Date.now();
  const timeoutMs = Math.max(Number(params.timeoutMs) || DEFAULT_TIMEOUT_MS, 50);

  await assertSafeOutboundUrl(params.url, {
    allowlist: params.ssrfAllowlist,
    allowHttp: params.allowHttp,
    lookupFn: params.lookupFn,
  });

  const body = JSON.stringify(params.payload);
  const tsSec = Math.floor(nowMs / 1000);
  const sig = signWebhookPayload(params.secret, tsSec, body);
  const controller = new AbortController();
  const timeoutTimer = setTimeout(
    () => controller.abort(new DOMException('Webhook delivery timed out', 'TimeoutError')),
    timeoutMs
  );
  const onParentAbort = () => controller.abort(params.signal?.reason);
  if (params.signal) {
    if (params.signal.aborted) {
      controller.abort(params.signal.reason);
    } else {
      params.signal.addEventListener('abort', onParentAbort, { once: true });
    }
  }

  try {
    return await fetchFn(params.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Idempotency-Key': params.deliveryId,
        'X-Nexora-Delivery-Id': params.deliveryId,
        'X-Nexora-Event': params.eventType,
        'X-Nexora-Signature': sig,
      },
      body,
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timeoutTimer);
    if (params.signal) {
      params.signal.removeEventListener('abort', onParentAbort);
    }
  }
}

export class InMemoryWebhookStore {
  constructor() {
    /** @type {Map<string, any>} */
    this.endpoints = new Map();
    /** @type {Map<string, any>} */
    this.deliveries = new Map();
    /** @type {Set<string>} */
    this.seenTenants = new Set([DEFAULT_TENANT_ID]);
  }

  /** @param {string} tenantId @param {{ name: string; url: string; events?: string[]; secret?: string }} input */
  async createEndpoint(tenantId, input) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    this.seenTenants.add(tid);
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

  /**
   * @param {string} tenantId
   * @param {string} eventType
   * @param {Record<string, unknown>} payload
   * @param {{ idempotencyKey?: string; maxAttempts?: number }} [opts]
   */
  async enqueueEvent(tenantId, eventType, payload, opts = {}) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    this.seenTenants.add(tid);
    const maxAttempts = Math.min(Math.max(Math.trunc(Number(opts.maxAttempts || DEFAULT_MAX_ATTEMPTS)), 1), 20);
    const created = [];
    for (const ep of this.endpoints.values()) {
      if (ep.tenantId !== tid || !ep.enabled) continue;
      if (!ep.events.includes('*') && !ep.events.includes(eventType)) continue;
      const id = opts.idempotencyKey
        ? deterministicDeliveryId(`${tid}:${ep.id}:${eventType}`, opts.idempotencyKey)
        : crypto.randomUUID();
      if (this.deliveries.has(id)) continue;
      const d = {
        id,
        tenantId: tid,
        endpointId: ep.id,
        eventType,
        payload,
        status: 'pending',
        attempts: 0,
        maxAttempts,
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

  /** @param {string} tenantId @param {string} deliveryId */
  async retryDelivery(tenantId, deliveryId) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const d = this.deliveries.get(deliveryId);
    if (!d || d.tenantId !== tid) return null;
    if (d.status !== 'dead_letter' && d.status !== 'retrying') return null;
    d.status = 'pending';
    d.attempts = 0;
    d.lastError = null;
    d.nextRetryAt = new Date().toISOString();
    return { ...d };
  }

  async listActiveTenantIds() {
    return Array.from(this.seenTenants);
  }

  /**
   * Attempts delivery of all due webhook deliveries for `tenantId`.
   * @param {string} tenantId
   * @param {{ fetchFn?: typeof fetch; ssrfAllowlist?: string[]; allowHttp?: boolean; lookupFn?: (host: string) => Promise<Array<{ address: string }>>; timeoutMs?: number; jitterFn?: () => number; batchSize?: number; signal?: AbortSignal; nowMs?: number }} [opts]
   */
  async processDue(tenantId, opts = {}) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const nowMs = opts.nowMs ?? Date.now();
    const batchSize = Math.min(Math.max(Math.trunc(Number(opts.batchSize || 25)), 1), 200);
    const results = [];

    for (const d of this.deliveries.values()) {
      if (results.length >= batchSize) break;
      if (opts.signal?.aborted) break;
      if (d.tenantId !== tid) continue;
      if (d.status !== 'pending' && d.status !== 'retrying') continue;
      if (Date.parse(d.nextRetryAt) > nowMs) continue;
      const ep = this.endpoints.get(d.endpointId);
      if (!ep) {
        d.status = 'dead_letter';
        d.lastError = 'Endpoint deleted';
        results.push({ id: d.id, status: d.status, attempts: d.attempts });
        continue;
      }

      d.attempts += 1;
      try {
        const res = await sendSignedWebhook({
          deliveryId: d.id,
          eventType: d.eventType,
          payload: d.payload,
          url: ep.url,
          secret: ep.secret,
          fetchFn: opts.fetchFn,
          ssrfAllowlist: opts.ssrfAllowlist,
          allowHttp: opts.allowHttp,
          lookupFn: opts.lookupFn,
          timeoutMs: opts.timeoutMs,
          signal: opts.signal,
          nowMs,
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
        d.lastError = sanitizeDeliveryError(err);
        if (d.attempts >= d.maxAttempts) {
          d.status = 'dead_letter';
        } else {
          d.status = 'retrying';
          d.nextRetryAt = new Date(nowMs + computeBackoffMs(d.attempts, { jitterFn: opts.jitterFn })).toISOString();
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

  /**
   * @param {string} tenantId
   * @param {string} eventType
   * @param {Record<string, unknown>} payload
   * @param {{ idempotencyKey?: string; maxAttempts?: number }} [opts]
   */
  async enqueueEvent(tenantId, eventType, payload, opts = {}) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const maxAttempts = Math.min(Math.max(Math.trunc(Number(opts.maxAttempts || DEFAULT_MAX_ATTEMPTS)), 1), 20);
    return withTenant(this.pool, tid, async (client) => {
      const eps = await client.query(
        'SELECT id, events FROM webhook_endpoints WHERE enabled = TRUE'
      );
      const created = [];
      for (const ep of eps.rows) {
        const events = Array.isArray(ep.events) ? ep.events : [];
        if (!events.includes('*') && !events.includes(eventType)) continue;
        const id = opts.idempotencyKey
          ? deterministicDeliveryId(`${tid}:${ep.id}:${eventType}`, opts.idempotencyKey)
          : crypto.randomUUID();
        const res = await client.query(
          `INSERT INTO webhook_deliveries (id, tenant_id, endpoint_id, event_type, payload, status, max_attempts)
           VALUES ($1, $2, $3, $4, $5::jsonb, 'pending', $6)
           ON CONFLICT (id) DO NOTHING
           RETURNING id, endpoint_id, event_type, status, attempts, max_attempts, created_at`,
          [id, tid, ep.id, eventType, JSON.stringify(payload), maxAttempts]
        );
        if (res.rows.length > 0) {
          created.push(res.rows[0]);
        }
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

  /** @param {string} tenantId @param {string} deliveryId */
  async retryDelivery(tenantId, deliveryId) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    return withTenant(this.pool, tid, async (client) => {
      const res = await client.query(
        `UPDATE webhook_deliveries
         SET status = 'pending', attempts = 0, last_error = NULL, next_retry_at = NOW()
         WHERE id = $1 AND status IN ('dead_letter', 'retrying')
         RETURNING id, endpoint_id, event_type, status, attempts, max_attempts, next_retry_at`,
        [deliveryId]
      );
      return res.rows[0] || null;
    });
  }

  async listActiveTenantIds() {
    const res = await this.pool.query("SELECT id FROM tenants WHERE status = 'active' ORDER BY created_at ASC");
    return res.rows.map((/** @type {any} */ r) => String(r.id));
  }

  /**
   * Atomically claims due webhook deliveries for `tenantId` using `FOR UPDATE SKIP LOCKED`,
   * sets a temporary lease on `next_retry_at`, dispatches them outside the DB transaction,
   * and records the outcome (delivered, retrying with jittered backoff, or dead_letter).
   *
   * @param {string} tenantId
   * @param {{ fetchFn?: typeof fetch; ssrfAllowlist?: string[]; allowHttp?: boolean; lookupFn?: (host: string) => Promise<Array<{ address: string }>>; timeoutMs?: number; jitterFn?: () => number; batchSize?: number; signal?: AbortSignal; nowMs?: number }} [opts]
   */
  async processDue(tenantId, opts = {}) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const nowMs = opts.nowMs ?? Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const leaseIso = new Date(nowMs + CLAIM_LEASE_MS).toISOString();
    const batchSize = Math.min(Math.max(Math.trunc(Number(opts.batchSize || 25)), 1), 200);

    const claimed = await withTenant(this.pool, tid, async (client) => {
      const sel = await client.query(
        `SELECT d.id, d.endpoint_id, d.event_type, d.payload, d.attempts, d.max_attempts,
                e.url, e.secret_encrypted, e.secret_iv, e.secret_tag, e.secret_key_id, e.enabled
         FROM webhook_deliveries d
         LEFT JOIN webhook_endpoints e ON e.id = d.endpoint_id AND e.tenant_id = d.tenant_id
         WHERE d.status IN ('pending', 'retrying')
           AND d.next_retry_at <= $1::timestamptz
         ORDER BY d.next_retry_at ASC, d.created_at ASC
         LIMIT $2
         FOR UPDATE OF d SKIP LOCKED`,
        [nowIso, batchSize]
      );
      const rows = [];
      for (const r of sel.rows) {
        const nextAttempts = Number(r.attempts) + 1;
        await client.query(
          `UPDATE webhook_deliveries
           SET attempts = $2, status = 'retrying', next_retry_at = $3::timestamptz
           WHERE id = $1`,
          [r.id, nextAttempts, leaseIso]
        );
        rows.push({ ...r, attempts: nextAttempts });
      }
      return rows;
    });

    const results = [];
    for (const row of claimed) {
      if (opts.signal?.aborted) break;
      const deliveryId = String(row.id);
      const endpointId = String(row.endpoint_id);
      const attempts = Number(row.attempts);
      const maxAttempts = Number(row.max_attempts);

      if (!row.url || !row.secret_encrypted) {
        await withTenant(this.pool, tid, async (client) => {
          await client.query(
            `UPDATE webhook_deliveries SET status = 'dead_letter', last_error = 'Endpoint deleted' WHERE id = $1`,
            [deliveryId]
          );
        });
        results.push({ id: deliveryId, status: 'dead_letter', attempts });
        continue;
      }

      if (!row.enabled) {
        await withTenant(this.pool, tid, async (client) => {
          await client.query(
            `UPDATE webhook_deliveries SET status = 'dead_letter', last_error = 'Endpoint disabled' WHERE id = $1`,
            [deliveryId]
          );
        });
        results.push({ id: deliveryId, status: 'dead_letter', attempts });
        continue;
      }

      try {
        const secret = this.secretBox.decrypt(
          {
            ciphertext: row.secret_encrypted,
            iv: row.secret_iv,
            tag: row.secret_tag,
          },
          `${tid}:webhook:${endpointId}`
        );
        const res = await sendSignedWebhook({
          deliveryId,
          eventType: String(row.event_type),
          payload: row.payload,
          url: String(row.url),
          secret,
          fetchFn: opts.fetchFn,
          ssrfAllowlist: opts.ssrfAllowlist,
          allowHttp: opts.allowHttp,
          lookupFn: opts.lookupFn,
          timeoutMs: opts.timeoutMs,
          signal: opts.signal,
          nowMs,
        });
        if (res.ok) {
          await withTenant(this.pool, tid, async (client) => {
            await client.query(
              `UPDATE webhook_deliveries
               SET status = 'delivered', last_status_code = $2, last_error = NULL, delivered_at = $3::timestamptz
               WHERE id = $1`,
              [deliveryId, res.status, nowIso]
            );
          });
          results.push({ id: deliveryId, status: 'delivered', attempts });
        } else {
          const errMsg = `HTTP ${res.status}`;
          const finalStatus = attempts >= maxAttempts ? 'dead_letter' : 'retrying';
          const nextRetryIso = new Date(nowMs + computeBackoffMs(attempts, { jitterFn: opts.jitterFn })).toISOString();
          await withTenant(this.pool, tid, async (client) => {
            await client.query(
              `UPDATE webhook_deliveries
               SET status = $2, last_status_code = $3, last_error = $4, next_retry_at = $5::timestamptz
               WHERE id = $1`,
              [deliveryId, finalStatus, res.status, errMsg, nextRetryIso]
            );
          });
          results.push({ id: deliveryId, status: finalStatus, attempts });
        }
      } catch (err) {
        const errMsg = sanitizeDeliveryError(err);
        const finalStatus = attempts >= maxAttempts ? 'dead_letter' : 'retrying';
        const nextRetryIso = new Date(nowMs + computeBackoffMs(attempts, { jitterFn: opts.jitterFn })).toISOString();
        await withTenant(this.pool, tid, async (client) => {
          await client.query(
            `UPDATE webhook_deliveries
             SET status = $2, last_error = $3, next_retry_at = $4::timestamptz
             WHERE id = $1`,
            [deliveryId, finalStatus, errMsg, nextRetryIso]
          );
        });
        results.push({ id: deliveryId, status: finalStatus, attempts });
      }
    }
    return results;
  }
}

/**
 * Continuous background worker that drains due webhook deliveries across active tenants
 * with graceful shutdown (clears interval, aborts hung HTTP calls, awaits in-flight tick).
 */
export class WebhookDeliveryWorker {
  /**
   * @param {{
   *   webhookStore: InMemoryWebhookStore | PostgresWebhookStore;
   *   intervalMs?: number;
   *   batchSize?: number;
   *   timeoutMs?: number;
   *   ssrfAllowlist?: string[];
   *   allowHttp?: boolean;
   *   fetchFn?: typeof fetch;
   *   lookupFn?: (host: string) => Promise<Array<{ address: string }>>;
   *   jitterFn?: () => number;
   *   onError?: (err: unknown, tenantId?: string) => void;
   * }} deps
   */
  constructor(deps) {
    this.webhookStore = deps.webhookStore;
    this.intervalMs = Math.max(Number(deps.intervalMs) || 5000, 50);
    this.batchSize = deps.batchSize ?? 25;
    this.timeoutMs = deps.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.ssrfAllowlist = deps.ssrfAllowlist ?? [];
    this.allowHttp = Boolean(deps.allowHttp);
    this.fetchFn = deps.fetchFn;
    this.lookupFn = deps.lookupFn;
    this.jitterFn = deps.jitterFn;
    this.onError = deps.onError || (() => {});
    /** @type {NodeJS.Timeout | null} */
    this.timer = null;
    /** @type {Promise<any> | null} */
    this.inFlight = null;
    /** @type {AbortController | null} */
    this.abortController = null;
    this.stopping = false;
  }

  start() {
    if (this.timer) return;
    this.stopping = false;
    this.abortController = new AbortController();
    this.timer = setInterval(() => {
      if (this.inFlight || this.stopping) return;
      this.inFlight = this.tick()
        .catch((err) => this.onError(err))
        .finally(() => {
          this.inFlight = null;
        });
    }, this.intervalMs);
    this.timer.unref?.();
  }

  async stop() {
    this.stopping = true;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.abortController?.abort();
    if (this.inFlight) {
      await this.inFlight.catch(() => {});
    }
  }

  /** @param {{ nowMs?: number }} [opts] */
  async tick(opts = {}) {
    const tenantIds = await this.webhookStore.listActiveTenantIds();
    const allResults = [];
    for (const tenantId of tenantIds) {
      if (this.stopping) break;
      try {
        const res = await this.webhookStore.processDue(tenantId, {
          fetchFn: this.fetchFn,
          ssrfAllowlist: this.ssrfAllowlist,
          allowHttp: this.allowHttp,
          lookupFn: this.lookupFn,
          timeoutMs: this.timeoutMs,
          jitterFn: this.jitterFn,
          batchSize: this.batchSize,
          signal: this.abortController?.signal,
          nowMs: opts.nowMs,
        });
        for (const r of res) allResults.push({ tenantId, ...r });
      } catch (err) {
        this.onError(err, tenantId);
      }
    }
    return allResults;
  }
}
