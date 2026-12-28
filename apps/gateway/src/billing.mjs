import crypto from 'node:crypto';
import { DEFAULT_TENANT_ID, assertValidTenantId, withTenant } from './tenant-db.mjs';

const PERIOD_RE = /^\d{4}-(0[1-9]|1[0-2])$/;

/** @param {number} [nowMs] */
export function currentUsagePeriod(nowMs = Date.now()) {
  const d = new Date(nowMs);
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
}

/**
 * Resolves monthly tool-call limit for a plan (`null` means unlimited).
 * @param {string} plan
 * @param {{ free?: number; team?: number }} [overrides]
 */
export function getPlanToolCallLimit(plan, overrides = {}) {
  const p = String(plan || 'free').toLowerCase();
  if (p === 'enterprise') return null;
  if (p === 'team') {
    const v = Number(overrides.team ?? 250_000);
    return Number.isFinite(v) && v > 0 ? Math.floor(v) : 250_000;
  }
  const v = Number(overrides.free ?? 10_000);
  return Number.isFinite(v) && v > 0 ? Math.floor(v) : 10_000;
}

/**
 * Pure HMAC-SHA256 verification of Stripe's `Stripe-Signature` header (`t=...,v1=...`).
 * Enforces timestamp replay tolerance and constant-time comparison.
 *
 * @param {string} rawBody
 * @param {string | undefined} signatureHeader
 * @param {string} webhookSecret
 * @param {{ nowSec?: number; toleranceSec?: number }} [opts]
 */
export function verifyStripeSignature(rawBody, signatureHeader, webhookSecret, opts = {}) {
  if (!webhookSecret || typeof signatureHeader !== 'string' || !signatureHeader.trim()) {
    return { valid: false, reason: 'missing_signature_or_secret' };
  }
  const toleranceSec = opts.toleranceSec ?? 300;
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);

  let timestamp = NaN;
  /** @type {string[]} */
  const v1Sigs = [];
  for (const part of signatureHeader.split(',')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k === 't') timestamp = Number(v);
    if (k === 'v1' && v) v1Sigs.push(v);
  }
  if (!Number.isFinite(timestamp) || v1Sigs.length === 0) {
    return { valid: false, reason: 'malformed_signature_header' };
  }
  if (Math.abs(nowSec - timestamp) > toleranceSec) {
    return { valid: false, reason: 'timestamp_out_of_tolerance' };
  }
  const expectedHex = crypto
    .createHmac('sha256', webhookSecret)
    .update(`${timestamp}.${rawBody}`, 'utf8')
    .digest('hex');
  const expected = Buffer.from(expectedHex, 'hex');
  for (const candidateHex of v1Sigs) {
    if (!/^[a-f0-9]+$/i.test(candidateHex)) continue;
    const candidate = Buffer.from(candidateHex, 'hex');
    if (candidate.length === expected.length && crypto.timingSafeEqual(expected, candidate)) {
      return { valid: true, timestamp };
    }
  }
  return { valid: false, reason: 'signature_mismatch' };
}

/**
 * In-memory usage meter + idempotent Stripe event store (for unit tests & non-persistent dev mode).
 */
export class InMemoryUsageMeter {
  /** @param {{ free?: number; team?: number }} [planLimits] */
  constructor(planLimits = {}) {
    this.planLimits = planLimits;
    /** @type {Map<string, { toolCalls: number; blockedCalls: number }>} */
    this.usage = new Map();
    /** @type {Set<string>} */
    this.processedEvents = new Set();
    /** @type {Map<string, { stripeCustomerId: string | null; stripeSubscriptionId: string | null; plan: string; status: string }>} */
    this.billing = new Map();
  }

  /**
   * @param {string} tenantId
   * @param {{ period?: string; blocked?: boolean }} [opts]
   */
  async recordCall(tenantId, opts = {}) {
    const tid = tenantId || DEFAULT_TENANT_ID;
    const period = opts.period && PERIOD_RE.test(opts.period) ? opts.period : currentUsagePeriod();
    const key = `${tid}:${period}`;
    const cur = this.usage.get(key) || { toolCalls: 0, blockedCalls: 0 };
    cur.toolCalls += 1;
    if (opts.blocked) cur.blockedCalls += 1;
    this.usage.set(key, cur);
    return { tenantId: tid, period, ...cur };
  }

  /**
   * @param {string} tenantId
   * @param {string} [plan]
   * @param {string} [period]
   */
  async getUsage(tenantId, plan = 'free', period = currentUsagePeriod()) {
    const tid = tenantId || DEFAULT_TENANT_ID;
    const cur = this.usage.get(`${tid}:${period}`) || { toolCalls: 0, blockedCalls: 0 };
    const limit = getPlanToolCallLimit(plan, this.planLimits);
    return {
      tenantId: tid,
      period,
      plan,
      toolCalls: cur.toolCalls,
      blockedCalls: cur.blockedCalls,
      limit,
      exceeded: limit !== null && cur.toolCalls >= limit,
    };
  }

  /**
   * @param {string} tenantId
   * @param {string} [plan]
   */
  async checkQuota(tenantId, plan = 'free') {
    const u = await this.getUsage(tenantId, plan);
    return { allowed: !u.exceeded, ...u };
  }

  /**
   * @param {string} eventId
   * @param {string} eventType
   */
  async claimStripeEvent(eventId, eventType) {
    void eventType;
    if (this.processedEvents.has(eventId)) return false;
    this.processedEvents.add(eventId);
    return true;
  }

  /**
   * @param {string} tenantId
   * @param {{ stripeCustomerId?: string | null; stripeSubscriptionId?: string | null; plan: string; status: string }} patch
   */
  async upsertBilling(tenantId, patch) {
    const tid = tenantId || DEFAULT_TENANT_ID;
    this.billing.set(tid, {
      stripeCustomerId: patch.stripeCustomerId ?? null,
      stripeSubscriptionId: patch.stripeSubscriptionId ?? null,
      plan: patch.plan,
      status: patch.status,
    });
  }

  /** @param {string} tenantId */
  async getBilling(tenantId) {
    return this.billing.get(tenantId || DEFAULT_TENANT_ID) || null;
  }
}

/**
 * Redis-backed monthly usage counter flushed periodically to PostgreSQL `tenant_usage_monthly`.
 * Stores NO card data. Works cleanly under least-privilege `nexora_app` role with FORCE RLS.
 */
export class RedisPostgresUsageMeter {
  /**
   * @param {{
   *   redis?: any;
   *   pool: any;
   *   planLimits?: { free?: number; team?: number };
   * }} deps
   */
  constructor({ redis = null, pool, planLimits = {} }) {
    this.redis = redis;
    this.pool = pool;
    this.planLimits = planLimits;
  }

  /** @param {string} tenantId @param {string} period */
  _redisKey(tenantId, period) {
    return `nexora:usage:${tenantId}:${period}`;
  }

  /**
   * @param {string} tenantId
   * @param {{ period?: string; blocked?: boolean }} [opts]
   */
  async recordCall(tenantId, opts = {}) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const period = opts.period && PERIOD_RE.test(opts.period) ? opts.period : currentUsagePeriod();
    const blockedDelta = opts.blocked ? 1 : 0;

    if (this.redis) {
      const key = this._redisKey(tid, period);
      const count = await this.redis.incr(key);
      if (count === 1) {
        // Keep monthly counter ~45 days
        await this.redis.expire(key, 45 * 24 * 60 * 60);
      }
      // Also persist asynchronously to Postgres (authoritative across Redis restarts)
      this._upsertPostgres(tid, period, 1, blockedDelta).catch(() => {});
      return { tenantId: tid, period, toolCalls: Number(count), blockedCalls: blockedDelta };
    }
    return this._upsertPostgres(tid, period, 1, blockedDelta);
  }

  /** @param {string} tenantId @param {string} period @param {number} calls @param {number} blocked */
  async _upsertPostgres(tenantId, period, calls, blocked) {
    return withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query(
        `INSERT INTO tenant_usage_monthly (tenant_id, period, tool_calls, blocked_calls, updated_at)
         VALUES ($1, $2, $3, $4, NOW())
         ON CONFLICT (tenant_id, period) DO UPDATE
         SET tool_calls = tenant_usage_monthly.tool_calls + EXCLUDED.tool_calls,
             blocked_calls = tenant_usage_monthly.blocked_calls + EXCLUDED.blocked_calls,
             updated_at = NOW()
         RETURNING tool_calls, blocked_calls`,
        [tenantId, period, calls, blocked]
      );
      const r = res.rows[0] || {};
      return {
        tenantId,
        period,
        toolCalls: Number(r.tool_calls || 0),
        blockedCalls: Number(r.blocked_calls || 0),
      };
    });
  }

  /**
   * @param {string} tenantId
   * @param {string} [plan]
   * @param {string} [period]
   */
  async getUsage(tenantId, plan = 'free', period = currentUsagePeriod()) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const pgRow = await withTenant(this.pool, tid, async (client) => {
      const res = await client.query(
        'SELECT tool_calls, blocked_calls FROM tenant_usage_monthly WHERE period = $1 LIMIT 1',
        [period]
      );
      return res.rows[0] || null;
    });
    let toolCalls = Number(pgRow?.tool_calls || 0);
    const blockedCalls = Number(pgRow?.blocked_calls || 0);
    if (this.redis) {
      const redisVal = Number(await this.redis.get(this._redisKey(tid, period))) || 0;
      if (redisVal > toolCalls) toolCalls = redisVal;
    }
    const limit = getPlanToolCallLimit(plan, this.planLimits);
    return {
      tenantId: tid,
      period,
      plan,
      toolCalls,
      blockedCalls,
      limit,
      exceeded: limit !== null && toolCalls >= limit,
    };
  }

  /** @param {string} tenantId @param {string} [plan] */
  async checkQuota(tenantId, plan = 'free') {
    const u = await this.getUsage(tenantId, plan);
    return { allowed: !u.exceeded, ...u };
  }

  /** @param {string} eventId @param {string} eventType */
  async claimStripeEvent(eventId, eventType) {
    const res = await this.pool.query(
      `INSERT INTO stripe_webhook_events (event_id, event_type)
       VALUES ($1, $2)
       ON CONFLICT (event_id) DO NOTHING
       RETURNING event_id`,
      [String(eventId), String(eventType)]
    );
    return res.rows.length > 0;
  }

  /**
   * @param {string} tenantId
   * @param {{ stripeCustomerId?: string | null; stripeSubscriptionId?: string | null; plan: string; status: string }} patch
   */
  async upsertBilling(tenantId, patch) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    await withTenant(this.pool, tid, async (client) => {
      await client.query(
        `INSERT INTO tenant_billing (tenant_id, stripe_customer_id, stripe_subscription_id, plan, status, updated_at)
         VALUES ($1, $2, $3, $4, $5, NOW())
         ON CONFLICT (tenant_id) DO UPDATE
         SET stripe_customer_id = COALESCE(EXCLUDED.stripe_customer_id, tenant_billing.stripe_customer_id),
             stripe_subscription_id = COALESCE(EXCLUDED.stripe_subscription_id, tenant_billing.stripe_subscription_id),
             plan = EXCLUDED.plan,
             status = EXCLUDED.status,
             updated_at = NOW()`,
        [tid, patch.stripeCustomerId ?? null, patch.stripeSubscriptionId ?? null, patch.plan, patch.status]
      );
    });
  }

  /** @param {string} tenantId */
  async getBilling(tenantId) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    return withTenant(this.pool, tid, async (client) => {
      const res = await client.query(
        'SELECT stripe_customer_id, stripe_subscription_id, plan, status, current_period_end FROM tenant_billing LIMIT 1'
      );
      if (res.rows.length === 0) return null;
      const r = res.rows[0];
      return {
        stripeCustomerId: r.stripe_customer_id ? String(r.stripe_customer_id) : null,
        stripeSubscriptionId: r.stripe_subscription_id ? String(r.stripe_subscription_id) : null,
        plan: String(r.plan),
        status: String(r.status),
      };
    });
  }
}

/**
 * Lightweight Stripe REST client (Checkout + Customer Portal) — env-flagged, zero SDK bloat.
 * Never handles card data. NOT verified in live Stripe mode.
 */
export class StripeBillingClient {
  /**
   * @param {{
   *   enabled: boolean;
   *   secretKey?: string;
   *   webhookSecret?: string;
   *   prices?: { team?: string; enterprise?: string };
   *   fetchFn?: typeof fetch;
   * }} opts
   */
  constructor(opts) {
    this.enabled = Boolean(opts.enabled && opts.secretKey);
    this.secretKey = opts.secretKey || '';
    this.webhookSecret = opts.webhookSecret || '';
    this.prices = opts.prices || {};
    this.fetchFn = opts.fetchFn || globalThis.fetch;
  }

  /**
   * @param {{ tenantId: string; plan: 'team' | 'enterprise'; successUrl: string; cancelUrl: string; customerEmail?: string }} input
   */
  async createCheckoutSession(input) {
    if (!this.enabled) throw new Error('Stripe billing is disabled (set STRIPE_ENABLED=true)');
    const priceId = this.prices[input.plan];
    if (!priceId) throw new Error(`Stripe price ID not configured for plan '${input.plan}'`);
    const form = new URLSearchParams({
      mode: 'subscription',
      success_url: input.successUrl,
      cancel_url: input.cancelUrl,
      'line_items[0][price]': priceId,
      'line_items[0][quantity]': '1',
      'metadata[tenant_id]': input.tenantId,
      'metadata[plan]': input.plan,
    });
    if (input.customerEmail) form.set('customer_email', input.customerEmail);

    const res = await this.fetchFn('https://api.stripe.com/v1/checkout/sessions', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${this.secretKey}`,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: form.toString(),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(String(data?.error?.message || `Stripe error (${res.status})`));
    return { id: String(data.id), url: String(data.url) };
  }

  /** @param {{ customerId: string; returnUrl: string }} input */
  async createPortalSession(input) {
    if (!this.enabled) throw new Error('Stripe billing is disabled (set STRIPE_ENABLED=true)');
    const form = new URLSearchParams({
      customer: input.customerId,
      return_url: input.returnUrl,
    });
    const res = await this.fetchFn('https://api.stripe.com/v1/billing_portal/sessions', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${this.secretKey}`,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: form.toString(),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(String(data?.error?.message || `Stripe error (${res.status})`));
    return { url: String(data.url) };
  }
}

/**
 * Applies a verified Stripe webhook event idempotently (updates tenant plan & billing status).
 * @param {any} event
 * @param {{ usageMeter: InMemoryUsageMeter | RedisPostgresUsageMeter; tenantStore: any }} deps
 */
export async function applyStripeWebhookEvent(event, { usageMeter, tenantStore }) {
  const eventId = String(event?.id || '').trim();
  const eventType = String(event?.type || '').trim();
  if (!eventId || !eventType) {
    return { processed: false, reason: 'invalid_event' };
  }
  const claimed = await usageMeter.claimStripeEvent(eventId, eventType);
  if (!claimed) {
    return { processed: false, duplicate: true };
  }

  const obj = event?.data?.object || {};
  const tenantId = typeof obj?.metadata?.tenant_id === 'string' ? obj.metadata.tenant_id.trim() : '';

  if (eventType === 'checkout.session.completed' && tenantId) {
    const plan = obj?.metadata?.plan === 'enterprise' ? 'enterprise' : 'team';
    await usageMeter.upsertBilling(tenantId, {
      stripeCustomerId: obj.customer ? String(obj.customer) : null,
      stripeSubscriptionId: obj.subscription ? String(obj.subscription) : null,
      plan,
      status: 'active',
    });
    if (tenantStore && typeof tenantStore.updateTenant === 'function') {
      await tenantStore.updateTenant(tenantId, { plan }).catch(() => {});
    }
    return { processed: true, tenantId, plan };
  }

  if (eventType === 'customer.subscription.deleted' && tenantId) {
    await usageMeter.upsertBilling(tenantId, {
      stripeCustomerId: obj.customer ? String(obj.customer) : null,
      stripeSubscriptionId: obj.id ? String(obj.id) : null,
      plan: 'free',
      status: 'canceled',
    });
    if (tenantStore && typeof tenantStore.updateTenant === 'function') {
      await tenantStore.updateTenant(tenantId, { plan: 'free' }).catch(() => {});
    }
    return { processed: true, tenantId, plan: 'free' };
  }

  return { processed: true, ignored: true, eventType };
}
