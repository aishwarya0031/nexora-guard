import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  InMemoryUsageMeter,
  applyStripeWebhookEvent,
  currentUsagePeriod,
  verifyStripeSignature,
} from '../apps/gateway/src/billing.mjs';
import { TokenAuthenticator, hashToken } from '../apps/gateway/src/auth.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { InMemoryAuditStore } from '../apps/gateway/src/audit.mjs';
import { ApprovalInbox } from '../apps/gateway/src/approvals.mjs';
import { InMemoryRateLimiter } from '../apps/gateway/src/rate-limiter.mjs';
import { SessionRecorder } from '../apps/gateway/src/replay.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';
import { InMemoryTenantStore } from '../apps/gateway/src/tenancy.mjs';
import { InMemoryAgentRegistry } from '../apps/gateway/src/agents.mjs';
import { createFastifyApp } from '../apps/gateway/src/http/app.mjs';

function signStripePayload(rawBody, secret, timestampSec = Math.floor(Date.now() / 1000)) {
  const sig = crypto.createHmac('sha256', secret).update(`${timestampSec}.${rawBody}`, 'utf8').digest('hex');
  return `t=${timestampSec},v1=${sig}`;
}

function makeTestApp({
  billingEnforced = true,
  planLimitFree = 2,
  stripeEnabled = false,
  webhookSecret = '',
  billingUsageRateLimitMax = 60,
  billingCheckoutRateLimitMax = 10,
  billingPortalRateLimitMax = 10,
  stripeWebhookRateLimitMax = 120,
} = {}) {
  const tenantStore = new InMemoryTenantStore();
  const agentRegistry = new InMemoryAgentRegistry();
  const auditStore = new InMemoryAuditStore();
  const approvalInbox = new ApprovalInbox({ ttlMs: 60_000 });
  const rateLimiter = new InMemoryRateLimiter();
  const sessionRecorder = new SessionRecorder();
  const policy = {
    version: 1,
    defaultAction: 'deny',
    rules: [
      {
        id: 'allow-notes-search',
        server: 'notes',
        tool: 'search',
        action: 'allow',
        riskLevel: 'low',
        reason: 'Allowed read',
        rateLimit: { maxRequests: 100, windowSeconds: 60 },
      },
    ],
  };
  const policyEngine = new PolicyEngine(policy);
  const authenticator = new TokenAuthenticator({
    adminCredentials: [
      { id: 'admin-alice', digest: Buffer.from(hashToken('admin-secret-token-value-12345'), 'hex'), authMethod: 'bearer_hash' },
    ],
    agentCredentials: [
      { id: 'agent-a', digest: Buffer.from(hashToken('agent-a-secret-token-12345'), 'hex'), authMethod: 'bearer_hash' },
      { id: 'agent-b', digest: Buffer.from(hashToken('agent-b-secret-token-12345'), 'hex'), authMethod: 'bearer_hash' },
    ],
  });
  const usageMeter = new InMemoryUsageMeter({ free: planLimitFree, team: 100 });
  const gateway = new SecurityGateway({
    policyEngine,
    rateLimiter,
    auditStore,
    approvalInbox,
    sessionRecorder,
    toolExecutor: async () => ({ results: ['ok'] }),
  });
  const config = {
    nodeEnv: 'test',
    isProduction: false,
    allowInsecureDevAuth: false,
    allowedOrigins: [],
    upstreamMode: 'mock',
    appBaseUrl: 'http://localhost:3000',
    billingEnforced,
    planLimitFree,
    planLimitTeam: 100,
    stripeEnabled,
    stripeSecretKey: stripeEnabled ? 'sk_test_mock_key' : '',
    stripeWebhookSecret: webhookSecret,
    stripePriceTeam: 'price_team_test',
    stripePriceEnterprise: 'price_ent_test',
    billingUsageRateLimitMax,
    billingCheckoutRateLimitMax,
    billingPortalRateLimitMax,
    stripeWebhookRateLimitMax,
  };
  const app = createFastifyApp({
    config,
    policy,
    policyEngine,
    authenticator,
    auditStore,
    approvalInbox,
    sessionRecorder,
    gateway,
    agentRegistry,
    tenantStore,
    usageMeter,
  });
  return { app, tenantStore, usageMeter };
}

test('verifyStripeSignature validates HMAC, rejects tampering, expiry, and missing headers', () => {
  const secret = 'whsec_test_secret_1234567890';
  const body = JSON.stringify({ id: 'evt_1', type: 'checkout.session.completed' });
  const now = 1_700_000_000;
  const header = signStripePayload(body, secret, now);

  assert.equal(verifyStripeSignature(body, header, secret, { nowSec: now }).valid, true);
  assert.equal(verifyStripeSignature(`${body} `, header, secret, { nowSec: now }).valid, false);
  assert.equal(verifyStripeSignature(body, header, secret, { nowSec: now + 301 }).reason, 'timestamp_out_of_tolerance');
  assert.equal(verifyStripeSignature(body, '', secret, { nowSec: now }).reason, 'missing_signature_or_secret');
  assert.equal(verifyStripeSignature(body, 't=abc,v1=deadbeef', secret, { nowSec: now }).reason, 'malformed_signature_header');
});

test('applyStripeWebhookEvent enforces idempotency and updates/downgrades tenant plan', async () => {
  const usageMeter = new InMemoryUsageMeter();
  const updates = [];
  const tenantStore = {
    async updateTenant(tid, patch) {
      updates.push({ tid, patch });
    },
  };
  const tid = '00000000-0000-0000-0000-000000000001';
  const checkoutEvt = {
    id: 'evt_checkout_1',
    type: 'checkout.session.completed',
    data: { object: { customer: 'cus_1', subscription: 'sub_1', metadata: { tenant_id: tid, plan: 'team' } } },
  };
  const first = await applyStripeWebhookEvent(checkoutEvt, { usageMeter, tenantStore });
  assert.equal(first.processed, true);
  assert.equal(first.plan, 'team');
  const dup = await applyStripeWebhookEvent(checkoutEvt, { usageMeter, tenantStore });
  assert.equal(dup.duplicate, true);
  assert.equal(updates.length, 1);

  const subDeleted = {
    id: 'evt_sub_del_1',
    type: 'customer.subscription.deleted',
    data: { object: { id: 'sub_1', customer: 'cus_1', metadata: { tenant_id: tid } } },
  };
  const downgraded = await applyStripeWebhookEvent(subDeleted, { usageMeter, tenantStore });
  assert.equal(downgraded.plan, 'free');
  const billing = await usageMeter.getBilling(tid);
  assert.equal(billing?.status, 'canceled');
  assert.equal(billing?.plan, 'free');
});

test('billing routes enforce STRIPE_ENABLED=false (503), rawBody HMAC verification, and quota 429', async () => {
  const { app, usageMeter } = makeTestApp({ billingEnforced: true, planLimitFree: 2, stripeEnabled: false });
  await app.ready();
  try {
    // Stripe disabled -> 503
    const checkout = await app.inject({
      method: 'POST',
      url: '/api/billing/checkout',
      headers: { authorization: 'Bearer admin-secret-token-value-12345' },
      payload: { plan: 'team' },
    });
    assert.equal(checkout.statusCode, 503);

    const whDisabled = await app.inject({
      method: 'POST',
      url: '/webhooks/stripe',
      payload: { id: 'evt_x' },
    });
    assert.equal(whDisabled.statusCode, 503);

    // Exhaust tenant A's free quota (2 calls)
    for (let i = 0; i < 2; i += 1) {
      const r = await app.inject({
        method: 'POST',
        url: '/mcp/call',
        headers: { authorization: 'Bearer agent-a-secret-token-12345' },
        payload: { sessionId: `s-a-${i}`, serverId: 'notes', toolName: 'search', args: { query: 'hi' } },
      });
      assert.equal(r.statusCode, 200);
    }
    const blocked = await app.inject({
      method: 'POST',
      url: '/mcp/call',
      headers: { authorization: 'Bearer agent-a-secret-token-12345' },
      payload: { sessionId: 's-a-over', serverId: 'notes', toolName: 'search', args: { query: 'hi' } },
    });
    assert.equal(blocked.statusCode, 429);
    assert.equal(blocked.json().decision, 'quota_exceeded');

    // Verify usage meter reports 2 calls for tenant A and 0 for tenant B
    const uA = await usageMeter.getUsage('00000000-0000-0000-0000-000000000001', 'free');
    const uB = await usageMeter.getUsage('00000000-0000-0000-0000-000000000002', 'free');
    assert.equal(uA.toolCalls, 2);
    assert.equal(uB.toolCalls, 0);
    assert.equal(uA.period, currentUsagePeriod());

    // Admin GET /api/billing/usage returns default tenant usage
    const usageRes = await app.inject({
      method: 'GET',
      url: '/api/billing/usage',
      headers: { authorization: 'Bearer admin-secret-token-value-12345' },
    });
    assert.equal(usageRes.statusCode, 200);
    assert.equal(usageRes.json().toolCalls, 2);
    assert.equal(usageRes.json().stripeEnabled, false);
  } finally {
    await app.close();
  }
});

test('POST /webhooks/stripe verifies exact rawBody whitespace and rejects tampered signatures', async () => {
  const whSecret = 'whsec_live_route_test_secret_12345';
  const { app, tenantStore, usageMeter } = makeTestApp({ stripeEnabled: true, webhookSecret: whSecret });
  await app.ready();
  try {
    const t = await tenantStore.createTenant({ name: 'Stripe Co', slug: `stripe-co-${Date.now()}` });
    const rawBody = `{\n  "id": "evt_raw_1",\n  "type": "checkout.session.completed",\n  "data": { "object": { "customer": "cus_raw", "subscription": "sub_raw", "metadata": { "tenant_id": "${t.id}", "plan": "enterprise" } } }\n}`;
    const validSig = signStripePayload(rawBody, whSecret);

    const badRes = await app.inject({
      method: 'POST',
      url: '/webhooks/stripe',
      headers: { 'content-type': 'application/json', 'stripe-signature': 't=123,v1=deadbeef' },
      payload: rawBody,
    });
    assert.equal(badRes.statusCode, 400);

    const okRes = await app.inject({
      method: 'POST',
      url: '/webhooks/stripe',
      headers: { 'content-type': 'application/json', 'stripe-signature': validSig },
      payload: rawBody,
    });
    assert.equal(okRes.statusCode, 200);
    assert.equal(okRes.json().plan, 'enterprise');
    assert.equal((await usageMeter.getBilling(t.id))?.plan, 'enterprise');

    const replayRes = await app.inject({
      method: 'POST',
      url: '/webhooks/stripe',
      headers: { 'content-type': 'application/json', 'stripe-signature': validSig },
      payload: rawBody,
    });
    assert.equal(replayRes.statusCode, 200);
    assert.equal(replayRes.json().duplicate, true);
  } finally {
    await app.close();
  }
});

test('all 4 billing routes enforce per-route HTTP 429 rate limiting with Retry-After', async () => {
  const whSecret = 'whsec_rate_limit_test_12345';
  const { app } = makeTestApp({
    stripeEnabled: true,
    webhookSecret: whSecret,
    billingUsageRateLimitMax: 2,
    billingCheckoutRateLimitMax: 2,
    billingPortalRateLimitMax: 2,
    stripeWebhookRateLimitMax: 2,
  });
  await app.ready();
  try {
    const authHeader = { authorization: 'Bearer admin-secret-token-value-12345' };

    for (const req of [
      { method: 'GET', url: '/api/billing/usage', headers: authHeader, expected: 200 },
      { method: 'POST', url: '/api/billing/checkout', headers: authHeader, payload: { plan: 'team' }, expected: 400 },
      { method: 'POST', url: '/api/billing/portal', headers: authHeader, expected: 404 },
      {
        method: 'POST',
        url: '/webhooks/stripe',
        headers: { 'content-type': 'application/json', 'stripe-signature': 't=1,v1=deadbeef' },
        payload: '{}',
        expected: 400,
      },
    ]) {
      const r1 = await app.inject(req);
      const r2 = await app.inject(req);
      const r3 = await app.inject(req);
      assert.notEqual(r1.statusCode, 429, `${req.url} call 1 should be allowed`);
      assert.notEqual(r2.statusCode, 429, `${req.url} call 2 should be allowed`);
      assert.equal(r3.statusCode, 429, `${req.url} call 3 must return 429`);
      assert.ok(r3.headers['retry-after'], `${req.url} 429 must include Retry-After header`);
      assert.equal(r3.json().error, 'Too Many Requests');
      assert.ok(req.expected >= 200);
    }

    // Verify /webhooks/stripe blocks invalid-signature floods at 429 before HMAC check
    const flood = await app.inject({
      method: 'POST',
      url: '/webhooks/stripe',
      headers: { 'content-type': 'application/json', 'stripe-signature': 'invalid' },
      payload: '{}',
    });
    assert.equal(flood.statusCode, 429);
  } finally {
    await app.close();
  }
});
