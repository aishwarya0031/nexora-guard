import test from 'node:test';
import assert from 'node:assert/strict';
import pg from '../../apps/gateway/node_modules/pg/lib/index.js';
import Redis from '../../apps/gateway/node_modules/ioredis/built/index.js';
import { RedisPostgresUsageMeter, currentUsagePeriod } from '../../apps/gateway/src/billing.mjs';
import { PostgresTenantStore } from '../../apps/gateway/src/tenancy.mjs';
import { TokenAuthenticator, hashToken } from '../../apps/gateway/src/auth.mjs';
import { PolicyEngine } from '../../apps/gateway/src/policy.mjs';
import { InMemoryAuditStore } from '../../apps/gateway/src/audit.mjs';
import { ApprovalInbox } from '../../apps/gateway/src/approvals.mjs';
import { SessionRecorder } from '../../apps/gateway/src/replay.mjs';
import { SecurityGateway } from '../../apps/gateway/src/gateway.mjs';
import { createFastifyApp } from '../../apps/gateway/src/http/app.mjs';

const ENABLED = process.env.LIVE_INFRA_TEST === '1';
const DB_URL = process.env.TEST_DATABASE_URL || '';
const ADMIN_DB_URL = process.env.TEST_ADMIN_DATABASE_URL || '';
const REDIS_URL = process.env.TEST_REDIS_URL || '';

test('Phase 4 live PG16 + Redis7: usage metering, FORCE RLS isolation, stripe webhook idempotency & nexora_app least privilege', { skip: !ENABLED }, async () => {
  const pool = new pg.Pool({ connectionString: DB_URL });
  const adminPool = new pg.Pool({ connectionString: ADMIN_DB_URL });
  const redis = new Redis(REDIS_URL);
  const tenantStore = new PostgresTenantStore(pool);
  const meter = new RedisPostgresUsageMeter({ redis, pool, planLimits: { free: 2, team: 100 } });
  const suffix = `${Date.now()}-${Math.floor(Math.random() * 10000)}`;
  let tenantA;
  let tenantB;
  try {
    tenantA = await tenantStore.createTenant({ name: `Billing A ${suffix}`, slug: `billing-a-${suffix}` });
    tenantB = await tenantStore.createTenant({ name: `Billing B ${suffix}`, slug: `billing-b-${suffix}` });

    // Record 2 calls for A and 1 call for B
    await meter.recordCall(tenantA.id);
    await meter.recordCall(tenantA.id, { blocked: true });
    await meter.recordCall(tenantB.id);
    // Allow async PG flush to settle
    await new Promise((r) => setTimeout(r, 150));

    const period = currentUsagePeriod();
    const uA = await meter.getUsage(tenantA.id, 'free', period);
    const uB = await meter.getUsage(tenantB.id, 'free', period);
    assert.equal(uA.toolCalls, 2);
    assert.equal(uA.exceeded, true);
    assert.equal(uB.toolCalls, 1);
    assert.equal(uB.exceeded, false);

    // Check Redis key naming
    const redisA = Number(await redis.get(`nexora:usage:${tenantA.id}:${period}`));
    assert.equal(redisA, 2);

    // FORCE RLS check: without app.tenant_id, nexora_app sees 0 rows in tenant_usage_monthly
    const bare = await pool.query('SELECT count(*)::int AS c FROM tenant_usage_monthly');
    assert.equal(bare.rows[0].c, 0);

    // Stripe webhook idempotency under nexora_app
    const evtId = `evt_live_${suffix}`;
    assert.equal(await meter.claimStripeEvent(evtId, 'checkout.session.completed'), true);
    assert.equal(await meter.claimStripeEvent(evtId, 'checkout.session.completed'), false);

    // Billing isolation
    await meter.upsertBilling(tenantA.id, { stripeCustomerId: `cus_${suffix}`, plan: 'team', status: 'active' });
    assert.equal((await meter.getBilling(tenantA.id))?.plan, 'team');
    assert.equal(await meter.getBilling(tenantB.id), null);

    // nexora_app cannot DELETE from stripe_webhook_events or tenant_usage_monthly
    await assert.rejects(
      () => pool.query('DELETE FROM stripe_webhook_events WHERE event_id = $1', [evtId]),
      (err) => err?.code === '42501'
    );
    await assert.rejects(
      () => pool.query('DELETE FROM tenant_usage_monthly WHERE tenant_id = $1', [tenantA.id]),
      (err) => err?.code === '42501'
    );
  } finally {
    await adminPool.query('DELETE FROM stripe_webhook_events WHERE event_id = $1', [`evt_live_${suffix}`]).catch(() => {});
    if (tenantA) {
      await adminPool.query('DELETE FROM tenant_billing WHERE tenant_id = $1', [tenantA.id]).catch(() => {});
      await adminPool.query('DELETE FROM tenant_usage_monthly WHERE tenant_id = $1', [tenantA.id]).catch(() => {});
      await adminPool.query('DELETE FROM tenants WHERE id = $1', [tenantA.id]).catch(() => {});
      await redis.del(`nexora:usage:${tenantA.id}:${currentUsagePeriod()}`).catch(() => {});
    }
    if (tenantB) {
      await adminPool.query('DELETE FROM tenant_billing WHERE tenant_id = $1', [tenantB.id]).catch(() => {});
      await adminPool.query('DELETE FROM tenant_usage_monthly WHERE tenant_id = $1', [tenantB.id]).catch(() => {});
      await adminPool.query('DELETE FROM tenants WHERE id = $1', [tenantB.id]).catch(() => {});
      await redis.del(`nexora:usage:${tenantB.id}:${currentUsagePeriod()}`).catch(() => {});
    }
    await redis.quit().catch(() => {});
    await pool.end().catch(() => {});
    await adminPool.end().catch(() => {});
  }
});

test('Phase 4 live Redis 7: billing @fastify/rate-limit shares counters across two gateway replicas', { skip: !ENABLED }, async () => {
  const redis = new Redis(REDIS_URL);
  const makeReplica = () => {
    const policy = { version: 1, defaultAction: 'deny', rules: [] };
    const policyEngine = new PolicyEngine(policy);
    const auditStore = new InMemoryAuditStore();
    const approvalInbox = new ApprovalInbox({ ttlMs: 60_000 });
    const sessionRecorder = new SessionRecorder();
    const authenticator = new TokenAuthenticator({
      adminCredentials: [{ id: 'admin-a', digest: Buffer.from(hashToken('live-rl-admin-token-12345'), 'hex'), authMethod: 'bearer_hash' }],
      agentCredentials: [],
    });
    const gateway = new SecurityGateway({ policyEngine, auditStore, approvalInbox, sessionRecorder });
    return createFastifyApp({
      config: {
        nodeEnv: 'test',
        isProduction: false,
        allowInsecureDevAuth: false,
        allowedOrigins: [],
        upstreamMode: 'mock',
        billingUsageRateLimitMax: 2,
      },
      policy,
      policyEngine,
      authenticator,
      auditStore,
      approvalInbox,
      sessionRecorder,
      gateway,
      redisClient: redis,
    });
  };
  const r1 = makeReplica();
  const r2 = makeReplica();
  const remoteAddress = '198.51.100.42';
  const auth = { authorization: 'Bearer live-rl-admin-token-12345' };
  try {
    await r1.ready();
    await r2.ready();
    const res1 = await r1.inject({ method: 'GET', url: '/api/billing/usage', headers: auth, remoteAddress });
    const res2 = await r2.inject({ method: 'GET', url: '/api/billing/usage', headers: auth, remoteAddress });
    const res3 = await r1.inject({ method: 'GET', url: '/api/billing/usage', headers: auth, remoteAddress });
    assert.equal(res1.statusCode, 200);
    assert.equal(res2.statusCode, 200);
    assert.equal(res3.statusCode, 429);
    assert.ok(res3.headers['retry-after']);
  } finally {
    await r1.close().catch(() => {});
    await r2.close().catch(() => {});
    const keys = await redis.keys('nexora:rl:http:*').catch(() => []);
    if (keys.length > 0) await redis.del(...keys).catch(() => {});
    await redis.quit().catch(() => {});
  }
});
