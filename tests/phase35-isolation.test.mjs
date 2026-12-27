import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';
import { InMemoryAuditStore } from '../apps/gateway/src/audit.mjs';
import { InMemoryRateLimiter } from '../apps/gateway/src/rate-limiter.mjs';
import { ApprovalInbox } from '../apps/gateway/src/approvals.mjs';
import { SessionRecorder } from '../apps/gateway/src/replay.mjs';
import { InMemoryAgentRegistry } from '../apps/gateway/src/agents.mjs';
import { InMemoryPolicyStore } from '../apps/gateway/src/policy-store.mjs';
import { InMemoryTenantStore } from '../apps/gateway/src/tenancy.mjs';
import { InMemoryAccountFlowStore } from '../apps/gateway/src/account-flows.mjs';
import { createEmailSender } from '../apps/gateway/src/email.mjs';
import { TokenAuthenticator } from '../apps/gateway/src/auth.mjs';
import { loadConfig } from '../apps/gateway/src/config.mjs';
import { createFastifyApp } from '../apps/gateway/src/http/app.mjs';
import { DEFAULT_TENANT_ID } from '../apps/gateway/src/tenant-db.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const basePolicy = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'apps', 'gateway', 'policy.example.json'), 'utf8')
);

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';

function makeApp(overrides = {}) {
  const config = loadConfig({
    NODE_ENV: 'test',
    GATEWAY_ADMIN_TOKENS: JSON.stringify({ admin: 'phase35-admin-secret-token-123456' }),
    GATEWAY_AGENT_TOKENS: '{}',
    ALLOW_SELF_SIGNUP: 'false',
    ...overrides,
  });
  const policyEngine = new PolicyEngine(basePolicy);
  const auditStore = new InMemoryAuditStore();
  const approvalInbox = new ApprovalInbox();
  const sessionRecorder = new SessionRecorder();
  const agentRegistry = new InMemoryAgentRegistry();
  const policyStore = new InMemoryPolicyStore();
  const tenantStore = new InMemoryTenantStore();
  const accountFlowStore = new InMemoryAccountFlowStore(tenantStore);
  const emailSender = createEmailSender({ driver: 'console' });
  const authenticator = new TokenAuthenticator(config);
  const gateway = new SecurityGateway({
    policyEngine,
    rateLimiter: new InMemoryRateLimiter(),
    auditStore,
    approvalInbox,
    sessionRecorder,
  });
  const app = createFastifyApp({
    config,
    policy: basePolicy,
    policyEngine,
    authenticator,
    auditStore,
    approvalInbox,
    sessionRecorder,
    gateway,
    agentRegistry,
    policyStore,
    tenantStore,
    accountFlowStore,
    emailSender,
  });
  return { app, config, policyEngine, auditStore, tenantStore, agentRegistry, gateway };
}

test('PHASE 3.5: ALLOW_SELF_SIGNUP=false is enforced outside production', async () => {
  const { app } = makeApp({ NODE_ENV: 'test', ALLOW_SELF_SIGNUP: 'false' });
  await app.ready();
  try {
    const res = await app.inject({
      method: 'POST',
      url: '/api/auth/register',
      payload: {
        email: 'blocked@example.com',
        name: 'Blocked User',
        password: 'StrongPassword!2026',
        orgName: 'Blocked Org',
        orgSlug: 'blocked-org',
      },
    });
    assert.equal(res.statusCode, 403);
  } finally {
    await app.close();
  }
});

test('PHASE 3.5: new tenants default-deny static allow rules and cannot share dynamic rules', async () => {
  const engine = new PolicyEngine(basePolicy);
  // Default tenant preserves v1.0.0 backward compatibility
  assert.equal(
    engine.evaluate({ tenantId: DEFAULT_TENANT_ID, agentId: 'a1', serverId: 'notes', toolName: 'search' }).action,
    'allow'
  );
  // Non-default tenants do NOT inherit static allow rules -> default deny
  assert.equal(
    engine.evaluate({ tenantId: TENANT_A, agentId: 'a1', serverId: 'notes', toolName: 'search' }).action,
    'deny'
  );
  assert.equal(
    engine.evaluate({ tenantId: TENANT_B, agentId: 'a1', serverId: 'crm', toolName: 'get_customer' }).action,
    'deny'
  );
  // Global safety floor still protects non-default tenants
  assert.equal(
    engine.evaluate({ tenantId: TENANT_A, agentId: 'a1', serverId: 'shell', toolName: 'exec' }).action,
    'deny'
  );
  // Granting Tenant A dynamic allow does NOT authorize Tenant B
  engine.setDynamicRules([
    {
      tenantId: TENANT_A,
      agents: ['alpha-agent'],
      server: 'notes',
      tool: 'search',
      action: 'allow',
      riskLevel: 'low',
      reason: 'Tenant A explicit grant',
    },
  ]);
  assert.equal(
    engine.evaluate({ tenantId: TENANT_A, agentId: 'alpha-agent', serverId: 'notes', toolName: 'search' }).action,
    'allow'
  );
  assert.equal(
    engine.evaluate({ tenantId: TENANT_B, agentId: 'alpha-agent', serverId: 'notes', toolName: 'search' }).action,
    'deny'
  );
});

test('PHASE 3.5: GET /api/metrics is tenant-scoped, excludes gateway-admin, and honors since', async () => {
  const { app, tenantStore, agentRegistry, policyEngine, auditStore } = makeApp();
  await app.ready();
  try {
    const a = await tenantStore.createTenant({ slug: 'alpha-m', name: 'Alpha' });
    const b = await tenantStore.createTenant({ slug: 'beta-m', name: 'Beta' });
    const uA = await tenantStore.createUser({ email: 'a@m.test', name: 'A', password: 'StrongPassword!2026' });
    const uB = await tenantStore.createUser({ email: 'b@m.test', name: 'B', password: 'StrongPassword!2026' });
    await tenantStore.addMember(a.id, uA.id, 'owner');
    await tenantStore.addMember(b.id, uB.id, 'owner');

    policyEngine.setDynamicRules([
      { tenantId: a.id, server: 'notes', tool: 'search', action: 'allow', riskLevel: 'low', reason: 'A allow' },
    ]);
    const agA = await agentRegistry.create({ tenantId: a.id, agentId: 'ag-a', displayName: 'Agent A' });
    const agB = await agentRegistry.create({ tenantId: b.id, agentId: 'ag-b', displayName: 'Agent B' });

    const callA = await app.inject({
      method: 'POST',
      url: '/mcp/call',
      headers: { authorization: `Bearer ${agA.token}` },
      payload: { sessionId: 'm-a-1', serverId: 'notes', toolName: 'search', args: { query: 'ok' } },
    });
    assert.equal(callA.statusCode, 200);

    const callB = await app.inject({
      method: 'POST',
      url: '/mcp/call',
      headers: { authorization: `Bearer ${agB.token}` },
      payload: { sessionId: 'm-b-1', serverId: 'notes', toolName: 'search', args: { query: 'nope' } },
    });
    assert.equal(callB.statusCode, 403);

    // Seed an admin audit entry inside Tenant A — must NOT inflate tool-call totalCalls
    await auditStore.append(
      {
        sessionId: 'admin:a',
        agentId: 'ag-a',
        serverId: 'gateway-admin',
        toolName: 'agents.create',
        argsHash: '0'.repeat(64),
        argsRedacted: {},
        decision: 'agent_registered',
        riskLevel: 'high',
        reason: 'admin',
        latencyMs: 0,
        approvalId: null,
        guardrailFlags: [],
        redactions: { count: 0, categories: {} },
        resultSummary: null,
        metadata: {},
      },
      { tenantId: a.id }
    );

    const loginA = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: 'a@m.test', password: 'StrongPassword!2026' } });
    const loginB = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: 'b@m.test', password: 'StrongPassword!2026' } });
    const cookieA = loginA.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
    const cookieB = loginB.cookies.map((c) => `${c.name}=${c.value}`).join('; ');

    const mA = (await app.inject({ method: 'GET', url: '/api/metrics', headers: { cookie: cookieA } })).json();
    const mB = (await app.inject({ method: 'GET', url: '/api/metrics', headers: { cookie: cookieB } })).json();
    assert.equal(mA.totalCalls, 1);
    assert.equal(mA.allowed, 1);
    assert.equal(mA.denied, 0);
    assert.equal(mB.totalCalls, 1);
    assert.equal(mB.allowed, 0);
    assert.equal(mB.denied, 1);

    // Future `since` returns zero calls
    const future = new Date(Date.now() + 3600_000).toISOString();
    const mFuture = (
      await app.inject({ method: 'GET', url: `/api/metrics?since=${encodeURIComponent(future)}`, headers: { cookie: cookieA } })
    ).json();
    assert.equal(mFuture.totalCalls, 0);

    // Invalid `since` returns 400
    const badSince = await app.inject({ method: 'GET', url: '/api/metrics?since=not-a-date', headers: { cookie: cookieA } });
    assert.equal(badSince.statusCode, 400);
  } finally {
    await app.close();
  }
});

test('PHASE 3.5: cross-tab ng_csrf cookie works while tampered cookie+header still fails 403', async () => {
  const { app, tenantStore } = makeApp();
  await app.ready();
  try {
    const t = await tenantStore.createTenant({ slug: 'csrf-org', name: 'CSRF Org' });
    const u = await tenantStore.createUser({ email: 'c@m.test', name: 'C', password: 'StrongPassword!2026' });
    await tenantStore.addMember(t.id, u.id, 'owner');

    const login = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      payload: { email: 'c@m.test', password: 'StrongPassword!2026' },
    });
    assert.equal(login.statusCode, 200);
    const sessionCookie = login.cookies.find((c) => c.name === 'ng_session');
    const csrfCookie = login.cookies.find((c) => c.name === 'ng_csrf');
    assert.ok(sessionCookie && sessionCookie.httpOnly, 'ng_session must be HttpOnly');
    assert.ok(csrfCookie && !csrfCookie.httpOnly, 'ng_csrf must be readable by same-origin JS');
    assert.equal(csrfCookie.value, login.json().csrfToken);

    // Valid session + valid X-CSRF-Token passes
    const okRes = await app.inject({
      method: 'POST',
      url: '/api/agents',
      headers: {
        cookie: `ng_session=${sessionCookie.value}; ng_csrf=${csrfCookie.value}`,
        'x-csrf-token': csrfCookie.value,
      },
      payload: { agentId: 'csrf-ok', displayName: 'CSRF OK' },
    });
    assert.equal(okRes.statusCode, 201);

    // Even if attacker sets matching ng_csrf cookie AND X-CSRF-Token header, DB hash mismatch rejects 403
    const forgedRes = await app.inject({
      method: 'POST',
      url: '/api/agents',
      headers: {
        cookie: `ng_session=${sessionCookie.value}; ng_csrf=forged_token_value`,
        'x-csrf-token': 'forged_token_value',
      },
      payload: { agentId: 'csrf-forged', displayName: 'CSRF Forged' },
    });
    assert.equal(forgedRes.statusCode, 403);

    // Logout clears both cookies
    const logout = await app.inject({
      method: 'POST',
      url: '/api/auth/logout',
      headers: { cookie: `ng_session=${sessionCookie.value}; ng_csrf=${csrfCookie.value}` },
    });
    const setCookies = /** @type {string[]} */ (
      Array.isArray(logout.headers['set-cookie']) ? logout.headers['set-cookie'] : [String(logout.headers['set-cookie'] || '')]
    );
    assert.ok(setCookies.some((c) => c.startsWith('ng_session=') && c.includes('Max-Age=0')));
    assert.ok(setCookies.some((c) => c.startsWith('ng_csrf=') && c.includes('Max-Age=0')));
  } finally {
    await app.close();
  }
});

test('PHASE 3.5: webhook deliveries endpoint enforces field contract and tenant isolation', async () => {
  const { InMemoryWebhookStore } = await import('../apps/gateway/src/webhooks.mjs');
  const store = new InMemoryWebhookStore();
  await store.createEndpoint(TENANT_A, {
    name: 'A Hook',
    url: 'https://hooks.example.com/a',
    events: ['approval.pending', 'approval.approved', 'approval.rejected'],
  });
  await store.enqueueEvent(TENANT_A, 'approval.pending', { event: 'approval.pending', status: 'pending' });
  await store.enqueueEvent(TENANT_A, 'approval.approved', { event: 'approval.approved', status: 'approved' });
  const listA = await store.listDeliveries(TENANT_A);
  const listB = await store.listDeliveries(TENANT_B);
  assert.equal(listA.length, 2);
  assert.equal(listB.length, 0);
  assert.equal(listA[0].eventType, 'approval.pending');
  assert.equal(listA[1].eventType, 'approval.approved');
  assert.ok(listA[0].createdAt);
});
