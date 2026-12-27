import test from 'node:test';
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { InMemoryTenantStore } from '../apps/gateway/src/tenancy.mjs';
import { InMemoryAccountFlowStore } from '../apps/gateway/src/account-flows.mjs';
import { ATOMIC_INCR_WITH_EXPIRE_LUA, LoginAttemptThrottle } from '../apps/gateway/src/login-throttle.mjs';
import { InMemoryRateLimiter } from '../apps/gateway/src/rate-limiter.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';
import { TokenAuthenticator, sha256Digest } from '../apps/gateway/src/auth.mjs';
import { createFastifyApp } from '../apps/gateway/src/http/app.mjs';

function makeApp({ accountCeiling = 20, captchaVerifier = null } = {}) {
  const tenantStore = new InMemoryTenantStore();
  const accountFlowStore = new InMemoryAccountFlowStore(tenantStore);
  const loginThrottle = new LoginAttemptThrottle({ lockoutThreshold: 5, notifyThreshold: 3, accountCeiling });
  const sentEmails = [];
  const emailSender = {
    driver: 'mock',
    from: 'no-reply@test.local',
    async send(msg) {
      sentEmails.push(msg);
      return { id: `msg_${sentEmails.length}`, driver: 'mock' };
    },
  };
  const policy = {
    version: '1.0.0',
    defaultAction: 'deny',
    defaultRateLimit: { maxRequests: 60, windowSeconds: 60 },
    rules: [],
  };
  const policyEngine = new PolicyEngine(policy);
  const gateway = new SecurityGateway({ policyEngine });
  const app = createFastifyApp({
    config: {
      nodeEnv: 'test',
      isProduction: false,
      allowSelfSignup: true,
      trustProxy: true,
      loginAccountCeiling: accountCeiling,
      sessionTtlMs: 3600_000,
      allowedOrigins: ['http://localhost:3000'],
      upstreamMode: 'mock',
    },
    policy,
    policyEngine,
    authenticator: new TokenAuthenticator({
      adminCredentials: [{ id: 'adm', digest: sha256Digest('adm-token-1234567890'), authMethod: 'bearer_token' }],
      agentCredentials: [{ id: 'agt', digest: sha256Digest('agt-token-1234567890'), authMethod: 'bearer_token' }],
    }),
    auditStore: gateway.auditStore,
    approvalInbox: gateway.approvalInbox,
    sessionRecorder: gateway.sessionRecorder,
    gateway,
    tenantStore,
    accountFlowStore,
    loginThrottle,
    captchaVerifier,
    emailSender,
    rateLimiter: new InMemoryRateLimiter(),
  });
  return { app, tenantStore, accountFlowStore, loginThrottle, sentEmails };
}

function median(values) {
  const s = [...values].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
}

function extractToken(text) {
  const m = String(text).match(/challenge=([A-Za-z0-9_-]+)/);
  return m ? decodeURIComponent(m[1]) : '';
}

test('TASK 0a: login returns identical 401/423 responses and similar median scrypt timing for unknown vs known email', async () => {
  const { app, tenantStore } = makeApp();
  await app.ready();

  const pw = 'strong-real-password-2026';
  const user = await tenantStore.createUser({ email: 'exists@acme.example', name: 'Real', password: pw });
  const tenant = await tenantStore.createTenant({ slug: 'acme-enum', name: 'Acme', plan: 'free' });
  await tenantStore.addMember(tenant.id, user.id, 'owner');

  // Compare 401 status, body, and median scrypt timing across distinct IPs (no backoff noise)
  const knownTimes = [];
  const unknownTimes = [];
  let known401 = null;
  let unknown401 = null;
  for (let i = 0; i < 9; i += 1) {
    const t0 = performance.now();
    known401 = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { 'x-forwarded-for': `203.0.113.${10 + i}` },
      payload: { email: 'exists@acme.example', password: 'wrong-password-123' },
    });
    knownTimes.push(performance.now() - t0);

    const t1 = performance.now();
    unknown401 = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { 'x-forwarded-for': `198.51.100.${10 + i}` },
      payload: { email: 'missing@acme.example', password: 'wrong-password-123' },
    });
    unknownTimes.push(performance.now() - t1);
  }
  assert.equal(known401.statusCode, 401);
  assert.equal(unknown401.statusCode, 401);
  assert.deepEqual(known401.json(), unknown401.json());

  const diffMs = Math.abs(median(knownTimes) - median(unknownTimes));
  assert.ok(diffMs < 60, `Expected median timing diff < 60ms, got ${diffMs.toFixed(1)}ms`);

  // Unknown email ALSO gets identical 423 after repeated failures from same IP (no 423 oracle!)
  for (let i = 0; i < 3; i += 1) {
    await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { 'x-forwarded-for': '192.0.2.50' },
      payload: { email: 'ghost@acme.example', password: 'wrong-password-123' },
    });
    await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { 'x-forwarded-for': '192.0.2.51' },
      payload: { email: 'exists@acme.example', password: 'wrong-password-123' },
    });
  }
  const ghost423 = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    headers: { 'x-forwarded-for': '192.0.2.50' },
    payload: { email: 'ghost@acme.example', password: 'wrong-password-123' },
  });
  const real423 = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    headers: { 'x-forwarded-for': '192.0.2.51' },
    payload: { email: 'exists@acme.example', password: 'wrong-password-123' },
  });
  assert.equal(ghost423.statusCode, 423);
  assert.equal(real423.statusCode, 423);
  assert.deepEqual(ghost423.json(), real423.json());
  await app.close();
});

test('TASK 0b: global per-account ceiling triggers email/CAPTCHA challenge instead of hard lock', async () => {
  const { app, tenantStore, sentEmails } = makeApp({
    accountCeiling: 5,
    captchaVerifier: async (token) => token === 'valid-captcha-ok',
  });
  await app.ready();

  const pw = 'ceiling-strong-password-2026';
  const user = await tenantStore.createUser({ email: 'target@acme.example', name: 'Target', password: pw });
  const tenant = await tenantStore.createTenant({ slug: 'acme-ceil', name: 'Acme Ceil', plan: 'free' });
  await tenantStore.addMember(tenant.id, user.id, 'owner');

  // Distributed spray across 5 distinct IPs hits global ceiling
  for (let i = 0; i < 5; i += 1) {
    const r = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { 'x-forwarded-for': `203.0.113.${20 + i}` },
      payload: { email: 'target@acme.example', password: 'wrong-password-123' },
    });
    assert.equal(r.statusCode, 401);
  }
  await new Promise((r) => setImmediate(r));
  const challengeEmail = sentEmails.find((e) => e.template === 'signin_challenge');
  assert.ok(challengeEmail, 'expected signin_challenge email to be dispatched');
  const challengeToken = extractToken(challengeEmail.text);
  assert.ok(challengeToken.startsWith('ngv_'));

  // Victim from a fresh IP gets 403 challengeRequired (NOT 423 hard lock!)
  const gated = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    headers: { 'x-forwarded-for': '198.51.100.77' },
    payload: { email: 'target@acme.example', password: pw },
  });
  assert.equal(gated.statusCode, 403);
  assert.equal(gated.json().challengeRequired, true);

  // Unknown email ALSO receives identical 403 challengeRequired shape if ceiling crossed
  for (let i = 0; i < 5; i += 1) {
    await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { 'x-forwarded-for': `203.0.113.${40 + i}` },
      payload: { email: 'nobody@acme.example', password: 'wrong-password-123' },
    });
  }
  const unknownGated = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    headers: { 'x-forwarded-for': '198.51.100.78' },
    payload: { email: 'nobody@acme.example', password: 'wrong-password-123' },
  });
  assert.equal(unknownGated.statusCode, 403);
  assert.deepEqual(unknownGated.json(), gated.json());

  // Valid single-use email challengeToken lets victim sign in and clears global ceiling
  const okWithEmail = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    headers: { 'x-forwarded-for': '198.51.100.77' },
    payload: { email: 'target@acme.example', password: pw, challengeToken },
  });
  assert.equal(okWithEmail.statusCode, 200);

  // Trigger ceiling again and verify optional CAPTCHA hook also satisfies challenge
  for (let i = 0; i < 5; i += 1) {
    await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { 'x-forwarded-for': `203.0.113.${60 + i}` },
      payload: { email: 'target@acme.example', password: 'wrong-password-123' },
    });
  }
  const okWithCaptcha = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    headers: { 'x-forwarded-for': '198.51.100.90' },
    payload: { email: 'target@acme.example', password: pw, captchaToken: 'valid-captcha-ok' },
  });
  assert.equal(okWithCaptcha.statusCode, 200);
  await app.close();
});

test('TASK 0c: LoginAttemptThrottle invokes atomic Redis Lua script', async () => {
  const evalCalls = [];
  const mem = new Map();
  const fakeRedis = {
    async eval(script, numKeys, key, ttl) {
      evalCalls.push({ script, numKeys, key, ttl });
      const next = (mem.get(key) || 0) + 1;
      mem.set(key, next);
      return next;
    },
    async get(k) {
      return mem.has(k) ? String(mem.get(k)) : null;
    },
    async set(k, v, ...args) {
      if (args.includes('NX') && mem.has(k)) return null;
      mem.set(k, v);
      return 'OK';
    },
    async del(...keys) {
      for (const k of keys) mem.delete(k);
      return keys.length;
    },
  };
  const throttle = new LoginAttemptThrottle({ redisClient: fakeRedis, accountCeiling: 20 });
  const r = await throttle.recordFailure('alice@example.com', '203.0.113.1');
  assert.equal(r.failures, 1);
  assert.equal(r.globalFailures, 1);
  assert.equal(evalCalls.length, 2);
  assert.equal(evalCalls[0].script, ATOMIC_INCR_WITH_EXPIRE_LUA);
  assert.doesNotMatch(evalCalls[0].key, /alice@example\.com|203\.0\.113\.1/);
});
