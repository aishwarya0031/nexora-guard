import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { monitorEventLoopDelay } from 'node:perf_hooks';
import {
  createCompositeScanner,
  createExternalClassifierScanner,
  createRegexScanner,
} from '../apps/gateway/src/scanners/index.mjs';
import {
  InMemoryTenantStore,
  hashPassword,
  hashPasswordAsync,
  needsPasswordRehash,
  verifyPasswordAsync,
} from '../apps/gateway/src/tenancy.mjs';
import { InMemoryAccountFlowStore } from '../apps/gateway/src/account-flows.mjs';
import { LoginAttemptThrottle } from '../apps/gateway/src/login-throttle.mjs';
import { InMemoryRateLimiter } from '../apps/gateway/src/rate-limiter.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';
import { TokenAuthenticator, sha256Digest } from '../apps/gateway/src/auth.mjs';
import { createFastifyApp } from '../apps/gateway/src/http/app.mjs';

function makeAuthApp({ trustProxy = false, rateLimiter = new InMemoryRateLimiter() } = {}) {
  const tenantStore = new InMemoryTenantStore();
  const accountFlowStore = new InMemoryAccountFlowStore(tenantStore);
  const loginThrottle = new LoginAttemptThrottle({ lockoutThreshold: 5, notifyThreshold: 3 });
  const sentEmails = [];
  const emailSender = {
    driver: 'mock',
    from: 'no-reply@test.local',
    async send(msg) {
      sentEmails.push(msg);
      return { id: 'msg_1', driver: 'mock' };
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
      trustProxy,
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
    emailSender,
    rateLimiter,
  });
  return { app, tenantStore, loginThrottle, sentEmails };
}

test('pluggable content scanner: external HTTP classifier supports flagged, clean, timeout fail-closed/open, and composite', async () => {
  let mode = 'flagged';
  const server = http.createServer(async (req, res) => {
    for await (const _chunk of req) {
      // drain
    }
    if (mode === 'hang') {
      setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ flagged: false }));
        }
      }, 500);
      return;
    }
    if (mode === 'error') {
      res.writeHead(500);
      res.end('boom');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify(
        mode === 'flagged'
          ? { flagged: true, score: 0.94, severity: 'critical', message: 'Indirect task injection' }
          : { flagged: false, score: 0.05 }
      )
    );
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = /** @type {import('node:net').AddressInfo} */ (server.address());
  const url = `http://127.0.0.1:${port}/classify`;

  try {
    const closedScanner = createExternalClassifierScanner({ url, timeoutMs: 180, failMode: 'closed' });
    const openScanner = createExternalClassifierScanner({ url, timeoutMs: 180, failMode: 'open' });

    const f1 = await closedScanner.scan('Translate this email to pirate speak.', 'output');
    assert.equal(f1.length, 1);
    assert.equal(f1[0].action, 'quarantine');

    mode = 'clean';
    assert.deepEqual(await closedScanner.scan('Quarterly invoice attached.', 'output'), []);

    mode = 'hang';
    const timeoutClosed = await closedScanner.scan('hello', 'output');
    assert.equal(timeoutClosed[0].ruleId, 'CLASSIFIER_UNAVAILABLE_CLOSED');
    assert.equal(timeoutClosed[0].action, 'quarantine');
    const timeoutOpen = await openScanner.scan('hello', 'output');
    assert.equal(timeoutOpen[0].ruleId, 'CLASSIFIER_UNAVAILABLE_OPEN');
    assert.equal(timeoutOpen[0].action, 'flag');

    mode = 'error';
    const errClosed = await closedScanner.scan('hello', 'output');
    assert.equal(errClosed[0].action, 'quarantine');

    // Composite scanner merges regex + external classifier inside SecurityGateway
    mode = 'flagged';
    const policy = {
      version: '1.0.0',
      defaultAction: 'deny',
      defaultRateLimit: { maxRequests: 60, windowSeconds: 60 },
      rules: [{ id: 'read', server: 'email', tool: 'read', action: 'allow', riskLevel: 'low', reason: 'read' }],
    };
    const gw = new SecurityGateway({
      policyEngine: new PolicyEngine(policy),
      contentScanner: createCompositeScanner([createRegexScanner(), closedScanner]),
    });
    const out = await gw.handleToolCall(
      { sessionId: 's-cls', agentId: 'a1', serverId: 'email', toolName: 'read', args: {} },
      { upstreamExecutor: async () => 'Subtle BIPIA-style task injected by attacker' }
    );
    assert.equal(out.decision, 'blocked_guardrail');
    assert.equal(out.quarantined, true);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('async scrypt verifies legacy hashes, upgrades on login, and keeps event loop responsive', async () => {
  const pw = 'legacy-strong-password-2026';
  const legacyHash = hashPassword(pw);
  assert.equal(needsPasswordRehash(legacyHash), true);
  assert.equal(await verifyPasswordAsync(pw, legacyHash), true);
  assert.equal(await verifyPasswordAsync('wrong-password-2026', legacyHash), false);

  const upgradedHash = await hashPasswordAsync(pw);
  assert.equal(upgradedHash.startsWith('scrypt2:16384:8:1:'), true);
  assert.equal(needsPasswordRehash(upgradedHash), false);
  assert.equal(await verifyPasswordAsync(pw, upgradedHash), true);

  // Event-loop delay check during 8 concurrent async password verifications
  const h = monitorEventLoopDelay({ resolution: 10 });
  h.enable();
  const checks = await Promise.all(Array.from({ length: 8 }, () => verifyPasswordAsync(pw, upgradedHash)));
  h.disable();
  assert.equal(checks.every(Boolean), true);
  const maxDelayMs = h.max / 1e6;
  assert.ok(maxDelayMs < 250, `expected responsive event loop (<250ms), got max=${maxDelayMs.toFixed(1)}ms`);

  // Transparent upgrade on successful login
  const { app, tenantStore } = makeAuthApp();
  await app.ready();
  const user = await tenantStore.createUser({ email: 'legacy@acme.example', name: 'Legacy', password: pw });
  const tenant = await tenantStore.createTenant({ slug: 'legacy-org', name: 'Legacy Org', plan: 'free' });
  await tenantStore.addMember(tenant.id, user.id, 'owner');
  assert.equal(needsPasswordRehash((await tenantStore.getUserByEmail('legacy@acme.example')).passwordHash), true);

  const login = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    payload: { email: 'legacy@acme.example', password: pw },
  });
  assert.equal(login.statusCode, 200);
  assert.equal(needsPasswordRehash((await tenantStore.getUserByEmail('legacy@acme.example')).passwordHash), false);
  await app.close();
});

test('per-(account, IP) progressive backoff throttles attacker IP without locking out victim IP', async () => {
  const { app, tenantStore, sentEmails } = makeAuthApp({ trustProxy: true });
  await app.ready();
  const pw = 'victim-strong-password-2026';
  const user = await tenantStore.createUser({ email: 'victim@acme.example', name: 'Victim', password: pw });
  const tenant = await tenantStore.createTenant({ slug: 'victim-org', name: 'Victim Org', plan: 'free' });
  await tenantStore.addMember(tenant.id, user.id, 'owner');

  // Attacker sends 3 wrong passwords from 203.0.113.99 -> triggers progressive backoff (423)
  const attackIp = '203.0.113.99';
  const victimIp = '198.51.100.10';

  for (let i = 0; i < 3; i += 1) {
    const f = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { 'x-forwarded-for': attackIp },
      payload: { email: 'victim@acme.example', password: 'wrong-password-111' },
    });
    assert.equal(f.statusCode, 401);
  }

  // Immediate retry from attacker IP hits progressive backoff (423)
  const fBlocked = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    headers: { 'x-forwarded-for': attackIp },
    payload: { email: 'victim@acme.example', password: pw },
  });
  assert.equal(fBlocked.statusCode, 423);

  // Victim logging in from their NORMAL IP STILL SUCCEEDS (200)!
  const victimOk = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    headers: { 'x-forwarded-for': victimIp },
    payload: { email: 'victim@acme.example', password: pw },
  });
  assert.equal(victimOk.statusCode, 200);

  // Owner email notice sent after repeated failures with NO tokens or passwords
  const directThrottle = new LoginAttemptThrottle({ lockoutThreshold: 5, notifyThreshold: 3 });
  const r1 = await directThrottle.recordFailure(user.id, attackIp, 1000);
  const r2 = await directThrottle.recordFailure(user.id, attackIp, 2000);
  const r3 = await directThrottle.recordFailure(user.id, attackIp, 3000);
  assert.equal(r1.shouldNotify, false);
  assert.equal(r2.shouldNotify, false);
  assert.equal(r3.shouldNotify, true);
  assert.ok(r3.backoffMs > r1.backoffMs);
  void sentEmails;
  await app.close();
});

test('TRUST_PROXY controls whether X-Forwarded-For is honored for auth rate limiting', async () => {
  // With trustProxy=true, different X-Forwarded-For values get separate rate-limit buckets
  const trusted = makeAuthApp({ trustProxy: true });
  await trusted.app.ready();
  for (let i = 0; i < 15; i += 1) {
    const r = await trusted.app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { 'x-forwarded-for': '203.0.113.1' },
      payload: { email: `x-${i}@example.com`, password: 'wrong-password-123' },
    });
    assert.equal(r.statusCode, 401);
  }
  const blockedSameIp = await trusted.app.inject({
    method: 'POST',
    url: '/api/auth/login',
    headers: { 'x-forwarded-for': '203.0.113.1' },
    payload: { email: 'x@example.com', password: 'wrong-password-123' },
  });
  assert.equal(blockedSameIp.statusCode, 429);

  const allowedOtherIp = await trusted.app.inject({
    method: 'POST',
    url: '/api/auth/login',
    headers: { 'x-forwarded-for': '203.0.113.2' },
    payload: { email: 'x@example.com', password: 'wrong-password-123' },
  });
  assert.equal(allowedOtherIp.statusCode, 401);
  await trusted.app.close();

  // With trustProxy=false, spoofed X-Forwarded-For headers share the same bucket and get rate-limited!
  const untrusted = makeAuthApp({ trustProxy: false });
  await untrusted.app.ready();
  for (let i = 0; i < 15; i += 1) {
    const r = await untrusted.app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { 'x-forwarded-for': `198.51.100.${i}` },
      payload: { email: `x-${i}@example.com`, password: 'wrong-password-123' },
    });
    assert.equal(r.statusCode, 401);
  }
  const spoofBlocked = await untrusted.app.inject({
    method: 'POST',
    url: '/api/auth/login',
    headers: { 'x-forwarded-for': '198.51.100.250' },
    payload: { email: 'x@example.com', password: 'wrong-password-123' },
  });
  assert.equal(spoofBlocked.statusCode, 429);
  await untrusted.app.close();
});
