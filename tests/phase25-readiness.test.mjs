import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { InMemoryTenantStore } from '../apps/gateway/src/tenancy.mjs';
import { InMemoryAccountFlowStore, validatePasswordPolicy, assertCanInviteRole } from '../apps/gateway/src/account-flows.mjs';
import { createEmailSender } from '../apps/gateway/src/email.mjs';
import { EventStreamBroker, sanitizeStreamEvent } from '../apps/gateway/src/events.mjs';
import { InMemoryAuditStore } from '../apps/gateway/src/audit.mjs';
import { ApprovalInbox } from '../apps/gateway/src/approvals.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';
import { TokenAuthenticator, sha256Digest } from '../apps/gateway/src/auth.mjs';
import { createFastifyApp } from '../apps/gateway/src/http/app.mjs';

function makeApp(opts = {}) {
  const tenantStore = new InMemoryTenantStore();
  const accountFlowStore = new InMemoryAccountFlowStore(tenantStore);
  const sentEmails = [];
  const emailLogs = [];
  const emailSender = createEmailSender({
    driver: 'console',
    logFn: (line) => emailLogs.push(line),
  });
  const origSend = emailSender.send.bind(emailSender);
  emailSender.send = async (msg) => {
    sentEmails.push(msg);
    return origSend(msg);
  };
  const eventBroker = opts.eventBroker || new EventStreamBroker({ maxConnectionsPerTenant: opts.maxSse || 2 });
  const policy = {
    version: '1.0.0',
    defaultAction: 'deny',
    defaultRateLimit: { maxRequests: 60, windowSeconds: 60 },
    rules: [{ id: 'ok', server: 'notes', tool: 'search', action: 'allow', riskLevel: 'low', reason: 'ok' }],
  };
  const policyEngine = new PolicyEngine(policy);
  const auditStore = new InMemoryAuditStore();
  const approvalInbox = new ApprovalInbox();
  const gateway = new SecurityGateway({ policyEngine, auditStore, approvalInbox });
  const app = createFastifyApp({
    config: {
      nodeEnv: 'test',
      isProduction: false,
      allowSelfSignup: true,
      sessionTtlMs: 3600_000,
      allowedOrigins: ['http://localhost:3000'],
      upstreamMode: 'mock',
      appBaseUrl: 'http://localhost:3000',
    },
    policy,
    policyEngine,
    authenticator: new TokenAuthenticator({
      adminCredentials: [{ id: 'owner-tok', digest: sha256Digest('adm-bootstrap-token-123456'), authMethod: 'bearer_token' }],
      agentCredentials: [{ id: 'notes-agent', digest: sha256Digest('agt-test-token-1234567890'), authMethod: 'bearer_token' }],
    }),
    auditStore,
    approvalInbox,
    sessionRecorder: gateway.sessionRecorder,
    gateway,
    tenantStore,
    accountFlowStore,
    emailSender,
    eventBroker,
  });
  return { app, tenantStore, accountFlowStore, sentEmails, emailLogs, eventBroker };
}

function cookieOf(res) {
  const raw = res.headers['set-cookie'];
  const s = Array.isArray(raw) ? raw[0] : String(raw || '');
  return s.split(';')[0];
}

function extractToken(text) {
  const m = String(text).match(/token=([A-Za-z0-9_-]+)/);
  return m ? decodeURIComponent(m[1]) : '';
}

test('password policy rejects weak passwords and allows strong passphrases', () => {
  assert.throws(() => validatePasswordPolicy('short1!'), /12 characters/);
  assert.throws(() => validatePasswordPolicy('password1234'), /common/);
  assert.throws(() => validatePasswordPolicy('onlylowercaseletters'), /2 character classes/);
  assert.doesNotThrow(() => validatePasswordPolicy('very-strong-passphrase-2026'));
});

test('email verification, password reset, lockout, session revocation, and console email redaction', async () => {
  const { app, accountFlowStore, sentEmails, emailLogs } = makeApp();
  await app.ready();

  // Register Alice (owner)
  const reg = await app.inject({
    method: 'POST',
    url: '/api/auth/register',
    payload: {
      email: 'alice@nexora.example',
      name: 'Alice',
      password: 'very-strong-password-123',
      orgName: 'Acme',
      orgSlug: 'acme-p25',
    },
  });
  assert.equal(reg.statusCode, 201);
  const aliceCookie = cookieOf(reg);
  const aliceCsrf = reg.json().csrfToken;
  await new Promise((r) => setImmediate(r));
  assert.equal(sentEmails.length, 1);
  const verifyToken = extractToken(sentEmails[0].text);
  assert.ok(verifyToken.startsWith('ngv_'));
  // Console driver MUST NEVER log raw tokens or URLs
  for (const line of emailLogs) {
    assert.doesNotMatch(line, new RegExp(verifyToken));
    assert.doesNotMatch(line, /verify-email\?token=/);
  }

  // Confirm email succeeds once, reuse fails
  const vOk = await app.inject({ method: 'POST', url: '/api/auth/verify-email/confirm', payload: { token: verifyToken } });
  assert.equal(vOk.statusCode, 200);
  const vReuse = await app.inject({ method: 'POST', url: '/api/auth/verify-email/confirm', payload: { token: verifyToken } });
  assert.equal(vReuse.statusCode, 400);

  // Tampered / wrong-purpose tokens rejected
  const vTampered = await app.inject({ method: 'POST', url: '/api/auth/verify-email/confirm', payload: { token: `${verifyToken}x` } });
  assert.equal(vTampered.statusCode, 400);

  // Expired token rejected directly
  const expired = await accountFlowStore.issueToken({
    purpose: 'email_verify',
    userId: reg.json().user.id,
    email: 'alice@nexora.example',
    ttlMs: -1000,
  });
  const vExp = await app.inject({ method: 'POST', url: '/api/auth/verify-email/confirm', payload: { token: expired.rawToken } });
  assert.equal(vExp.statusCode, 400);

  // Password reset request is non-enumerating
  const unknownReset = await app.inject({ method: 'POST', url: '/api/auth/password-reset/request', payload: { email: 'nobody@example.com' } });
  assert.equal(unknownReset.statusCode, 200);
  assert.equal(sentEmails.length, 1);

  const realReset = await app.inject({ method: 'POST', url: '/api/auth/password-reset/request', payload: { email: 'alice@nexora.example' } });
  assert.equal(realReset.statusCode, 200);
  const resetToken = extractToken(sentEmails[1].text);
  // Wrong purpose rejected
  const wrongPurpose = await app.inject({ method: 'POST', url: '/api/auth/verify-email/confirm', payload: { token: resetToken } });
  assert.equal(wrongPurpose.statusCode, 400);

  // Reset password -> revokes existing session
  const resetDone = await app.inject({
    method: 'POST',
    url: '/api/auth/password-reset/confirm',
    payload: { token: resetToken, newPassword: 'brand-new-strong-password-999' },
  });
  assert.equal(resetDone.statusCode, 200);
  const oldSessionCheck = await app.inject({ method: 'GET', url: '/api/auth/me', headers: { cookie: aliceCookie } });
  assert.equal(oldSessionCheck.statusCode, 401);

  // Account lockout after 5 consecutive failures -> HTTP 423 even with correct password
  for (let i = 0; i < 4; i += 1) {
    const f = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: 'alice@nexora.example', password: 'wrong-password-12345' } });
    assert.equal(f.statusCode, 401);
  }
  const locked = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: 'alice@nexora.example', password: 'wrong-password-12345' } });
  assert.equal(locked.statusCode, 423);
  const lockedCorrectPw = await app.inject({ method: 'POST', url: '/api/auth/login', payload: { email: 'alice@nexora.example', password: 'brand-new-strong-password-999' } });
  assert.equal(lockedCorrectPw.statusCode, 423);

  // Session list & CSRF check using admin role escalation test
  assert.throws(() => assertCanInviteRole('admin', 'owner'), /cannot invite/);
  assert.doesNotThrow(() => assertCanInviteRole('owner', 'admin'));
  void aliceCsrf;
  await app.close();
});

test('invitations enforce role ceiling and ignore body.role override', async () => {
  const { app, sentEmails } = makeApp();
  await app.ready();

  const ownerReg = await app.inject({
    method: 'POST',
    url: '/api/auth/register',
    payload: { email: 'owner@acme.example', name: 'Owner', password: 'owner-strong-password-123', orgName: 'Acme', orgSlug: 'acme-inv' },
  });
  const tenantId = ownerReg.json().activeTenant.id;
  const ownerCookie = cookieOf(ownerReg);
  const ownerCsrf = ownerReg.json().csrfToken;

  // Invite an admin
  const invAdmin = await app.inject({
    method: 'POST',
    url: `/api/tenants/${tenantId}/invitations`,
    headers: { cookie: ownerCookie, 'x-csrf-token': ownerCsrf },
    payload: { email: 'adm@acme.example', role: 'admin' },
  });
  assert.equal(invAdmin.statusCode, 201);
  const admTok = extractToken(sentEmails[sentEmails.length - 1].text);
  const admAcc = await app.inject({
    method: 'POST',
    url: '/api/invitations/accept',
    payload: { token: admTok, password: 'admin-strong-password-123', role: 'owner' }, // try privilege escalation!
  });
  assert.equal(admAcc.statusCode, 200);
  assert.equal(admAcc.json().role, 'admin'); // Fixed server-side!

  // Admin logs in and tries to invite an owner -> 403 ROLE_ESCALATION_BLOCKED
  const admLogin = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    payload: { email: 'adm@acme.example', password: 'admin-strong-password-123' },
  });
  const esc = await app.inject({
    method: 'POST',
    url: `/api/tenants/${tenantId}/invitations`,
    headers: { cookie: cookieOf(admLogin), 'x-csrf-token': admLogin.json().csrfToken },
    payload: { email: 'evil@acme.example', role: 'owner' },
  });
  assert.equal(esc.statusCode, 403);

  // Admin invites viewer; CSRF missing on mutation -> 403
  const noCsrf = await app.inject({
    method: 'POST',
    url: `/api/tenants/${tenantId}/invitations`,
    headers: { cookie: cookieOf(admLogin) },
    payload: { email: 'v@acme.example', role: 'viewer' },
  });
  assert.equal(noCsrf.statusCode, 403);

  // Session listing + revoke
  const sessList = await app.inject({ method: 'GET', url: '/api/auth/sessions', headers: { cookie: ownerCookie } });
  assert.equal(sessList.statusCode, 200);
  assert.equal(sessList.json().sessions.length, 1);
  const revokeAll = await app.inject({
    method: 'POST',
    url: '/api/auth/sessions/revoke-all',
    headers: { cookie: ownerCookie, 'x-csrf-token': ownerCsrf },
  });
  assert.equal(revokeAll.statusCode, 200);
  assert.equal(revokeAll.json().revokedCount, 1);
  await app.close();
});

test('SSE broker isolates tenants, strips raw args, replays Last-Event-ID, and enforces per-tenant cap', async () => {
  const broker = new EventStreamBroker({ maxConnectionsPerTenant: 2 });
  const tA = '00000000-0000-0000-0000-000000000001';
  const tB = '11111111-1111-4111-8111-111111111111';
  const receivedA = [];
  const sub1 = broker.subscribe(tA, (e) => receivedA.push(e));
  const sub2 = broker.subscribe(tA, () => {});
  assert.equal(sub1.ok, true);
  assert.equal(sub2.ok, true);
  // Third connection hits cap
  assert.equal(broker.subscribe(tA, () => {}).ok, false);

  const e1 = await broker.publish(tA, { type: 'tool_call.decision', decision: 'allowed', args: { secret: 'nope' } });
  await broker.publish(tB, { type: 'tool_call.decision', decision: 'denied', agentId: 'b-agent' });
  const e2 = await broker.publish(tA, { type: 'approval.created', approvalId: 'apr_99' });

  assert.equal(receivedA.length, 2);
  assert.equal('args' in receivedA[0], false);
  assert.equal(receivedA.every((e) => e.tenantId === tA), true);

  sub1.unsubscribe();
  const replayed = [];
  const sub3 = broker.subscribe(tA, (e) => replayed.push(e), { lastEventId: e1.id });
  assert.equal(sub3.ok, true);
  assert.equal(sub3.replay.length, 1);
  assert.equal(sub3.replay[0].id, e2.id);
  sub2.unsubscribe();
  sub3.unsubscribe();

  const sanitized = sanitizeStreamEvent(tA, { type: 'x', args: { pw: 'secret' }, authorization: 'Bearer x', decision: 'allowed' });
  assert.equal('args' in sanitized, false);
  assert.equal('authorization' in sanitized, false);
});

test('CORS credentials for localhost:3000 and OpenAPI 3.1 spec at /openapi.json', async () => {
  const { app } = makeApp();
  await app.ready();

  const pre = await app.inject({
    method: 'OPTIONS',
    url: '/api/auth/login',
    headers: {
      origin: 'http://localhost:3000',
      'access-control-request-method': 'POST',
      'access-control-request-headers': 'Content-Type,X-CSRF-Token',
    },
  });
  assert.equal(pre.headers['access-control-allow-origin'], 'http://localhost:3000');
  assert.equal(pre.headers['access-control-allow-credentials'], 'true');

  const specRes = await app.inject({ method: 'GET', url: '/openapi.json' });
  assert.equal(specRes.statusCode, 200);
  const spec = specRes.json();
  assert.equal(spec.openapi, '3.1.0');
  assert.ok(spec.components.schemas.ToolCallRequest);
  assert.ok(spec.paths['/v1/events']);
  assert.ok(spec.paths['/api/auth/verify-email/confirm']);
  assert.ok(spec.paths['/api/invitations/accept']);

  // Unauthenticated SSE returns 401
  const sseUnauth = await app.inject({ method: 'GET', url: '/v1/events' });
  assert.equal(sseUnauth.statusCode, 401);

  await app.close();
  void http;
});
