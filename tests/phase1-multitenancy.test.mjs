import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPolicyFromFile } from '../apps/gateway/src/config.mjs';
import { createAuthenticatorFromMaps } from '../apps/gateway/src/auth.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { InMemoryAuditStore } from '../apps/gateway/src/audit.mjs';
import { ApprovalInbox } from '../apps/gateway/src/approvals.mjs';
import { SessionRecorder } from '../apps/gateway/src/replay.mjs';
import { InMemoryAgentRegistry } from '../apps/gateway/src/agents.mjs';
import { InMemoryPolicyStore } from '../apps/gateway/src/policy-store.mjs';
import { InMemoryTenantStore } from '../apps/gateway/src/tenancy.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';
import { createFastifyApp } from '../apps/gateway/src/http/app.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const basePolicy = loadPolicyFromFile(path.resolve(__dirname, '../apps/gateway/policy.example.json'));

function buildHarness() {
  const policyEngine = new PolicyEngine(basePolicy);
  const auditStore = new InMemoryAuditStore();
  const approvalInbox = new ApprovalInbox();
  const sessionRecorder = new SessionRecorder();
  const agentRegistry = new InMemoryAgentRegistry();
  const policyStore = new InMemoryPolicyStore();
  const tenantStore = new InMemoryTenantStore();
  const authenticator = createAuthenticatorFromMaps({
    agents: { 'env-agent': 'env-agent-token-phase1-12345' },
    admins: { root: 'breakglass-admin-token-12345' },
  });
  const gateway = new SecurityGateway({
    policyEngine,
    auditStore,
    approvalInbox,
    sessionRecorder,
    defaultUpstreamExecutor: async (req) => ({ ok: true, server: req.serverId, tool: req.toolName }),
  });
  const app = createFastifyApp({
    config: {
      nodeEnv: 'test',
      isProduction: false,
      allowInsecureDevAuth: false,
      allowSelfSignup: true,
      sessionTtlMs: 3_600_000,
      allowedOrigins: ['https://app.example.com'],
      upstreamMode: 'mock',
      approvalTtlMs: 300_000,
      mcpRequestTimeoutMs: 5_000,
      mcpMaxResponseBytes: 262_144,
      mcpMaxToolsPerServer: 200,
      metricsToken: 'metrics-p1-secret-12345',
    },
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
  });
  return { app, tenantStore, approvalInbox, agentRegistry };
}

function cookieFrom(res) {
  const raw = res.headers['set-cookie'];
  const first = Array.isArray(raw) ? raw[0] : String(raw || '');
  return first.split(';')[0];
}

test('PHASE 1: register, login, cookie security flags, CSRF enforcement, and logout', async () => {
  const { app } = buildHarness();

  const reg = await app.inject({
    method: 'POST',
    url: '/api/auth/register',
    payload: {
      email: 'alice@acme.example',
      name: 'Alice Owner',
      password: 'very-strong-password-123',
      orgName: 'Acme Corp',
      orgSlug: 'acme-corp',
    },
  });
  assert.equal(reg.statusCode, 201);
  const setCookie = String(reg.headers['set-cookie'] || '');
  assert.match(setCookie, /ng_session=/);
  assert.match(setCookie, /HttpOnly/i);
  assert.match(setCookie, /SameSite=Lax/i);

  const regBody = reg.json();
  const cookie = cookieFrom(reg);
  const csrf = regBody.csrfToken;
  const tenantId = regBody.activeTenant.id;
  assert.ok(csrf && tenantId);

  // GET /api/auth/me works with cookie (no CSRF needed on GET)
  const me = await app.inject({ method: 'GET', url: '/api/auth/me', headers: { cookie } });
  assert.equal(me.statusCode, 200);
  assert.equal(me.json().user.email, 'alice@acme.example');
  assert.equal(me.json().activeTenant.id, tenantId);

  // Mutation WITHOUT CSRF token rejected with 403
  const noCsrf = await app.inject({
    method: 'POST',
    url: `/api/tenants/${tenantId}/workspaces`,
    headers: { cookie },
    payload: { slug: 'prod', name: 'Production' },
  });
  assert.equal(noCsrf.statusCode, 403);

  // Mutation WITH WRONG CSRF token rejected with 403
  const badCsrf = await app.inject({
    method: 'POST',
    url: `/api/tenants/${tenantId}/workspaces`,
    headers: { cookie, 'x-csrf-token': 'forged-csrf-token' },
    payload: { slug: 'prod', name: 'Production' },
  });
  assert.equal(badCsrf.statusCode, 403);

  // Mutation WITH valid CSRF token succeeds
  const okWs = await app.inject({
    method: 'POST',
    url: `/api/tenants/${tenantId}/workspaces`,
    headers: { cookie, 'x-csrf-token': csrf },
    payload: { slug: 'prod', name: 'Production' },
  });
  assert.equal(okWs.statusCode, 201);

  // Logout revokes session
  const logout = await app.inject({ method: 'POST', url: '/api/auth/logout', headers: { cookie } });
  assert.equal(logout.statusCode, 200);
  const afterLogout = await app.inject({ method: 'GET', url: '/api/auth/me', headers: { cookie } });
  assert.equal(afterLogout.statusCode, 401);

  // Login works with scrypt password verification & rejects wrong password
  const badLogin = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    payload: { email: 'alice@acme.example', password: 'wrong-password-123' },
  });
  assert.equal(badLogin.statusCode, 401);

  const okLogin = await app.inject({
    method: 'POST',
    url: '/api/auth/login',
    payload: { email: 'alice@acme.example', password: 'very-strong-password-123' },
  });
  assert.equal(okLogin.statusCode, 200);
});

test('PHASE 1: cross-tenant isolation, RBAC matrix (viewer/reviewer/admin/owner), and last-owner guard', async () => {
  const { app, tenantStore, approvalInbox } = buildHarness();

  // Register Tenant A owner (Alice) & Tenant B owner (Bob)
  const regA = await app.inject({
    method: 'POST',
    url: '/api/auth/register',
    payload: {
      email: 'alice@tenant-a.example',
      name: 'Alice',
      password: 'alice-strong-password-123',
      orgName: 'Tenant A',
      orgSlug: 'tenant-a',
    },
  });
  const regB = await app.inject({
    method: 'POST',
    url: '/api/auth/register',
    payload: {
      email: 'bob@tenant-b.example',
      name: 'Bob',
      password: 'bob-strong-password-123',
      orgName: 'Tenant B',
      orgSlug: 'tenant-b',
    },
  });
  const tenantA = regA.json().activeTenant.id;
  const tenantB = regB.json().activeTenant.id;
  const aliceCookie = cookieFrom(regA);
  const aliceCsrf = regA.json().csrfToken;
  const aliceId = regA.json().user.id;
  const bobCookie = cookieFrom(regB);
  const bobCsrf = regB.json().csrfToken;

  // Cross-tenant route access blocked (403)
  assert.equal(
    (await app.inject({ method: 'GET', url: `/api/tenants/${tenantB}`, headers: { cookie: aliceCookie } })).statusCode,
    403
  );
  assert.equal(
    (await app.inject({ method: 'GET', url: `/api/tenants/${tenantB}/members`, headers: { cookie: aliceCookie } })).statusCode,
    403
  );
  assert.equal(
    (
      await app.inject({
        method: 'POST',
        url: `/api/tenants/${tenantB}/workspaces`,
        headers: { cookie: aliceCookie, 'x-csrf-token': aliceCsrf },
        payload: { slug: 'hacked', name: 'Hacked' },
      })
    ).statusCode,
    403
  );

  // Cross-tenant X-Tenant-Id header spoofing blocked (403)
  assert.equal(
    (
      await app.inject({
        method: 'GET',
        url: '/api/audit',
        headers: { cookie: aliceCookie, 'x-tenant-id': tenantB },
      })
    ).statusCode,
    403
  );

  // Cross-tenant switch-tenant blocked (403)
  assert.equal(
    (
      await app.inject({
        method: 'POST',
        url: '/api/auth/switch-tenant',
        headers: { cookie: aliceCookie, 'x-csrf-token': aliceCsrf },
        payload: { tenantId: tenantB },
      })
    ).statusCode,
    403
  );

  // Last-owner guard (cannot demote or remove sole owner)
  assert.equal(
    (
      await app.inject({
        method: 'PATCH',
        url: `/api/tenants/${tenantA}/members/${aliceId}`,
        headers: { cookie: aliceCookie, 'x-csrf-token': aliceCsrf },
        payload: { role: 'viewer' },
      })
    ).statusCode,
    409
  );
  assert.equal(
    (
      await app.inject({
        method: 'DELETE',
        url: `/api/tenants/${tenantA}/members/${aliceId}`,
        headers: { cookie: aliceCookie, 'x-csrf-token': aliceCsrf },
      })
    ).statusCode,
    409
  );

  // Create viewer, reviewer, and admin users in Tenant A
  const makeRoleSession = async (email, role) => {
    const user = await tenantStore.createUser({ email, name: role, password: 'role-strong-password-123' });
    await tenantStore.addMember(tenantA, user.id, role);
    const login = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      payload: { email, password: 'role-strong-password-123' },
    });
    return { user, cookie: cookieFrom(login), csrf: login.json().csrfToken };
  };
  const viewer = await makeRoleSession('viewer@tenant-a.example', 'viewer');
  const reviewer = await makeRoleSession('reviewer@tenant-a.example', 'reviewer');
  const admin = await makeRoleSession('admin@tenant-a.example', 'admin');

  // Seed one pending approval for RBAC resolution checks
  const apr = await approvalInbox.create({
    sessionId: 'rbac-apr-1',
    agentId: 'notes-agent',
    serverId: 'crm',
    toolName: 'delete_customer',
    argsHash: 'a'.repeat(64),
    argsRedacted: { id: 'c1' },
    riskLevel: 'critical',
    reason: 'delete requires review',
    guardrailFlags: [],
  });

  // Unauthenticated denied everywhere
  assert.equal((await app.inject({ method: 'GET', url: '/api/audit' })).statusCode, 401);
  assert.equal((await app.inject({ method: 'POST', url: `/api/approvals/${apr.id}/resolve`, payload: { decision: 'approve' } })).statusCode, 401);

  // Viewer: reads OK (200), mutations FORBIDDEN (403)
  assert.equal((await app.inject({ method: 'GET', url: '/api/audit', headers: { cookie: viewer.cookie } })).statusCode, 200);
  assert.equal((await app.inject({ method: 'GET', url: '/api/agents', headers: { cookie: viewer.cookie } })).statusCode, 200);
  assert.equal(
    (
      await app.inject({
        method: 'POST',
        url: `/api/approvals/${apr.id}/resolve`,
        headers: { cookie: viewer.cookie, 'x-csrf-token': viewer.csrf },
        payload: { decision: 'approve' },
      })
    ).statusCode,
    403
  );
  assert.equal(
    (
      await app.inject({
        method: 'POST',
        url: '/api/upstreams',
        headers: { cookie: viewer.cookie, 'x-csrf-token': viewer.csrf },
        payload: { id: 'srv1', transport: 'streamable_http', url: 'https://mcp.example.com' },
      })
    ).statusCode,
    403
  );

  // Reviewer: cannot register agents/upstreams (403), cannot spoof body.reviewer (403), CAN resolve approval (200)
  assert.equal(
    (
      await app.inject({
        method: 'POST',
        url: '/api/upstreams',
        headers: { cookie: reviewer.cookie, 'x-csrf-token': reviewer.csrf },
        payload: { id: 'srv1', transport: 'streamable_http', url: 'https://mcp.example.com' },
      })
    ).statusCode,
    403
  );
  assert.equal(
    (
      await app.inject({
        method: 'POST',
        url: `/api/approvals/${apr.id}/resolve`,
        headers: { cookie: reviewer.cookie, 'x-csrf-token': reviewer.csrf },
        payload: { decision: 'approve', reviewer: 'someone-else' },
      })
    ).statusCode,
    403
  );
  const resolved = await app.inject({
    method: 'POST',
    url: `/api/approvals/${apr.id}/resolve`,
    headers: { cookie: reviewer.cookie, 'x-csrf-token': reviewer.csrf },
    payload: { decision: 'approve', note: 'looks legitimate' },
  });
  assert.equal(resolved.statusCode, 200);
  assert.equal(resolved.json().approval.resolvedBy, reviewer.user.id);

  // Admin: CAN register MCP upstream & upsert tools, CANNOT update tenant settings/create workspace (owner-only 403)
  const addSrv = await app.inject({
    method: 'POST',
    url: '/api/upstreams',
    headers: { cookie: admin.cookie, 'x-csrf-token': admin.csrf },
    payload: { id: 'crm-mcp', transport: 'streamable_http', url: 'https://crm-mcp.tenant-a.example/mcp' },
  });
  assert.equal(addSrv.statusCode, 201);
  const upsertTools = await app.inject({
    method: 'POST',
    url: '/api/upstreams/crm-mcp/tools',
    headers: { cookie: admin.cookie, 'x-csrf-token': admin.csrf },
    payload: { tools: [{ toolName: 'lookup_customer', description: 'Reads customer by ID' }] },
  });
  assert.equal(upsertTools.statusCode, 200);

  // Tenant B cannot see Tenant A's registered MCP server or tools
  const bServers = await app.inject({ method: 'GET', url: '/api/upstreams', headers: { cookie: bobCookie } });
  assert.equal(bServers.statusCode, 200);
  assert.equal(bServers.json().upstreams.length, 0);

  assert.equal(
    (
      await app.inject({
        method: 'PATCH',
        url: `/api/tenants/${tenantA}`,
        headers: { cookie: admin.cookie, 'x-csrf-token': admin.csrf },
        payload: { name: 'Hijacked Name' },
      })
    ).statusCode,
    403
  );

  // Agent POST /mcp/call rejects spoofed body.tenantId (403)
  const spoofTenant = await app.inject({
    method: 'POST',
    url: '/mcp/call',
    headers: { authorization: 'Bearer env-agent-token-phase1-12345' },
    payload: {
      tenantId: tenantB,
      sessionId: 's-spoof',
      serverId: 'notes',
      toolName: 'search',
      args: { query: 'secret' },
    },
  });
  assert.equal(spoofTenant.statusCode, 403);
  void bobCsrf;
});
