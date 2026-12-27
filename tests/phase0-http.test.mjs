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
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';
import { createFastifyApp } from '../apps/gateway/src/http/app.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const basePolicy = loadPolicyFromFile(path.resolve(__dirname, '../apps/gateway/policy.example.json'));

function buildApp(extraConfig = {}, extraDeps = {}) {
  const policyEngine = new PolicyEngine(basePolicy);
  const auditStore = extraDeps.auditStore || new InMemoryAuditStore();
  const approvalInbox = new ApprovalInbox();
  const sessionRecorder = new SessionRecorder();
  const authenticator = createAuthenticatorFromMaps({
    agents: { 'notes-agent': 'agent-secret-phase0-123456' },
    admins: { alice: 'admin-secret-phase0-123456' },
  });
  const gateway = new SecurityGateway({
    policyEngine,
    auditStore,
    approvalInbox,
    sessionRecorder,
    defaultUpstreamExecutor: async (req) => ({ ok: true, tool: req.toolName }),
  });
  const config = {
    nodeEnv: 'test',
    isProduction: false,
    allowInsecureDevAuth: false,
    allowedOrigins: ['https://dashboard.example.com'],
    upstreamMode: 'mock',
    approvalTtlMs: 300_000,
    mcpRequestTimeoutMs: 5_000,
    mcpMaxResponseBytes: 262_144,
    mcpMaxToolsPerServer: 200,
    metricsToken: '',
    ...extraConfig,
  };
  return createFastifyApp({
    config,
    policy: basePolicy,
    policyEngine,
    authenticator,
    auditStore,
    approvalInbox,
    sessionRecorder,
    gateway,
    ...extraDeps,
  });
}

test('PHASE 0: /healthz, /readyz, and /api/health return expected status codes', async () => {
  const app = buildApp();
  const liveness = await app.inject({ method: 'GET', url: '/healthz' });
  assert.equal(liveness.statusCode, 200);
  assert.deepEqual(liveness.json(), { status: 'ok' });

  const readiness = await app.inject({ method: 'GET', url: '/readyz' });
  assert.equal(readiness.statusCode, 200);
  assert.equal(readiness.json().status, 'ready');

  const failingAudit = new InMemoryAuditStore();
  // Simulate Postgres ping failure
  /** @type {any} */ (failingAudit).ping = async () => {
    throw new Error('db down');
  };
  const degraded = buildApp({}, {
    auditStore: failingAudit,
    backends: {
      auditStore: 'postgres',
      approvalInbox: 'in_memory',
      rateLimiter: 'in_memory',
      sessionRecorder: 'in_memory',
      agentRegistry: 'in_memory',
      policyStore: 'in_memory',
    },
  });
  const notReady = await degraded.inject({ method: 'GET', url: '/readyz' });
  assert.equal(notReady.statusCode, 503);
  assert.equal(notReady.json().checks.postgres, 'error');
});

test('PHASE 0: /metrics enforces METRICS_TOKEN and exposes ng_* Prometheus metrics', async () => {
  const app = buildApp({ metricsToken: 'metrics-scrape-secret-123456' });

  const unauth = await app.inject({ method: 'GET', url: '/metrics' });
  assert.equal(unauth.statusCode, 401);

  const wrong = await app.inject({
    method: 'GET',
    url: '/metrics',
    headers: { authorization: 'Bearer wrong-token' },
  });
  assert.equal(wrong.statusCode, 401);

  // Drive one tool call so counters & histograms populate
  const call = await app.inject({
    method: 'POST',
    url: '/mcp/call',
    headers: {
      authorization: 'Bearer agent-secret-phase0-123456',
      'content-type': 'application/json',
    },
    payload: { sessionId: 'p0-s1', serverId: 'notes', toolName: 'search', args: { query: 'hi' } },
  });
  assert.equal(call.statusCode, 200);

  const ok = await app.inject({
    method: 'GET',
    url: '/metrics',
    headers: { authorization: 'Bearer metrics-scrape-secret-123456' },
  });
  assert.equal(ok.statusCode, 200);
  assert.match(String(ok.headers['content-type']), /text\/plain/);
  assert.match(ok.body, /ng_tool_calls_total/);
  assert.match(ok.body, /ng_gateway_latency_seconds/);
  assert.match(ok.body, /ng_audit_append_seconds/);
  assert.match(ok.body, /ng_db_pool_total/);
  assert.match(ok.body, /ng_redis_errors_total/);
  assert.match(ok.body, /ng_rate_limited_total/);
});

test('PHASE 0: X-Request-Id propagates, empty JSON body parses, and zod validates payloads', async () => {
  const app = buildApp();

  const echo = await app.inject({
    method: 'GET',
    url: '/healthz',
    headers: { 'x-request-id': 'req_abc-123.xyz' },
  });
  assert.equal(echo.headers['x-request-id'], 'req_abc-123.xyz');

  // Invalid X-Request-Id gets replaced with a generated ID
  const replaced = await app.inject({
    method: 'GET',
    url: '/healthz',
    headers: { 'x-request-id': 'bad id with spaces; DROP TABLE' },
  });
  assert.notEqual(replaced.headers['x-request-id'], 'bad id with spaces; DROP TABLE');
  assert.ok(String(replaced.headers['x-request-id']).length > 8);

  // Security headers present
  assert.equal(echo.headers['x-content-type-options'], 'nosniff');
  assert.equal(echo.headers['cache-control'], 'no-store');

  // Empty JSON body on POST with Content-Type: application/json does not fail with 400
  const emptyPost = await app.inject({
    method: 'POST',
    url: '/api/tools/refresh',
    headers: {
      authorization: 'Bearer admin-secret-phase0-123456',
      'content-type': 'application/json',
    },
    payload: '',
  });
  assert.equal(emptyPost.statusCode, 200);

  // Zod rejects invalid args type on /mcp/call
  const badArgs = await app.inject({
    method: 'POST',
    url: '/mcp/call',
    headers: {
      authorization: 'Bearer agent-secret-phase0-123456',
      'content-type': 'application/json',
    },
    payload: { sessionId: 'p0-bad', serverId: 'notes', toolName: 'search', args: 'not-an-object' },
  });
  assert.equal(badArgs.statusCode, 400);
});
