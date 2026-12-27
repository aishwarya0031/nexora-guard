import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { loadConfig, loadPolicyFromFile, validateConfig } from '../apps/gateway/src/config.mjs';
import { createAuthenticatorFromMaps, hashToken, TokenAuthenticator, parseCredentialMap } from '../apps/gateway/src/auth.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { InMemoryRateLimiter, RedisRateLimiter } from '../apps/gateway/src/rate-limiter.mjs';
import { InMemoryAuditStore, PostgresAuditStore, verifyAuditChain } from '../apps/gateway/src/audit.mjs';
import { ApprovalError, ApprovalInbox, PostgresApprovalInbox } from '../apps/gateway/src/approvals.mjs';
import { SessionRecorder, replaySession } from '../apps/gateway/src/replay.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';
import { createGatewayServer } from '../apps/gateway/src/server.mjs';
import { createMcpToolCallHandler, resolveMcpAgentIdentity } from '../apps/gateway/src/mcp-proxy.mjs';
import { createRuntimeStores } from '../apps/gateway/src/stores.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const policy = loadPolicyFromFile(path.resolve(__dirname, '../apps/gateway/policy.example.json'));

async function withTestServer(options = {}, fn) {
  const authenticator =
    options.authenticator ||
    createAuthenticatorFromMaps({
      agents: { 'support-agent': 'agent-secret-token-1234567890' },
      admins: {
        'alice@corp.example': 'admin-secret-alice-1234567890',
        'bob@corp.example': 'admin-secret-bob-1234567890',
      },
    });
  const config = {
    nodeEnv: 'test',
    isProduction: false,
    allowInsecureDevAuth: false,
    requirePersistence: false,
    allowedOrigins: ['http://localhost:5173'],
    upstreamMode: 'mock',
    ...(options.config || {}),
  };
  const policyEngine = new PolicyEngine(options.policy || policy);
  const auditStore = new InMemoryAuditStore();
  const approvalInbox = new ApprovalInbox();
  const sessionRecorder = new SessionRecorder();
  const rateLimiter = new InMemoryRateLimiter();
  const gateway = new SecurityGateway({
    policyEngine,
    auditStore,
    approvalInbox,
    sessionRecorder,
    rateLimiter,
  });

  const server = createGatewayServer({
    config,
    policy: options.policy || policy,
    policyEngine,
    authenticator,
    auditStore,
    approvalInbox,
    sessionRecorder,
    gateway,
  });

  /**
   * Dispatches HTTP requests directly through the real Node http.Server 'request' handler
   * so tests exercise routing, headers, auth, JSON parsing, and status codes without opening
   * TCP sockets (works inside restricted sandboxes).
   */
  async function request(urlPath, init = {}) {
    const method = (init.method || 'GET').toUpperCase();
    const rawBody = init.body === undefined ? '' : typeof init.body === 'string' ? init.body : JSON.stringify(init.body);
    const reqHeaders = { host: '127.0.0.1:8080' };
    for (const [k, v] of Object.entries(init.headers || {})) {
      reqHeaders[k.toLowerCase()] = v;
    }

    const req = Readable.from(rawBody ? [Buffer.from(rawBody, 'utf8')] : []);
    req.method = method;
    req.url = urlPath;
    req.headers = reqHeaders;

    return await new Promise((resolve) => {
      const resHeaders = {};
      let statusCode = 200;
      const chunks = [];
      const res = {
        setHeader(name, value) {
          resHeaders[String(name).toLowerCase()] = value;
        },
        writeHead(code, headers = {}) {
          statusCode = code;
          for (const [k, v] of Object.entries(headers)) {
            resHeaders[k.toLowerCase()] = v;
          }
        },
        end(chunk) {
          if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({
            status: statusCode,
            headers: resHeaders,
            async json() {
              return JSON.parse(text);
            },
            async text() {
              return text;
            },
          });
        },
      };
      server.emit('request', req, res);
    });
  }

  await fn({ request, auditStore, approvalInbox, sessionRecorder, gateway });
}

// ---------------------------------------------------------------------------
// 1. Agent Authentication on POST /mcp/call
// ---------------------------------------------------------------------------
test('POST /mcp/call rejects missing and invalid agent credentials (401)', async () => {
  await withTestServer({}, async ({ request, auditStore }) => {
    const noAuth = await request('/mcp/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sessionId: 's-auth-1',
        agentId: 'support-agent',
        serverId: 'crm',
        toolName: 'get_customer',
      }),
    });
    assert.equal(noAuth.status, 401);

    const badAuth = await request('/mcp/call', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer wrong-token',
      },
      body: JSON.stringify({
        sessionId: 's-auth-2',
        serverId: 'crm',
        toolName: 'get_customer',
      }),
    });
    assert.equal(badAuth.status, 401);
    assert.equal((await auditStore.allOrdered()).length, 0);
  });
});

test('POST /mcp/call derives agentId from verified token and rejects spoofing (403)', async () => {
  await withTestServer({}, async ({ request, auditStore }) => {
    // Spoofed body.agentId must be rejected
    const spoofed = await request('/mcp/call', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer agent-secret-token-1234567890',
      },
      body: JSON.stringify({
        sessionId: 's-spoof',
        agentId: 'finance-admin-agent',
        serverId: 'crm',
        toolName: 'get_customer',
      }),
    });
    assert.equal(spoofed.status, 403);
    const spoofBody = await spoofed.json();
    assert.match(spoofBody.error, /does not match authenticated agent/i);

    // Omitting body.agentId derives verified identity and strips credential metadata
    const valid = await request('/mcp/call', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer agent-secret-token-1234567890',
      },
      body: JSON.stringify({
        sessionId: 's-ok',
        serverId: 'crm',
        toolName: 'get_customer',
        args: { id: 'c-1' },
        metadata: { authorization: 'Bearer should-be-stripped', authToken: 'secret' },
      }),
    });
    assert.equal(valid.status, 200);
    const entries = await auditStore.allOrdered();
    assert.equal(entries.length, 1);
    assert.equal(entries[0].agentId, 'support-agent');
    assert.equal(entries[0].metadata.authorization, undefined);
    assert.equal(entries[0].metadata.authToken, undefined);
  });
});

test('SHA-256 hashed credentials verify cleanly without storing plaintext', () => {
  const token = 'ultra-secret-hashed-agent-token-987654';
  const digest = hashToken(token);
  const creds = parseCredentialMap(JSON.stringify({ 'hashed-agent': digest }), 'TEST_HASHES', {
    isHash: true,
  });
  const auth = new TokenAuthenticator({ agentCredentials: creds });
  const principal = auth.authenticateAgentToken(token);
  assert.deepEqual(principal, { id: 'hashed-agent', role: 'agent', authMethod: 'bearer_hash' });
  assert.equal(auth.authenticateAgentToken('wrong'), null);
});

// ---------------------------------------------------------------------------
// 2. Mandatory Admin Authentication in Production
// ---------------------------------------------------------------------------
test('validateConfig fails closed on startup in production when credentials or persistence missing', () => {
  const missingAll = loadConfig({ NODE_ENV: 'production' });
  assert.throws(() => validateConfig(missingAll, { NODE_ENV: 'production' }), /admin credentials/i);

  const weakToken = loadConfig({
    NODE_ENV: 'production',
    GATEWAY_ADMIN_TOKEN: 'dev-admin-token',
    GATEWAY_AGENT_TOKENS: JSON.stringify({ a1: 'short' }),
    DATABASE_URL: 'postgres://u:p@localhost/db',
    REDIS_URL: 'redis://localhost:6379',
  });
  assert.throws(() => validateConfig(weakToken, { NODE_ENV: 'production', GATEWAY_ADMIN_TOKEN: 'dev-admin-token' }), /too short|placeholder/i);

  const missingPepper = loadConfig({
    NODE_ENV: 'production',
    GATEWAY_ADMIN_TOKEN_HASHES: JSON.stringify({ alice: hashToken('strong-admin-secret-value-12345') }),
    GATEWAY_AGENT_TOKEN_HASHES: JSON.stringify({ bot: hashToken('strong-agent-secret-value-12345') }),
    DATABASE_URL: 'postgres://u:p@localhost/db',
    REDIS_URL: 'redis://localhost:6379',
    ALLOWED_ORIGINS: 'https://app.example.com',
  });
  assert.throws(() => validateConfig(missingPepper, { NODE_ENV: 'production' }), /API_KEY_PEPPER/);

  const validProd = loadConfig({
    NODE_ENV: 'production',
    GATEWAY_ADMIN_TOKEN_HASHES: JSON.stringify({ alice: hashToken('strong-admin-secret-value-12345') }),
    GATEWAY_AGENT_TOKEN_HASHES: JSON.stringify({ bot: hashToken('strong-agent-secret-value-12345') }),
    API_KEY_PEPPER: 'strong-prod-pepper-at-least-16-chars',
    DATABASE_URL: 'postgres://u:p@localhost/db',
    REDIS_URL: 'redis://localhost:6379',
    ALLOWED_ORIGINS: 'https://app.example.com',
  });
  assert.doesNotThrow(() => validateConfig(validProd, { NODE_ENV: 'production' }));

  const wildcardCors = loadConfig({
    NODE_ENV: 'production',
    GATEWAY_ADMIN_TOKEN_HASHES: JSON.stringify({ alice: hashToken('strong-admin-secret-value-12345') }),
    GATEWAY_AGENT_TOKEN_HASHES: JSON.stringify({ bot: hashToken('strong-agent-secret-value-12345') }),
    API_KEY_PEPPER: 'strong-prod-pepper-at-least-16-chars',
    DATABASE_URL: 'postgres://u:p@localhost/db',
    REDIS_URL: 'redis://localhost:6379',
    ALLOWED_ORIGINS: '*',
  });
  assert.throws(() => validateConfig(wildcardCors, { NODE_ENV: 'production' }), /Wildcard ALLOWED_ORIGINS/i);
});

test('Admin routes fail closed (401) even outside production when credentials are unconfigured', async () => {
  await withTestServer(
    { authenticator: new TokenAuthenticator({ agentCredentials: [], adminCredentials: [] }) },
    async ({ request }) => {
      const approvals = await request('/api/approvals');
      assert.equal(approvals.status, 401);
      const audit = await request('/api/audit');
      assert.equal(audit.status, 401);
      const call = await request('/mcp/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sessionId: 's', agentId: 'x', serverId: 'crm', toolName: 'get_customer' }),
      });
      assert.equal(call.status, 401);
    }
  );
});

// ---------------------------------------------------------------------------
// 3. Secure Approval Resolution Identity
// ---------------------------------------------------------------------------
test('Approval resolution rejects unauthenticated callers, rejects spoofed reviewer, and audits authenticated reviewer', async () => {
  await withTestServer({}, async ({ request, auditStore }) => {
    // Agent requests delete -> queued for approval
    const reqRes = await request('/mcp/call', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer agent-secret-token-1234567890',
      },
      body: JSON.stringify({
        sessionId: 's-apr',
        serverId: 'crm',
        toolName: 'delete_customer',
        args: { id: 'cust-42' },
      }),
    });
    assert.equal(reqRes.status, 202);
    const { approvalId } = await reqRes.json();

    // Unauthenticated resolve fails
    const unauth = await request(`/api/approvals/${approvalId}/resolve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision: 'approve' }),
    });
    assert.equal(unauth.status, 401);

    // Spoofed reviewer fails
    const spoof = await request(`/api/approvals/${approvalId}/resolve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer admin-secret-alice-1234567890',
      },
      body: JSON.stringify({ decision: 'approve', reviewer: 'bob@corp.example' }),
    });
    assert.equal(spoof.status, 403);

    // Authenticated resolve without body.reviewer records alice@corp.example
    const ok = await request(`/api/approvals/${approvalId}/resolve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer admin-secret-alice-1234567890',
      },
      body: JSON.stringify({ decision: 'approve', note: 'Verified ticket #42' }),
    });
    assert.equal(ok.status, 200);
    const resolvedBody = await ok.json();
    assert.equal(resolvedBody.approval.resolvedBy, 'alice@corp.example');

    // Double resolve returns 409 Conflict
    const twice = await request(`/api/approvals/${approvalId}/resolve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer admin-secret-bob-1234567890',
      },
      body: JSON.stringify({ decision: 'reject' }),
    });
    assert.equal(twice.status, 409);

    // Unknown ID returns 404
    const missing = await request('/api/approvals/apr_nonexistent/resolve', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer admin-secret-alice-1234567890',
      },
      body: JSON.stringify({ decision: 'approve' }),
    });
    assert.equal(missing.status, 404);

    // Audit chain includes approval_granted with verified reviewer and passes integrity check
    const ordered = await auditStore.allOrdered();
    assert.equal(verifyAuditChain(ordered).valid, true);
    const resolutionLog = ordered.find((e) => e.decision === 'approval_granted');
    assert.ok(resolutionLog);
    assert.equal(resolutionLog.metadata.resolvedBy, 'alice@corp.example');
  });
});

test('ApprovalInbox.resolve refuses empty reviewer identity', () => {
  const inbox = new ApprovalInbox();
  const created = inbox.create({
    sessionId: 's',
    agentId: 'a',
    serverId: 'crm',
    toolName: 'delete_customer',
    argsHash: 'abc',
    argsRedacted: {},
    riskLevel: 'critical',
    reason: 'test',
    guardrailFlags: [],
  });
  assert.throws(
    () => inbox.resolve(created.id, { decision: 'approve', reviewer: '' }),
    (err) => err instanceof ApprovalError && err.statusCode === 401
  );
});

// ---------------------------------------------------------------------------
// 4. PostgreSQL Persistence Contract Tests (Mocked pg Pool/Client — NOT live DB)
// ---------------------------------------------------------------------------
test('PostgresAuditStore contract: advisory lock, hash chain, list, and allOrdered (mocked pg)', async () => {
  /** @type {any[]} */
  const rows = [];
  const heads = new Map();
  const executedSql = [];

  const mockClient = {
    async query(sql, params = []) {
      executedSql.push(sql);
      if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') return { rows: [] };
      if (sql.includes('set_config')) return { rows: [] };
      if (sql.includes('pg_advisory_xact_lock')) return { rows: [] };
      if (sql.includes('INSERT INTO audit_chain_heads')) {
        if (!heads.has(params[0])) heads.set(params[0], { seq: 0, head_hash: params[1] });
        return { rows: [] };
      }
      if (sql.includes('FROM audit_chain_heads')) {
        const h = heads.get(params[0]) || { seq: 0, head_hash: '0'.repeat(64) };
        return { rows: [h] };
      }
      if (sql.includes('UPDATE audit_chain_heads')) {
        heads.set(params[0], { seq: params[1], head_hash: params[2] });
        return { rows: [] };
      }
      if (sql.includes('ORDER BY seq DESC LIMIT 1')) {
        return { rows: rows.length > 0 ? [rows[rows.length - 1]] : [] };
      }
      if (sql.startsWith('INSERT INTO audit_logs')) {
        rows.push({
          tenant_id: params[0],
          id: params[1],
          seq: params[2],
          timestamp: new Date(params[3]),
          session_id: params[4],
          agent_id: params[5],
          server_id: params[6],
          tool_name: params[7],
          args_hash: params[8],
          args_redacted: JSON.parse(params[9]),
          decision: params[10],
          risk_level: params[11],
          reason: params[12],
          latency_ms: params[13],
          approval_id: params[14],
          guardrail_flags: JSON.parse(params[15]),
          redactions: JSON.parse(params[16]),
          result_summary: params[17],
          metadata: JSON.parse(params[18]),
          prev_hash: params[19],
          entry_hash: params[20],
        });
        return { rows: [] };
      }
      if (sql.includes('ORDER BY seq ASC')) return { rows: [...rows] };
      if (sql.includes('ORDER BY seq DESC')) return { rows: [...rows].reverse() };
      throw new Error(`Unexpected client SQL: ${sql}`);
    },
    release() {},
  };

  const mockPool = {
    async connect() {
      return mockClient;
    },
    async query(sql) {
      executedSql.push(sql);
      if (sql === 'SELECT 1') return { rows: [{ '?column?': 1 }] };
      if (sql.includes('ORDER BY seq ASC')) return { rows: [...rows] };
      if (sql.includes('ORDER BY seq DESC')) return { rows: [...rows].reverse() };
      throw new Error(`Unexpected pool SQL: ${sql}`);
    },
  };

  const store = new PostgresAuditStore(mockPool);
  assert.equal(await store.ping(), true);

  await store.append({
    sessionId: 's-pg',
    agentId: 'agent-1',
    serverId: 'crm',
    toolName: 'get_customer',
    argsHash: 'a'.repeat(64),
    argsRedacted: { id: '1' },
    decision: 'allowed',
    riskLevel: 'low',
    reason: 'ok',
    latencyMs: 1.2,
    approvalId: null,
    guardrailFlags: [],
    redactions: { count: 0, categories: {} },
    resultSummary: 'ok',
    metadata: {},
  });
  await store.append({
    sessionId: 's-pg',
    agentId: 'agent-1',
    serverId: 'crm',
    toolName: 'delete_customer',
    argsHash: 'b'.repeat(64),
    argsRedacted: { id: '2' },
    decision: 'pending_approval',
    riskLevel: 'critical',
    reason: 'needs approval',
    latencyMs: 0.9,
    approvalId: 'apr_1',
    guardrailFlags: [],
    redactions: { count: 0, categories: {} },
    resultSummary: 'queued',
    metadata: {},
  });

  const ordered = await store.allOrdered();
  assert.equal(ordered.length, 2);
  assert.equal(verifyAuditChain(ordered).valid, true);
  assert.ok(executedSql.some((s) => s.includes('audit_chain_heads') && s.includes('FOR UPDATE')));
  assert.ok(executedSql.some((s) => s.includes("set_config('app.tenant_id'")));
});

test('PostgresApprovalInbox contract: atomic resolve & single-use consume (mocked pg)', async () => {
  /** @type {Map<string, any>} */
  const table = new Map();
  const mockPool = {
    async query(sql, params = []) {
      if (sql.startsWith('INSERT INTO approvals')) {
        const row = {
          tenant_id: params[0],
          id: params[1],
          status: 'pending',
          created_at: new Date(params[2]),
          expires_at: new Date(params[3]),
          resolved_at: null,
          resolved_by: null,
          resolution_note: null,
          session_id: params[4],
          agent_id: params[5],
          server_id: params[6],
          tool_name: params[7],
          args_hash: params[8],
          args_redacted: JSON.parse(params[9]),
          risk_level: params[10],
          reason: params[11],
          guardrail_flags: JSON.parse(params[12]),
        };
        table.set(row.id, row);
        return { rows: [row] };
      }
      if (sql.includes("SET status = 'expired'")) {
        const id = params[0];
        const targets = id ? [table.get(id)].filter(Boolean) : Array.from(table.values());
        for (const r of targets) {
          if (r.status === 'pending' && r.expires_at.getTime() <= Date.now()) r.status = 'expired';
        }
        return { rows: [] };
      }
      if (sql.startsWith('SELECT * FROM approvals WHERE id = $1')) {
        const row = table.get(params[0]);
        return { rows: row ? [row] : [] };
      }
      if (sql.includes("SET status = $2") && sql.includes("status = 'pending'")) {
        const [id, nextStatus, reviewer, note] = params;
        const row = table.get(id);
        if (!row || row.status !== 'pending' || row.expires_at.getTime() <= Date.now()) {
          return { rows: [] };
        }
        row.status = nextStatus;
        row.resolved_at = new Date();
        row.resolved_by = reviewer;
        row.resolution_note = note;
        return { rows: [row] };
      }
      if (sql.includes("SET status = 'consumed'")) {
        const [id, argsHash] = params;
        const row = table.get(id);
        if (
          !row ||
          row.status !== 'approved' ||
          row.args_hash !== argsHash ||
          row.expires_at.getTime() <= Date.now()
        ) {
          return { rows: [] };
        }
        row.status = 'consumed';
        return { rows: [row] };
      }
      throw new Error(`Unexpected SQL: ${sql}`);
    },
  };

  const inbox = new PostgresApprovalInbox(mockPool);
  const hash = 'c'.repeat(64);
  const created = await inbox.create({
    sessionId: 's-1',
    agentId: 'a-1',
    serverId: 'crm',
    toolName: 'delete_customer',
    argsHash: hash,
    argsRedacted: { id: 'c-1' },
    riskLevel: 'critical',
    reason: 'needs human review',
    guardrailFlags: [],
  });
  assert.equal(created.status, 'pending');

  const approved = await inbox.resolve(created.id, {
    decision: 'approve',
    reviewer: 'alice@corp.example',
  });
  assert.equal(approved.status, 'approved');
  assert.equal(approved.resolvedBy, 'alice@corp.example');

  // Double-resolve fails with 409
  await assert.rejects(
    () => inbox.resolve(created.id, { decision: 'reject', reviewer: 'bob@corp.example' }),
    (err) => err instanceof ApprovalError && err.statusCode === 409
  );

  // Tampered argsHash rejected
  const tampered = await inbox.consumeIfValid(created.id, 'd'.repeat(64));
  assert.equal(tampered.valid, false);
  assert.match(tampered.reason, /tampering/i);

  // Exact hash consumed once
  const firstUse = await inbox.consumeIfValid(created.id, hash);
  assert.equal(firstUse.valid, true);

  // Second use rejected (single-use)
  const secondUse = await inbox.consumeIfValid(created.id, hash);
  assert.equal(secondUse.valid, false);
  assert.match(secondUse.reason, /single-use/i);
});

test('createRuntimeStores fails closed when configured Postgres or Redis fails', async () => {
  await assert.rejects(
    () =>
      createRuntimeStores(
        loadConfig({
          NODE_ENV: 'development',
          DATABASE_URL: 'postgres://broken/db',
        }),
        {
          pgFactory: async () => ({
            query: async () => {
              throw new Error('connection refused');
            },
            end: async () => {},
          }),
        }
      ),
    /connection refused/
  );
});

// ---------------------------------------------------------------------------
// 5. Redis Rate Limiter Contract Test (Mocked ioredis — NOT live Redis)
// ---------------------------------------------------------------------------
test('RedisRateLimiter contract: passes atomic Lua args, UUID member, and fails closed on Redis error', async () => {
  const members = [];
  let count = 0;
  const mockRedis = {
    async ping() {
      return 'PONG';
    },
    async eval(_lua, numKeys, key, now, windowMs, maxRequests, member) {
      assert.equal(numKeys, 1);
      assert.equal(key, 'nexora:rl:agent:crm:get');
      assert.equal(windowMs, '60000');
      assert.equal(maxRequests, '2');
      members.push(member);
      if (count >= 2) return [0, 0, 15000];
      count += 1;
      return [1, 2 - count, 0];
    },
  };

  const limiter = new RedisRateLimiter(mockRedis);
  assert.equal(await limiter.ping(), true);
  assert.equal((await limiter.check('agent:crm:get', { maxRequests: 2, windowSeconds: 60 }, 1000)).allowed, true);
  assert.equal((await limiter.check('agent:crm:get', { maxRequests: 2, windowSeconds: 60 }, 1001)).allowed, true);
  const blocked = await limiter.check('agent:crm:get', { maxRequests: 2, windowSeconds: 60 }, 1002);
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.retryAfterMs, 15000);
  assert.notEqual(members[0], members[1]);

  const brokenLimiter = new RedisRateLimiter({
    eval: async () => {
      throw new Error('redis down');
    },
  });
  await assert.rejects(() => brokenLimiter.check('k', { maxRequests: 1, windowSeconds: 60 }), /redis down/);
});

// ---------------------------------------------------------------------------
// 6. MCP Proxy Authentication Tests
// ---------------------------------------------------------------------------
test('MCP proxy enforces verified agent identity and rejects spoofing or missing credentials', async () => {
  const authenticator = createAuthenticatorFromMaps({
    agents: {
      'agent-a': 'token-agent-a-1234567890',
      'agent-b': 'token-agent-b-1234567890',
    },
  });
  const auditStore = new InMemoryAuditStore();
  const gateway = new SecurityGateway({
    policyEngine: new PolicyEngine(policy),
    auditStore,
  });

  // Unbound handler requires per-request token
  const unboundHandler = createMcpToolCallHandler({
    gateway,
    authenticator,
    upstreamCallTool: async () => ({ ok: true }),
  });

  // Missing credential + claimed _meta.agentId MUST be rejected
  const missingCred = await unboundHandler({
    params: { name: 'crm.get_customer', arguments: { id: '1' }, _meta: { agentId: 'agent-a' } },
  });
  assert.equal(missingCred.isError, true);
  assert.match(missingCred.content[0].text, /UNAUTHENTICATED/);

  // Spoofed _meta.agentId with valid agent-a token MUST be rejected
  const spoofedMeta = await unboundHandler({
    params: {
      name: 'crm.get_customer',
      arguments: { id: '1' },
      _meta: { agentId: 'agent-b', authorization: 'Bearer token-agent-a-1234567890' },
    },
  });
  assert.equal(spoofedMeta.isError, true);
  assert.match(spoofedMeta.content[0].text, /FORBIDDEN/);

  // Valid per-request token succeeds, records verified agentId, and strips authToken
  const okRes = await unboundHandler({
    params: {
      name: 'crm.get_customer',
      arguments: { id: '1' },
      _meta: { sessionId: 'mcp-s1', authToken: 'token-agent-a-1234567890' },
    },
  });
  assert.equal(Boolean(okRes.isError), false);
  const logs = await auditStore.allOrdered();
  assert.equal(logs[0].agentId, 'agent-a');
  assert.equal(JSON.stringify(logs[0]).includes('token-agent-a-1234567890'), false);

  // Bound stdio identity rejects conflicting per-request credential
  const conflict = resolveMcpAgentIdentity(
    { authToken: 'token-agent-b-1234567890' },
    {
      authenticator,
      boundIdentity: { id: 'agent-a', role: 'agent', authMethod: 'bound_stdio' },
    }
  );
  assert.equal(conflict.ok, false);
  assert.equal(conflict.code, 'FORBIDDEN');
});

// ---------------------------------------------------------------------------
// 7. Session Recording Privacy & Canary Replay Tests
// ---------------------------------------------------------------------------
test('SessionRecorder never stores raw secrets/PII in args, output, or metadata and canary replay catches redaction regression', async () => {
  const recorder = new SessionRecorder();
  const gateway = new SecurityGateway({
    policyEngine: new PolicyEngine(policy),
    sessionRecorder: recorder,
  });

  const realSecret = 'sk-proj-RealCustomerSecret999999999999';
  const realEmail = 'private.ceo@customer.example';
  const realPassword = 'hunter2-real-password';

  await gateway.handleToolCall(
    {
      sessionId: 'sess-priv',
      agentId: 'support-agent',
      serverId: 'email',
      toolName: 'read_message',
      args: { password: realPassword, from: realEmail },
      metadata: { api_key: realSecret },
    },
    {
      upstreamExecutor: async () => ({
        body: `Contact ${realEmail} with token ${realSecret}`,
      }),
    }
  );

  const trace = recorder.get('sess-priv');
  const serialized = JSON.stringify(trace);
  assert.equal(serialized.includes(realSecret), false);
  assert.equal(serialized.includes(realEmail), false);
  assert.equal(serialized.includes(realPassword), false);

  // Baseline replay passes cleanly despite redacted fixture
  const baselineReport = await replaySession(
    trace,
    new SecurityGateway({ policyEngine: new PolicyEngine(policy) })
  );
  assert.equal(baselineReport.passed, true);

  // Disabling redactOutput on email.read_* MUST still be caught via synthetic canaries
  const noRedactPolicy = {
    ...policy,
    rules: policy.rules.map((r) =>
      r.server === 'email' && r.tool === 'read_*' ? { ...r, redactOutput: false } : r
    ),
  };
  const regressionReport = await replaySession(
    trace,
    new SecurityGateway({ policyEngine: new PolicyEngine(noRedactPolicy) })
  );
  assert.equal(regressionReport.passed, false);
  assert.ok(regressionReport.regressions.some((r) => r.kind === 'redaction_regression'));
  assert.ok(regressionReport.regressions.some((r) => r.kind === 'missed_guardrail'));
});

test('SessionRecorder hash_only mode omits args entirely', () => {
  const recorder = new SessionRecorder({ captureArgsMode: 'hash_only' });
  recorder.recordEvent({
    sessionId: 's-hash-only',
    agentId: 'a',
    serverId: 'crm',
    toolName: 'get_customer',
    args: { note: 'internal confidential text' },
    expectedDecision: 'allowed',
    expectedGuardrailRuleIds: [],
    expectedRedactionCount: 0,
  });
  const trace = recorder.get('s-hash-only');
  assert.deepEqual(trace.events[0].args, {});
});
