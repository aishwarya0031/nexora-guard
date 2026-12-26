import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import {
  McpUpstreamClient,
  McpUpstreamError,
  McpUpstreamManager,
  assertPayloadWithinLimit,
  normalizeMcpToolResult,
} from '../apps/gateway/src/mcp-client.mjs';
import { loadConfig, loadPolicyFromFile, validateConfig } from '../apps/gateway/src/config.mjs';
import { createAuthenticatorFromMaps } from '../apps/gateway/src/auth.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { InMemoryAuditStore } from '../apps/gateway/src/audit.mjs';
import { ApprovalInbox } from '../apps/gateway/src/approvals.mjs';
import { SessionRecorder } from '../apps/gateway/src/replay.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';
import { createGatewayServer, decodeRouteParam } from '../apps/gateway/src/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const demoServerPath = path.resolve(__dirname, '../apps/gateway/src/demo-mcp-server.mjs');
const policy = loadPolicyFromFile(path.resolve(__dirname, '../apps/gateway/policy.example.json'));

function dispatchHttp(server, urlPath, init = {}) {
  const method = (init.method || 'GET').toUpperCase();
  const rawBody =
    init.body === undefined
      ? ''
      : typeof init.body === 'string'
        ? init.body
        : JSON.stringify(init.body);
  const reqHeaders = { host: '127.0.0.1:8080' };
  for (const [k, v] of Object.entries(init.headers || {})) {
    reqHeaders[k.toLowerCase()] = v;
  }
  const req = Readable.from(rawBody ? [Buffer.from(rawBody, 'utf8')] : []);
  req.method = method;
  req.url = urlPath;
  req.headers = reqHeaders;

  return new Promise((resolve) => {
    let status = 200;
    const headers = {};
    const chunks = [];
    const res = {
      setHeader(name, value) {
        headers[String(name).toLowerCase()] = value;
      },
      writeHead(code, hdrs = {}) {
        status = code;
        for (const [k, v] of Object.entries(hdrs)) {
          headers[k.toLowerCase()] = v;
        }
      },
      end(chunk) {
        if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({
          status,
          headers,
          json: async () => JSON.parse(text),
        });
      },
    };
    server.emit('request', req, res);
  });
}

function makeTestApp({ upstreamManager = null, customPolicy = policy } = {}) {
  const authenticator = createAuthenticatorFromMaps({
    agents: { 'notes-agent': 'agent-token-phase2-123456' },
    admins: { 'alice@corp.example': 'admin-token-phase2-123456' },
  });
  const policyEngine = new PolicyEngine(customPolicy);
  const auditStore = new InMemoryAuditStore();
  const approvalInbox = new ApprovalInbox();
  const sessionRecorder = new SessionRecorder();
  const gateway = new SecurityGateway({
    policyEngine,
    auditStore,
    approvalInbox,
    sessionRecorder,
  });
  if (upstreamManager) {
    gateway.setDefaultUpstreamExecutor(upstreamManager.createGatewayExecutor(gateway));
  }
  const server = createGatewayServer({
    config: {
      nodeEnv: 'test',
      isProduction: false,
      allowInsecureDevAuth: false,
      requirePersistence: false,
      allowedOrigins: [],
      upstreamMode: upstreamManager ? 'mcp' : 'mock',
    },
    policy: customPolicy,
    policyEngine,
    authenticator,
    auditStore,
    approvalInbox,
    sessionRecorder,
    gateway,
    upstreamManager,
  });
  return { server, gateway, auditStore, approvalInbox, sessionRecorder };
}

// ---------------------------------------------------------------------------
// 1. GET /api/metrics requires admin authentication
// ---------------------------------------------------------------------------
test('PHASE 2: GET /api/metrics requires admin auth (rejects unauthenticated and agent tokens)', async () => {
  const { server } = makeTestApp();

  const noAuth = await dispatchHttp(server, '/api/metrics');
  assert.equal(noAuth.status, 401);

  const agentAuth = await dispatchHttp(server, '/api/metrics', {
    headers: { Authorization: 'Bearer agent-token-phase2-123456' },
  });
  assert.equal(agentAuth.status, 401);

  const adminAuth = await dispatchHttp(server, '/api/metrics', {
    headers: { Authorization: 'Bearer admin-token-phase2-123456' },
  });
  assert.equal(adminAuth.status, 200);
  const body = await adminAuth.json();
  assert.equal(typeof body.totalCalls, 'number');
});

// ---------------------------------------------------------------------------
// 2. Prevent direct upstream tool execution outside SecurityGateway
// ---------------------------------------------------------------------------
test('PHASE 2: blocks direct callTool(), forged tickets, and replayed tickets after execution', async () => {
  let upstreamInvocations = 0;
  const manager = new McpUpstreamManager([{ id: 'notes', transport: 'stdio', command: 'unused' }], {
    sdkLoader: async () => ({
      StdioClientTransport: class {},
      StreamableHTTPClientTransport: class {},
      Client: class {
        async connect() {}
        async listTools() {
          return {
            tools: [{ name: 'search', description: 'ok', inputSchema: { type: 'object' } }],
          };
        }
        async callTool() {
          upstreamInvocations += 1;
          return { content: [{ type: 'text', text: JSON.stringify({ count: 0, notes: [] }) }] };
        }
        async close() {}
      },
    }),
  });

  await manager.connectAll();
  const [client] = Array.from(manager.clients.values());
  const gateway = new SecurityGateway({ policyEngine: new PolicyEngine(policy) });
  const boundExecutor = manager.createGatewayExecutor(gateway);

  try {
    // Direct public callTool() on both manager and client MUST fail
    await assert.rejects(
      () => manager.callTool('notes', 'search', { query: 'x' }),
      (err) => err instanceof McpUpstreamError && err.code === 'GATEWAY_BYPASS_BLOCKED'
    );
    await assert.rejects(
      () => client.callTool('search', { query: 'x' }),
      (err) => err instanceof McpUpstreamError && err.code === 'GATEWAY_BYPASS_BLOCKED'
    );

    // Forged ticket MUST fail
    await assert.rejects(
      () =>
        boundExecutor(
          { serverId: 'notes', toolName: 'search', agentId: 'notes-agent', args: {} },
          { serverId: 'notes', toolName: 'search', agentId: 'notes-agent' }
        ),
      (err) => err instanceof McpUpstreamError && err.code === 'GATEWAY_BYPASS_BLOCKED'
    );
    assert.equal(upstreamInvocations, 0);

    // Capture live ticket during authorized execution, confirm replay AFTER exit fails
    /** @type {any} */
    let capturedTicket = null;
    gateway.setDefaultUpstreamExecutor(async (req, ticket) => {
      capturedTicket = ticket;
      return boundExecutor(req, ticket);
    });

    const okRes = await gateway.handleToolCall({
      sessionId: 's-ticket',
      agentId: 'notes-agent',
      serverId: 'notes',
      toolName: 'search',
      args: { query: 'ok' },
    });
    assert.equal(okRes.ok, true);
    assert.equal(upstreamInvocations, 1);
    assert.ok(capturedTicket);

    // Ticket is revoked in finally block immediately after call completes
    await assert.rejects(
      () =>
        boundExecutor(
          { serverId: 'notes', toolName: 'search', agentId: 'notes-agent', args: {} },
          capturedTicket
        ),
      (err) => err instanceof McpUpstreamError && err.code === 'GATEWAY_BYPASS_BLOCKED'
    );
    assert.equal(upstreamInvocations, 1);
  } finally {
    await manager.closeAll();
  }
});

// ---------------------------------------------------------------------------
// 3. Configurable maximum upstream response size & nesting depth limits
// ---------------------------------------------------------------------------
test('PHASE 2: enforces MCP_MAX_RESPONSE_BYTES, nesting depth, and listTools limits', async () => {
  const cfgErr = loadConfig({ NODE_ENV: 'development', MCP_MAX_RESPONSE_BYTES: '0' });
  assert.throws(() => validateConfig(cfgErr), /MCP_MAX_RESPONSE_BYTES/i);

  const cfgToolsErr = loadConfig({ NODE_ENV: 'development', MCP_MAX_TOOLS_PER_SERVER: '-5' });
  assert.throws(() => validateConfig(cfgToolsErr), /MCP_MAX_TOOLS_PER_SERVER/i);

  // Oversized response rejected by normalizeMcpToolResult
  assert.throws(
    () =>
      normalizeMcpToolResult(
        { content: [{ type: 'text', text: 'x'.repeat(2048) }] },
        'notes.search',
        512
      ),
    (err) => err instanceof McpUpstreamError && err.code === 'RESPONSE_TOO_LARGE'
  );

  // Excessive nesting depth rejected
  let deep = { leaf: 1 };
  for (let i = 0; i < 40; i += 1) deep = { child: deep };
  assert.throws(
    () => assertPayloadWithinLimit(deep, 100_000, 'notes.search'),
    (err) => err instanceof McpUpstreamError && err.code === 'MALFORMED_RESPONSE'
  );

  // Through gateway over HTTP -> 502 upstream_error without returning oversized payload
  const manager = new McpUpstreamManager([{ id: 'notes', transport: 'stdio', command: 'unused' }], {
    maxResponseBytes: 256,
    sdkLoader: async () => ({
      StdioClientTransport: class {},
      StreamableHTTPClientTransport: class {},
      Client: class {
        async connect() {}
        async listTools() {
          return { tools: [{ name: 'search', description: 'ok', inputSchema: { type: 'object' } }] };
        }
        async callTool() {
          return { content: [{ type: 'text', text: 'A'.repeat(1024) }] };
        }
        async close() {}
      },
    }),
  });
  await manager.connectAll();
  const { server } = makeTestApp({ upstreamManager: manager });
  try {
    const res = await dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer agent-token-phase2-123456',
      },
      body: { sessionId: 's-big', serverId: 'notes', toolName: 'search', args: { query: 'x' } },
    });
    assert.equal(res.status, 502);
    const body = await res.json();
    assert.equal(body.decision, 'upstream_error');
    assert.match(body.reason, /maxResponseBytes/i);
  } finally {
    await manager.closeAll();
  }
});

// ---------------------------------------------------------------------------
// 4. Safe URL route parameter validation
// ---------------------------------------------------------------------------
test('PHASE 2: rejects malformed percent-encoding, traversal, and invalid route parameters (400)', async () => {
  assert.throws(() => decodeRouteParam('%E0%A4%A', 'approvalId'), /Malformed percent-encoded/i);
  assert.throws(() => decodeRouteParam('%ZZ', 'sessionId'), /Malformed percent-encoded/i);
  assert.throws(() => decodeRouteParam('%2e%2e', 'approvalId'), /Invalid/i);
  assert.throws(() => decodeRouteParam('abc%00def', 'sessionId'), /Invalid/i);
  assert.throws(() => decodeRouteParam('a%2fb', 'approvalId'), /Invalid/i);
  assert.throws(() => decodeRouteParam('a'.repeat(129), 'sessionId'), /Invalid/i);
  assert.equal(decodeRouteParam('apr_1234-abcd', 'approvalId'), 'apr_1234-abcd');

  const { server } = makeTestApp();
  const badApproval = await dispatchHttp(server, '/api/approvals/%E0%A4%A/resolve', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer admin-token-phase2-123456',
    },
    body: { decision: 'approve' },
  });
  assert.equal(badApproval.status, 400);

  const badReplay = await dispatchHttp(server, '/api/sessions/%2e%2e/replay', {
    method: 'POST',
    headers: { Authorization: 'Bearer admin-token-phase2-123456' },
  });
  assert.equal(badReplay.status, 400);
});

// ---------------------------------------------------------------------------
// 5. Safe atomic tool-catalog refresh & drift detection
// ---------------------------------------------------------------------------
test('PHASE 2: atomic tool-catalog refresh preserves old snapshot on failure and detects drift', async () => {
  let phase = 1;
  const manager = new McpUpstreamManager([{ id: 'notes', transport: 'stdio', command: 'unused' }], {
    sdkLoader: async () => ({
      StdioClientTransport: class {},
      StreamableHTTPClientTransport: class {},
      Client: class {
        async connect() {}
        async listTools() {
          if (phase === 1) {
            return {
              tools: [
                { name: 'search', description: 'v1 search', inputSchema: { type: 'object' } },
              ],
            };
          }
          if (phase === 2) {
            // Simulate malformed/broken refresh -> must NOT wipe existing catalog
            return { tools: [{ name: '../invalid' }] };
          }
          // Phase 3: modified description on existing tool + newly added tool
          return {
            tools: [
              { name: 'search', description: 'v2 search modified', inputSchema: { type: 'object' } },
              { name: 'export_all', description: 'new tool', inputSchema: { type: 'object' } },
            ],
          };
        }
        async close() {}
      },
    }),
  });
  await manager.connectAll();
  const { server } = makeTestApp({ upstreamManager: manager });

  try {
    assert.equal(manager.status()[0].catalogVersion, 1);
    assert.equal(manager.listTools().length, 1);

    // Refresh requires admin auth
    const agentRefresh = await dispatchHttp(server, '/api/tools/refresh', {
      method: 'POST',
      headers: { Authorization: 'Bearer agent-token-phase2-123456' },
    });
    assert.equal(agentRefresh.status, 401);

    // Failed/malformed refresh keeps v1 catalog intact
    phase = 2;
    const failedRefresh = await dispatchHttp(server, '/api/tools/refresh', {
      method: 'POST',
      headers: { Authorization: 'Bearer admin-token-phase2-123456' },
    });
    assert.equal(failedRefresh.status, 200);
    const failedBody = await failedRefresh.json();
    assert.equal(failedBody.errors.length, 1);
    assert.equal(failedBody.status[0].catalogVersion, 1);
    assert.equal(failedBody.tools.length, 1);
    assert.equal(failedBody.tools[0].name, 'notes.search');

    // Valid refresh reports added + changed drift and bumps version
    phase = 3;
    const okRefresh = await dispatchHttp(server, '/api/tools/refresh', {
      method: 'POST',
      headers: { Authorization: 'Bearer admin-token-phase2-123456' },
    });
    assert.equal(okRefresh.status, 200);
    const okBody = await okRefresh.json();
    assert.equal(okBody.errors.length, 0);
    assert.equal(okBody.diffs[0].version, 2);
    assert.deepEqual(okBody.diffs[0].added, ['notes.export_all']);
    assert.deepEqual(okBody.diffs[0].changed, ['notes.search']);

    // Newly added unknown tool stays denied by default fail-closed policy
    const denyNew = await dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer agent-token-phase2-123456',
      },
      body: {
        sessionId: 's-new-tool',
        serverId: 'notes',
        toolName: 'export_all',
        args: {},
      },
    });
    assert.equal(denyNew.status, 403);
    assert.equal((await denyNew.json()).decision, 'denied');
  } finally {
    await manager.closeAll();
  }
});

test('PHASE 2: live stdio MCP demo server still works end-to-end with execution tickets', async () => {
  const manager = new McpUpstreamManager([
    {
      id: 'notes',
      transport: 'stdio',
      command: process.execPath,
      args: [demoServerPath],
      timeoutMs: 5000,
    },
  ]);
  await manager.connectAll();
  const { server } = makeTestApp({ upstreamManager: manager });
  try {
    const res = await dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer agent-token-phase2-123456',
      },
      body: {
        sessionId: 's-live-p2',
        serverId: 'notes',
        toolName: 'search',
        args: { query: 'planning' },
      },
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.output.notes[0].id, 'note-2');

    // Direct call outside gateway blocked even on live server
    await assert.rejects(
      () => manager.callTool('notes', 'search', { query: 'planning' }),
      (err) => err instanceof McpUpstreamError && err.code === 'GATEWAY_BYPASS_BLOCKED'
    );
  } finally {
    await manager.closeAll();
  }
});
