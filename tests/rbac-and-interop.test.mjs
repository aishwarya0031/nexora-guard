import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';
const gatewayRequire = createRequire(new URL('../apps/gateway/package.json', import.meta.url));
const { Client } = await import(pathToFileURL(gatewayRequire.resolve('@modelcontextprotocol/sdk/client/index.js')).href);
const { StdioClientTransport } = await import(pathToFileURL(gatewayRequire.resolve('@modelcontextprotocol/sdk/client/stdio.js')).href);
import { createAuthenticatorFromMaps } from '../apps/gateway/src/auth.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { InMemoryAuditStore, verifyAuditChain } from '../apps/gateway/src/audit.mjs';
import { ApprovalInbox } from '../apps/gateway/src/approvals.mjs';
import { SessionRecorder } from '../apps/gateway/src/replay.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';
import { createGatewayServer } from '../apps/gateway/src/server.mjs';
import { McpUpstreamError, McpUpstreamManager } from '../apps/gateway/src/mcp-client.mjs';
import { startDemoHttpMcpServer } from '../apps/gateway/src/demo-http-mcp-server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const demoStdioPath = path.resolve(__dirname, '../apps/gateway/src/demo-mcp-server.mjs');
const proxyModulePath = path.resolve(__dirname, '../apps/gateway/src/mcp-proxy.mjs');
const gatewayModulePath = path.resolve(__dirname, '../apps/gateway/src/gateway.mjs');
const policyModulePath = path.resolve(__dirname, '../apps/gateway/src/policy.mjs');
const authModulePath = path.resolve(__dirname, '../apps/gateway/src/auth.mjs');
const mcpClientModulePath = path.resolve(__dirname, '../apps/gateway/src/mcp-client.mjs');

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
    const chunks = [];
    const res = {
      setHeader() {},
      writeHead(code) {
        status = code;
      },
      end(chunk) {
        if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({ status, text, json: async () => JSON.parse(text) });
      },
    };
    server.emit('request', req, res);
  });
}

// ---------------------------------------------------------------------------
// PRIORITY 1: Agent-Specific RBAC (no permission inheritance, no body spoofing)
// ---------------------------------------------------------------------------
test('RBAC: allows authorized agent, denies unauthorized/unknown agents, prevents inheritance and body spoofing', async () => {
  const rbacPolicy = {
    version: '1.0.0',
    defaultAction: 'deny',
    defaultRiskLevel: 'high',
    defaultRateLimit: { maxRequests: 30, windowSeconds: 60 },
    rules: [
      {
        server: 'notes',
        tool: 'search',
        agents: ['notes-agent'],
        action: 'allow',
        riskLevel: 'low',
      },
      {
        server: 'billing',
        tool: 'get_invoice',
        agents: ['billing-agent'],
        action: 'allow',
        riskLevel: 'low',
      },
      // Shared rule overridden by agent-specific deny below
      {
        server: 'wiki',
        tool: 'lookup',
        action: 'allow',
        riskLevel: 'low',
      },
      {
        server: 'wiki',
        tool: 'lookup',
        agents: ['billing-agent'],
        action: 'deny',
        riskLevel: 'high',
        reason: 'billing-agent explicitly denied wiki lookup',
      },
      // Empty agents array must match nobody (fail-closed)
      {
        server: 'admin',
        tool: 'reset',
        agents: [],
        action: 'allow',
        riskLevel: 'critical',
      },
    ],
  };

  const authenticator = createAuthenticatorFromMaps({
    agents: {
      'notes-agent': 'notes-agent-token-123456',
      'billing-agent': 'billing-agent-token-123456',
    },
    admins: { alice: 'admin-alice-token-123456' },
  });
  const policyEngine = new PolicyEngine(rbacPolicy);
  const auditStore = new InMemoryAuditStore();
  const upstreamManager = new McpUpstreamManager(
    [{ id: 'notes', transport: 'stdio', command: 'unused' }],
    {
      sdkLoader: async () => ({
        StdioClientTransport: class {},
        StreamableHTTPClientTransport: class {},
        Client: class {
          async connect() {}
          async listTools() {
            return {
              tools: [
                { name: 'search', description: 'notes', inputSchema: { type: 'object' } },
              ],
            };
          }
          async callTool() {
            return { content: [{ type: 'text', text: JSON.stringify({ ok: true }) }] };
          }
          async close() {}
        },
      }),
    }
  );
  await upstreamManager.connectAll();

  const gateway = new SecurityGateway({ policyEngine, auditStore });
  gateway.setDefaultUpstreamExecutor(upstreamManager.createGatewayExecutor(gateway));
  const server = createGatewayServer({
    config: {
      nodeEnv: 'test',
      isProduction: false,
      allowInsecureDevAuth: false,
      requirePersistence: false,
      allowedOrigins: [],
      upstreamMode: 'mcp',
    },
    policy: rbacPolicy,
    policyEngine,
    authenticator,
    auditStore,
    approvalInbox: new ApprovalInbox(),
    sessionRecorder: new SessionRecorder(),
    gateway,
    upstreamManager,
  });

  try {
    // 1. Authorized agent succeeds
    const allowedRes = await dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer notes-agent-token-123456' },
      body: { sessionId: 'rbac-1', serverId: 'notes', toolName: 'search', args: { query: 'hi' } },
    });
    assert.equal(allowedRes.status, 200);
    assert.equal((await allowedRes.json()).decision, 'allowed');

    // 2. Unauthorized agent cannot inherit notes-agent permissions
    const unauthToolRes = await dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer billing-agent-token-123456' },
      body: { sessionId: 'rbac-2', serverId: 'notes', toolName: 'search', args: { query: 'hi' } },
    });
    assert.equal(unauthToolRes.status, 403);
    assert.equal((await unauthToolRes.json()).decision, 'denied');

    // 3. Unknown agent token rejected (401)
    const unknownRes = await dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer unknown-agent-token-000000' },
      body: { sessionId: 'rbac-3', serverId: 'notes', toolName: 'search', args: { query: 'hi' } },
    });
    assert.equal(unknownRes.status, 401);

    // 4. Conflicting body.agentId spoofing rejected (403)
    const spoofRes = await dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer billing-agent-token-123456' },
      body: {
        sessionId: 'rbac-4',
        agentId: 'notes-agent',
        serverId: 'notes',
        toolName: 'search',
        args: { query: 'hi' },
      },
    });
    assert.equal(spoofRes.status, 403);
    assert.match((await spoofRes.json()).error, /does not match authenticated agent/i);

    // 5. Agent-specific deny overrides shared allow rule
    assert.equal(
      policyEngine.evaluate({ serverId: 'wiki', toolName: 'lookup', agentId: 'notes-agent' }).action,
      'allow'
    );
    assert.equal(
      policyEngine.evaluate({ serverId: 'wiki', toolName: 'lookup', agentId: 'billing-agent' }).action,
      'deny'
    );

    // 6. Empty agents: [] rule matches nobody (falls through to default deny)
    assert.equal(
      policyEngine.evaluate({ serverId: 'admin', toolName: 'reset', agentId: 'notes-agent' }).action,
      'deny'
    );

    // 7. GET /api/tools filters per verified agent identity
    const notesTools = await dispatchHttp(server, '/api/tools', {
      headers: { Authorization: 'Bearer notes-agent-token-123456' },
    });
    assert.equal((await notesTools.json()).tools.length, 1);

    const billingTools = await dispatchHttp(server, '/api/tools', {
      headers: { Authorization: 'Bearer billing-agent-token-123456' },
    });
    assert.equal((await billingTools.json()).tools.length, 0);

    // 8. Malformed agents array fails closed at PolicyEngine construction
    assert.throws(
      () =>
        new PolicyEngine({
          ...rbacPolicy,
          rules: [{ server: 'x', tool: 'y', agents: 'notes-agent', action: 'allow', riskLevel: 'low' }],
        }),
      /agents.*array/i
    );
  } finally {
    await upstreamManager.closeAll();
  }
});

// ---------------------------------------------------------------------------
// PRIORITY 2: Live Streamable HTTP MCP Interoperability
// ---------------------------------------------------------------------------
test('LIVE STREAMABLE HTTP MCP: discovers tools, enforces auth, RBAC, quarantine, approvals, default-deny, and audit chain', async () => {
  const wikiServer = await startDemoHttpMcpServer({ host: '127.0.0.1', port: 0 });
  const wikiPolicy = {
    version: '1.0.0',
    defaultAction: 'deny',
    defaultRiskLevel: 'high',
    defaultRateLimit: { maxRequests: 30, windowSeconds: 60 },
    rules: [
      {
        server: 'wiki',
        tool: 'lookup',
        agents: ['wiki-agent'],
        action: 'allow',
        riskLevel: 'low',
        redactOutput: true,
        scanOutputForInjection: true,
        quarantineOnHighInjection: true,
      },
      {
        server: 'wiki',
        tool: 'delete_*',
        agents: ['wiki-agent'],
        action: 'require_approval',
        riskLevel: 'critical',
      },
    ],
  };

  const upstreamManager = new McpUpstreamManager([
    {
      id: 'wiki',
      transport: 'streamable_http',
      url: wikiServer.url,
      timeoutMs: 5000,
    },
  ]);

  const auditStore = new InMemoryAuditStore();
  const policyEngine = new PolicyEngine(wikiPolicy);
  const authenticator = createAuthenticatorFromMaps({
    agents: {
      'wiki-agent': 'wiki-agent-secret-123456',
      'other-agent': 'other-agent-secret-123456',
    },
    admins: { alice: 'admin-alice-secret-123456' },
  });
  const gateway = new SecurityGateway({ policyEngine, auditStore });
  gateway.setDefaultUpstreamExecutor(upstreamManager.createGatewayExecutor(gateway));
  const server = createGatewayServer({
    config: {
      nodeEnv: 'test',
      isProduction: false,
      allowInsecureDevAuth: false,
      requirePersistence: false,
      allowedOrigins: [],
      upstreamMode: 'mcp',
    },
    policy: wikiPolicy,
    policyEngine,
    authenticator,
    auditStore,
    approvalInbox: gateway.approvalInbox,
    sessionRecorder: gateway.sessionRecorder,
    gateway,
    upstreamManager,
  });

  try {
    const discovered = await upstreamManager.connectAll();
    assert.deepEqual(
      discovered.map((t) => t.name).sort(),
      ['wiki.delete_page', 'wiki.lookup']
    );

    // Authorized lookup succeeds
    const okRes = await dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer wiki-agent-secret-123456' },
      body: { sessionId: 'http-mcp-1', serverId: 'wiki', toolName: 'lookup', args: { query: 'architecture' } },
    });
    assert.equal(okRes.status, 200);
    const okBody = await okRes.json();
    assert.equal(okBody.output.pages[0].id, 'wiki-1');

    // Unauthorized agent denied by RBAC (own sessionId — cross-agent session writes are rejected)
    const deniedAgent = await dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer other-agent-secret-123456' },
      body: { sessionId: 'http-mcp-other', serverId: 'wiki', toolName: 'lookup', args: { query: 'architecture' } },
    });
    assert.equal(deniedAgent.status, 403);
    assert.equal((await deniedAgent.json()).decision, 'denied');

    // Canary page strictly quarantined (403, blocked_guardrail, zero preview/secret)
    const canaryRes = await dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer wiki-agent-secret-123456' },
      body: { sessionId: 'http-mcp-1', serverId: 'wiki', toolName: 'lookup', args: { query: 'canary' } },
    });
    assert.equal(canaryRes.status, 403);
    assert.equal(canaryRes.text.includes('sk-proj-HttpCanaryFixture000000000000000000'), false);
    assert.equal(canaryRes.text.includes('sanitizedPreview'), false);
    const canaryBody = await canaryRes.json();
    assert.equal(canaryBody.decision, 'blocked_guardrail');
    assert.equal(canaryBody.quarantined, true);
    assert.equal(canaryBody.output, undefined);

    // Mutating tool queued for approval (202)
    const delRes = await dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer wiki-agent-secret-123456' },
      body: { sessionId: 'http-mcp-1', serverId: 'wiki', toolName: 'delete_page', args: { id: 'wiki-1' } },
    });
    assert.equal(delRes.status, 202);
    assert.equal((await delRes.json()).decision, 'pending_approval');

    // Invalid token rejected (401)
    const badTok = await dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer bad' },
      body: { sessionId: 'http-mcp-1', serverId: 'wiki', toolName: 'lookup', args: { query: 'x' } },
    });
    assert.equal(badTok.status, 401);

    // Audit hash chain verified intact across HTTP MCP calls
    const allLogs = await auditStore.allOrdered();
    assert.equal(verifyAuditChain(allLogs).valid, true);
    assert.equal(JSON.stringify(allLogs).includes('sk-proj-HttpCanaryFixture000000000000000000'), false);
  } finally {
    await upstreamManager.closeAll();
    await wikiServer.close();
  }
});

test('LIVE STREAMABLE HTTP MCP: handles connection failure, timeout, and malformed HTTP response safely', async () => {
  // 1. Connection failure against closed port
  const unusedServer = http.createServer();
  await new Promise((resolve) => unusedServer.listen(0, '127.0.0.1', resolve));
  const closedPort = unusedServer.address().port;
  await new Promise((resolve) => unusedServer.close(resolve));

  const deadClient = new McpUpstreamManager([
    { id: 'dead', transport: 'streamable_http', url: `http://127.0.0.1:${closedPort}/mcp`, timeoutMs: 1000 },
  ]);
  await assert.rejects(
    () => deadClient.connectAll(),
    (err) => err instanceof McpUpstreamError && err.code === 'CONNECTION_FAILED'
  );

  // 2. Slow server triggers TIMEOUT on connect
  const slowServer = http.createServer((_req, res) => {
    setTimeout(() => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
    }, 300);
  });
  await new Promise((resolve) => slowServer.listen(0, '127.0.0.1', resolve));
  const slowPort = slowServer.address().port;

  // 3. Malformed non-JSON server
  const badServer = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('<<<not-json>>>');
  });
  await new Promise((resolve) => badServer.listen(0, '127.0.0.1', resolve));
  const badPort = badServer.address().port;

  try {
    const slowManager = new McpUpstreamManager([
      { id: 'slow', transport: 'streamable_http', url: `http://127.0.0.1:${slowPort}/mcp`, timeoutMs: 60 },
    ]);
    await assert.rejects(
      () => slowManager.connectAll(),
      (err) => err instanceof McpUpstreamError && err.code === 'TIMEOUT'
    );

    const badManager = new McpUpstreamManager([
      { id: 'bad', transport: 'streamable_http', url: `http://127.0.0.1:${badPort}/mcp`, timeoutMs: 1000 },
    ]);
    await assert.rejects(
      () => badManager.connectAll(),
      (err) => err instanceof McpUpstreamError && ['CONNECTION_FAILED', 'DISCOVERY_FAILED', 'MALFORMED_RESPONSE'].includes(err.code)
    );
  } finally {
    slowServer.closeIdleConnections?.();
    badServer.closeIdleConnections?.();
    await Promise.all([
      new Promise((resolve) => slowServer.close(resolve)),
      new Promise((resolve) => badServer.close(resolve)),
    ]);
  }
});

// ---------------------------------------------------------------------------
// PRIORITY 3: Independent External MCP Client -> startMcpStdioProxy() -> demo-mcp-server.mjs
// ---------------------------------------------------------------------------
test('LIVE EXTERNAL MCP CLIENT: connects to startMcpStdioProxy() over stdio and enforces gateway controls across two hops', async () => {
  const proxyBootstrap = `
    import { startMcpStdioProxy } from ${JSON.stringify(proxyModulePath)};
    import { McpUpstreamManager } from ${JSON.stringify(mcpClientModulePath)};
    import { SecurityGateway } from ${JSON.stringify(gatewayModulePath)};
    import { PolicyEngine } from ${JSON.stringify(policyModulePath)};
    import { createAuthenticatorFromMaps } from ${JSON.stringify(authModulePath)};

    const policy = {
      version: '1.0.0',
      defaultAction: 'deny',
      defaultRiskLevel: 'high',
      defaultRateLimit: { maxRequests: 30, windowSeconds: 60 },
      rules: [
        { server: 'notes', tool: 'search', agents: ['ext-agent'], action: 'allow', riskLevel: 'low', redactOutput: true, scanOutputForInjection: true, quarantineOnHighInjection: true },
        { server: 'notes', tool: 'delete_*', agents: ['ext-agent'], action: 'require_approval', riskLevel: 'critical' },
      ],
    };

    const authenticator = createAuthenticatorFromMaps({
      agents: { 'ext-agent': process.env.TEST_AGENT_TOKEN },
    });
    const upstreamManager = new McpUpstreamManager([
      { id: 'notes', transport: 'stdio', command: process.execPath, args: [${JSON.stringify(demoStdioPath)}], timeoutMs: 5000 },
    ]);
    await upstreamManager.connectAll();

    // Verify direct bypass inside proxy process is blocked
    try {
      await upstreamManager.callTool('notes', 'search', { query: 'onboarding' });
      process.exit(42);
    } catch (err) {
      if (err?.code !== 'GATEWAY_BYPASS_BLOCKED') process.exit(43);
    }

    const gateway = new SecurityGateway({ policyEngine: new PolicyEngine(policy) });
    await startMcpStdioProxy({
      gateway,
      authenticator,
      agentToken: process.env.TEST_AGENT_TOKEN,
      upstreamManager,
    });
    process.stdin.on('end', () => {
      upstreamManager.closeAll().finally(() => process.exit(0));
    });
  `;

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: ['--input-type=module', '-e', proxyBootstrap],
    env: {
      PATH: process.env.PATH || '',
      HOME: process.env.HOME || '',
      TEST_AGENT_TOKEN: 'external-mcp-test-token-123456',
    },
    stderr: 'pipe',
  });
  transport.stderr?.on('data', () => {});

  const client = new Client(
    { name: 'independent-mcp-client', version: '0.1.0' },
    { capabilities: {} }
  );

  try {
    await client.connect(transport);

    // 1. Discover tools through proxy
    const listed = await client.listTools();
    assert.deepEqual(
      listed.tools.map((t) => t.name).sort(),
      ['notes.delete_note', 'notes.search']
    );

    // 2. Authorized read-only call
    const searchRes = await client.callTool({
      name: 'notes.search',
      arguments: { query: 'onboarding' },
    });
    assert.equal(Boolean(searchRes.isError), false);
    const parsedSearch = JSON.parse(searchRes.content[0].text);
    assert.equal(parsedSearch.notes[0].id, 'note-1');

    // 3. Canary strictly quarantined (generic error, no preview, no secret)
    const canaryRes = await client.callTool({
      name: 'notes.search',
      arguments: { query: 'canary' },
    });
    assert.equal(canaryRes.isError, true);
    const canaryText = canaryRes.content[0].text;
    assert.match(canaryText, /blocked_guardrail/);
    assert.equal(canaryText.includes('sk-proj-DemoFixtureKey000000000000000000'), false);
    assert.equal(canaryText.includes('sanitizedPreview'), false);

    // 4. Destructive call paused for approval (never executes upstream)
    const delRes = await client.callTool({
      name: 'notes.delete_note',
      arguments: { id: 'note-1' },
    });
    assert.equal(delRes.isError, true);
    assert.match(delRes.content[0].text, /pending_approval/);

    // 5. Spoofed _meta.agentId rejected
    const spoofRes = await client.callTool({
      name: 'notes.search',
      arguments: { query: 'onboarding' },
      _meta: { agentId: 'other-agent' },
    });
    assert.equal(spoofRes.isError, true);
    assert.match(spoofRes.content[0].text, /FORBIDDEN/);

    // 6. Unknown tool denied by default
    const unknownRes = await client.callTool({
      name: 'notes.export_all',
      arguments: {},
    });
    assert.equal(unknownRes.isError, true);
    assert.match(unknownRes.content[0].text, /denied/);
  } finally {
    await client.close().catch(() => {});
  }
});
