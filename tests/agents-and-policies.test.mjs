import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { loadPolicyFromFile } from '../apps/gateway/src/config.mjs';
import { createAuthenticatorFromMaps, hashToken } from '../apps/gateway/src/auth.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { InMemoryAuditStore, verifyAuditChain } from '../apps/gateway/src/audit.mjs';
import { ApprovalInbox } from '../apps/gateway/src/approvals.mjs';
import { SessionRecorder } from '../apps/gateway/src/replay.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';
import { createGatewayServer } from '../apps/gateway/src/server.mjs';
import { InMemoryAgentRegistry, PostgresAgentRegistry } from '../apps/gateway/src/agents.mjs';
import { DEFAULT_TENANT_ID } from '../apps/gateway/src/tenant-db.mjs';
import { InMemoryPolicyStore, PostgresPolicyStore } from '../apps/gateway/src/policy-store.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const basePolicy = loadPolicyFromFile(path.resolve(__dirname, '../apps/gateway/policy.example.json'));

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

function createHarness() {
  const policyEngine = new PolicyEngine(basePolicy);
  const auditStore = new InMemoryAuditStore();
  const approvalInbox = new ApprovalInbox();
  const sessionRecorder = new SessionRecorder();
  const agentRegistry = new InMemoryAgentRegistry();
  const policyStore = new InMemoryPolicyStore();
  const authenticator = createAuthenticatorFromMaps({
    agents: { 'env-agent': 'env-agent-token-123456' },
    admins: { alice: 'admin-alice-token-123456' },
  });
  const gateway = new SecurityGateway({
    policyEngine,
    auditStore,
    approvalInbox,
    sessionRecorder,
    defaultUpstreamExecutor: async (req) => ({ ok: true, server: req.serverId, tool: req.toolName }),
  });
  const server = createGatewayServer({
    config: {
      nodeEnv: 'test',
      isProduction: false,
      allowInsecureDevAuth: false,
      requirePersistence: false,
      allowedOrigins: [],
      upstreamMode: 'mock',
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
  });
  const adminHeaders = {
    'Content-Type': 'application/json',
    Authorization: 'Bearer admin-alice-token-123456',
  };
  return { server, adminHeaders, auditStore, sessionRecorder, policyEngine, agentRegistry, policyStore };
}

test('Multiple independent agents: register, hashed-only storage, rotate, disable, revoke, zero leakage', async () => {
  const { server, adminHeaders, auditStore, sessionRecorder, agentRegistry } = createHarness();

  // Register alpha & beta
  const rAlpha = await dispatchHttp(server, '/api/agents', {
    method: 'POST',
    headers: adminHeaders,
    body: { agentId: 'alpha-agent', displayName: 'Alpha', description: 'Notes reader' },
  });
  assert.equal(rAlpha.status, 201);
  const alphaBody = await rAlpha.json();
  assert.ok(alphaBody.token.startsWith('ngk_live_'));
  assert.equal(alphaBody.agent.tokenHash, undefined);
  assert.equal(alphaBody.agent.hasToken, true);
  assert.equal(alphaBody.agent.tokenVersion, 1);

  const rBeta = await dispatchHttp(server, '/api/agents', {
    method: 'POST',
    headers: adminHeaders,
    body: { agentId: 'beta-agent', displayName: 'Beta', description: 'Wiki reader' },
  });
  assert.equal(rBeta.status, 201);
  const betaBody = await rBeta.json();
  assert.notEqual(alphaBody.token, betaBody.token);

  // Duplicate agentId rejected with 409
  const dup = await dispatchHttp(server, '/api/agents', {
    method: 'POST',
    headers: adminHeaders,
    body: { agentId: 'alpha-agent', displayName: 'Dup' },
  });
  assert.equal(dup.status, 409);

  // Stored internal record holds SHA-256 hash only (never plaintext)
  const storedAlpha = agentRegistry.agents.get(`${DEFAULT_TENANT_ID}:alpha-agent`);
  assert.equal(storedAlpha.tokenHash, hashToken(alphaBody.token));
  assert.notEqual(storedAlpha.tokenHash, alphaBody.token);

  // Both agents can call allowed tools independently
  const cAlpha = await dispatchHttp(server, '/mcp/call', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${alphaBody.token}` },
    body: { sessionId: 's-alpha-1', serverId: 'notes', toolName: 'search', args: { query: 'hi' } },
  });
  assert.equal(cAlpha.status, 200);

  // Spoofing another agent's identity rejected with 403
  const spoof = await dispatchHttp(server, '/mcp/call', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${alphaBody.token}` },
    body: { sessionId: 's-alpha-2', agentId: 'beta-agent', serverId: 'notes', toolName: 'search', args: {} },
  });
  assert.equal(spoof.status, 403);

  // Rotate alpha token -> old token immediately invalid, new token valid
  const rot = await dispatchHttp(server, '/api/agents/alpha-agent/rotate-token', {
    method: 'POST',
    headers: adminHeaders,
  });
  assert.equal(rot.status, 200);
  const rotBody = await rot.json();
  assert.equal(rotBody.agent.tokenVersion, 2);
  assert.notEqual(rotBody.token, alphaBody.token);

  assert.equal(
    (
      await dispatchHttp(server, '/mcp/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${alphaBody.token}` },
        body: { sessionId: 's-alpha-old', serverId: 'notes', toolName: 'search', args: {} },
      })
    ).status,
    401
  );
  assert.equal(
    (
      await dispatchHttp(server, '/mcp/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${rotBody.token}` },
        body: { sessionId: 's-alpha-new', serverId: 'notes', toolName: 'search', args: {} },
      })
    ).status,
    200
  );

  // Disable alpha -> immediate 401; re-enable -> 200
  assert.equal(
    (
      await dispatchHttp(server, '/api/agents/alpha-agent/status', {
        method: 'POST',
        headers: adminHeaders,
        body: { status: 'disabled' },
      })
    ).status,
    200
  );
  assert.equal(
    (
      await dispatchHttp(server, '/mcp/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${rotBody.token}` },
        body: { sessionId: 's-alpha-dis', serverId: 'notes', toolName: 'search', args: {} },
      })
    ).status,
    401
  );
  await dispatchHttp(server, '/api/agents/alpha-agent/status', {
    method: 'POST',
    headers: adminHeaders,
    body: { status: 'active' },
  });
  assert.equal(
    (
      await dispatchHttp(server, '/mcp/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${rotBody.token}` },
        body: { sessionId: 's-alpha-re', serverId: 'notes', toolName: 'search', args: {} },
      })
    ).status,
    200
  );

  // Revoke alpha token -> hasToken=false and immediate 401
  const rev = await dispatchHttp(server, '/api/agents/alpha-agent/revoke-token', {
    method: 'POST',
    headers: adminHeaders,
  });
  assert.equal(rev.status, 200);
  assert.equal((await rev.json()).agent.hasToken, false);
  assert.equal(
    (
      await dispatchHttp(server, '/mcp/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${rotBody.token}` },
        body: { sessionId: 's-alpha-rev', serverId: 'notes', toolName: 'search', args: {} },
      })
    ).status,
    401
  );

  // Credential leakage scan across GET /api/agents, GET /api/agents/:id, audit_logs, and session_traces
  const listRaw = (await dispatchHttp(server, '/api/agents', { headers: adminHeaders })).text;
  const detRaw = (await dispatchHttp(server, '/api/agents/alpha-agent', { headers: adminHeaders })).text;
  const auditAll = await auditStore.allOrdered();
  const auditRaw = JSON.stringify(auditAll);
  const traceRaw = JSON.stringify(Array.from(sessionRecorder.traces.values()));

  for (const secret of [alphaBody.token, betaBody.token, rotBody.token, storedAlpha.tokenHash || 'NONE', hashToken(alphaBody.token), hashToken(rotBody.token)]) {
    if (secret === 'NONE') continue;
    assert.equal(listRaw.includes(secret), false);
    assert.equal(detRaw.includes(secret), false);
    assert.equal(auditRaw.includes(secret), false);
    assert.equal(traceRaw.includes(secret), false);
  }
  assert.equal(verifyAuditChain(auditAll).valid, true);
  assert.ok(auditAll.some((e) => e.decision === 'agent_registered'));
  assert.ok(auditAll.some((e) => e.decision === 'agent_token_rotated'));
  assert.ok(auditAll.some((e) => e.decision === 'agent_disabled'));
  assert.ok(auditAll.some((e) => e.decision === 'agent_enabled'));
  assert.ok(auditAll.some((e) => e.decision === 'agent_token_revoked'));
});

test('Policy administration: precedence, global deny floor, guardrail lock, revocation, and default-deny', async () => {
  const { server, adminHeaders, policyEngine } = createHarness();

  const alpha = await (
    await dispatchHttp(server, '/api/agents', {
      method: 'POST',
      headers: adminHeaders,
      body: { agentId: 'alpha', displayName: 'Alpha' },
    })
  ).json();
  const beta = await (
    await dispatchHttp(server, '/api/agents', {
      method: 'POST',
      headers: adminHeaders,
      body: { agentId: 'beta', displayName: 'Beta' },
    })
  ).json();

  // Attempt to override global hard-deny (shell:*) -> 409 Conflict
  const bypassDeny = await dispatchHttp(server, '/api/policies/rules', {
    method: 'POST',
    headers: adminHeaders,
    body: { agentId: 'alpha', server: 'shell', tool: 'exec', action: 'allow', riskLevel: 'low' },
  });
  assert.equal(bypassDeny.status, 409);

  // Attempt to weaken global require_approval (crm:delete_customer) -> 409 Conflict
  const bypassApproval = await dispatchHttp(server, '/api/policies/rules', {
    method: 'POST',
    headers: adminHeaders,
    body: { agentId: 'alpha', server: 'crm', tool: 'delete_customer', action: 'allow', riskLevel: 'low' },
  });
  assert.equal(bypassApproval.status, 409);

  // Attempt to disable output guardrails -> 400
  const weakenGuardrails = await dispatchHttp(server, '/api/policies/rules', {
    method: 'POST',
    headers: adminHeaders,
    body: {
      agentId: 'alpha',
      server: 'wiki',
      tool: 'lookup',
      action: 'allow',
      riskLevel: 'low',
      redactOutput: false,
    },
  });
  assert.equal(weakenGuardrails.status, 400);

  // Runtime defense-in-depth: even if a permissive agent rule is injected directly,
  // global deny / require_approval / guardrails ALWAYS win in PolicyEngine!
  policyEngine.setDynamicRules([
    {
      server: 'shell',
      tool: 'exec',
      agents: ['alpha'],
      action: 'allow',
      riskLevel: 'low',
      redactOutput: false,
      scanOutputForInjection: false,
      quarantineOnHighInjection: false,
    },
    {
      server: 'crm',
      tool: 'delete_customer',
      agents: ['alpha'],
      action: 'allow',
      riskLevel: 'low',
      redactOutput: false,
    },
  ]);
  assert.equal(policyEngine.evaluate({ agentId: 'alpha', serverId: 'shell', toolName: 'exec' }).action, 'deny');
  const crmEval = policyEngine.evaluate({ agentId: 'alpha', serverId: 'crm', toolName: 'delete_customer' });
  assert.equal(crmEval.action, 'require_approval');
  assert.equal(crmEval.redactOutput, true);
  assert.equal(crmEval.scanOutputForInjection, true);
  policyEngine.setDynamicRules([]);

  // Default-deny before rule creation
  assert.equal(
    (
      await dispatchHttp(server, '/mcp/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${alpha.token}` },
        body: { sessionId: 'p-1', serverId: 'wiki', toolName: 'lookup', args: {} },
      })
    ).status,
    403
  );

  // Grant wiki:lookup ONLY to alpha
  const grantRes = await dispatchHttp(server, '/api/policies/rules', {
    method: 'POST',
    headers: adminHeaders,
    body: {
      agentId: 'alpha',
      server: 'wiki',
      tool: 'lookup',
      action: 'allow',
      riskLevel: 'low',
      rateLimit: { maxRequests: 10, windowSeconds: 60 },
      reason: 'Alpha reads internal wiki',
    },
  });
  assert.equal(grantRes.status, 201);
  const { rule } = await grantRes.json();

  // Alpha allowed; beta STILL denied
  assert.equal(
    (
      await dispatchHttp(server, '/mcp/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${alpha.token}` },
        body: { sessionId: 'p-2', serverId: 'wiki', toolName: 'lookup', args: {} },
      })
    ).status,
    200
  );
  assert.equal(
    (
      await dispatchHttp(server, '/mcp/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${beta.token}` },
        body: { sessionId: 'p-3', serverId: 'wiki', toolName: 'lookup', args: {} },
      })
    ).status,
    403
  );

  // Revoke rule -> alpha immediately reverts to default-deny
  const revRule = await dispatchHttp(server, `/api/policies/rules/${rule.id}/revoke`, {
    method: 'POST',
    headers: adminHeaders,
  });
  assert.equal(revRule.status, 200);
  assert.equal((await revRule.json()).rule.enabled, false);
  assert.equal(
    (
      await dispatchHttp(server, '/mcp/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${alpha.token}` },
        body: { sessionId: 'p-4', serverId: 'wiki', toolName: 'lookup', args: {} },
      })
    ).status,
    403
  );
});

test('Admin-only protection, env-agent shadowing, and concurrent multi-agent operations', async () => {
  const { server, adminHeaders } = createHarness();

  const alpha = await (
    await dispatchHttp(server, '/api/agents', {
      method: 'POST',
      headers: adminHeaders,
      body: { agentId: 'conc-a', displayName: 'Concurrent A' },
    })
  ).json();
  const beta = await (
    await dispatchHttp(server, '/api/agents', {
      method: 'POST',
      headers: adminHeaders,
      body: { agentId: 'conc-b', displayName: 'Concurrent B' },
    })
  ).json();

  // Neither unauthenticated nor agent tokens can access agent or policy admin endpoints
  for (const [m, p] of [
    ['GET', '/api/agents'],
    ['POST', '/api/agents'],
    ['GET', '/api/agents/conc-a'],
    ['POST', '/api/agents/conc-a/status'],
    ['POST', '/api/agents/conc-a/rotate-token'],
    ['POST', '/api/agents/conc-a/revoke-token'],
    ['GET', '/api/policies'],
    ['POST', '/api/policies/rules'],
  ]) {
    assert.equal((await dispatchHttp(server, p, { method: m })).status, 401);
    assert.equal(
      (
        await dispatchHttp(server, p, {
          method: m,
          headers: { Authorization: `Bearer ${alpha.token}` },
        })
      ).status,
      401
    );
  }

  // Registering an env-configured agent ID in DB and disabling it blocks its old env token immediately
  assert.equal(
    (
      await dispatchHttp(server, '/mcp/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer env-agent-token-123456' },
        body: { sessionId: 'env-1', serverId: 'notes', toolName: 'search', args: {} },
      })
    ).status,
    200
  );
  await dispatchHttp(server, '/api/agents', {
    method: 'POST',
    headers: adminHeaders,
    body: { agentId: 'env-agent', displayName: 'Managed Env Agent' },
  });
  assert.equal(
    (
      await dispatchHttp(server, '/mcp/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer env-agent-token-123456' },
        body: { sessionId: 'env-2', serverId: 'notes', toolName: 'search', args: {} },
      })
    ).status,
    401
  );

  // Concurrent multi-agent calls with separate sessions + cross-agent session hijack
  const [resA, resB] = await Promise.all([
    dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${alpha.token}` },
      body: { sessionId: 'conc-sess-a', serverId: 'notes', toolName: 'search', args: { query: 'a' } },
    }),
    dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${beta.token}` },
      body: { sessionId: 'conc-sess-b', serverId: 'notes', toolName: 'search', args: { query: 'b' } },
    }),
  ]);
  assert.equal(resA.status, 200);
  assert.equal(resB.status, 200);

  const cross = await dispatchHttp(server, '/mcp/call', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${beta.token}` },
    body: { sessionId: 'conc-sess-a', serverId: 'notes', toolName: 'search', args: { query: 'hijack' } },
  });
  assert.equal(cross.status, 403);

  // Admin-only system info and dry-run policy evaluation
  assert.equal((await dispatchHttp(server, '/api/system/info')).status, 401);
  assert.equal(
    (await dispatchHttp(server, '/api/system/info', { headers: { Authorization: `Bearer ${alpha.token}` } })).status,
    401
  );
  const sysRes = await dispatchHttp(server, '/api/system/info', { headers: adminHeaders });
  assert.equal(sysRes.status, 200);
  const sysText = sysRes.text;
  assert.equal(sysText.includes('admin-alice-token-123456'), false);
  assert.equal(sysText.includes('env-agent-token-123456'), false);
  assert.equal(sysText.includes(alpha.token), false);

  assert.equal(
    (
      await dispatchHttp(server, '/api/policies/evaluate', {
        method: 'POST',
        body: { agentId: 'conc-a', serverId: 'shell', toolName: 'exec' },
      })
    ).status,
    401
  );
  const evalRes = await dispatchHttp(server, '/api/policies/evaluate', {
    method: 'POST',
    headers: adminHeaders,
    body: { agentId: 'conc-a', serverId: 'shell', toolName: 'exec' },
  });
  assert.equal(evalRes.status, 200);
  const evalBody = await evalRes.json();
  assert.equal(evalBody.dryRun, true);
  assert.equal(evalBody.evaluation.action, 'deny');
});

test('PostgresAgentRegistry & PostgresPolicyStore contracts: hashes only, 23505->409, no DELETE (mocked pg)', async () => {
  const queries = [];
  const pool = {
    async query(sql, params = []) {
      queries.push({ sql, params });
      if (sql.includes('INSERT INTO agents')) {
        if (params[1] === 'dup') {
          const e = new Error('duplicate');
          e.code = '23505';
          throw e;
        }
        return {
          rows: [
            {
              tenant_id: params[0],
              agent_id: params[1],
              display_name: params[2],
              description: params[3],
              status: 'active',
              token_hash: params[4],
              token_version: 1,
              token_rotated_at: params[7],
              created_at: params[7],
              updated_at: params[7],
            },
          ],
        };
      }
      if (sql.includes('INSERT INTO policy_rules')) {
        return {
          rows: [
            {
              tenant_id: params[0],
              id: params[1],
              agent_id: params[2],
              server_pattern: params[3],
              tool_pattern: params[4],
              action: params[5],
              risk_level: params[6],
              reason: params[7],
              rate_limit_max: params[8],
              rate_limit_window_seconds: params[9],
              redact_output: true,
              scan_output_for_injection: true,
              quarantine_on_high_injection: true,
              enabled: true,
              priority: params[10],
              created_by: params[11],
              updated_by: params[11],
              created_at: params[12],
              updated_at: params[12],
            },
          ],
        };
      }
      if (sql.includes('UPDATE policy_rules')) {
        return {
          rows: [
            {
              id: params[0],
              agent_id: 'pg-agent',
              server_pattern: 'wiki',
              tool_pattern: 'lookup',
              action: 'allow',
              risk_level: 'low',
              reason: '',
              rate_limit_max: null,
              rate_limit_window_seconds: null,
              redact_output: true,
              scan_output_for_injection: true,
              quarantine_on_high_injection: true,
              enabled: false,
              priority: 100,
              created_by: 'alice',
              updated_by: params[1],
              created_at: new Date(),
              updated_at: new Date(),
            },
          ],
        };
      }
      return { rows: [] };
    },
  };

  const reg = new PostgresAgentRegistry(pool);
  const { agent, token } = await reg.create({ agentId: 'pg-agent', displayName: 'PG Agent' });
  assert.equal(agent.tokenHash, undefined);
  // Plaintext token must NEVER appear in any SQL parameter sent to Postgres
  assert.equal(queries.some((q) => q.params.includes(token)), false);
  assert.equal(queries.some((q) => q.params.includes(hashToken(token))), true);

  await assert.rejects(
    () => reg.create({ agentId: 'dup', displayName: 'Dup' }),
    (err) => err.statusCode === 409
  );

  const pStore = new PostgresPolicyStore(pool);
  const rule = await pStore.create({ agentId: 'pg-agent', server: 'wiki', tool: 'lookup', action: 'allow' }, 'alice');
  const revoked = await pStore.revoke(rule.id, 'alice');
  assert.equal(revoked.enabled, false);
  assert.equal(queries.some((q) => /^\s*DELETE\b/i.test(q.sql)), false);
});

test('InMemoryAgentRegistry isolates same agentId across tenants for has/get/create/update/list/rotate/authenticate', async () => {
  const reg = new InMemoryAgentRegistry();
  const tenantA = '11111111-1111-4111-8111-111111111111';
  const tenantB = '22222222-2222-4222-8222-222222222222';

  const a = await reg.create({ tenantId: tenantA, agentId: 'quickstart-agent', displayName: 'Tenant A Quickstart' });
  const b = await reg.create({ tenantId: tenantB, agentId: 'quickstart-agent', displayName: 'Tenant B Quickstart' });
  assert.notEqual(a.token, b.token);

  assert.equal(await reg.has('quickstart-agent', { tenantId: tenantA }), true);
  assert.equal(await reg.has('quickstart-agent', { tenantId: tenantB }), true);
  assert.equal(await reg.has('quickstart-agent', { tenantId: '33333333-3333-4333-8333-333333333333' }), false);

  assert.equal((await reg.get('quickstart-agent', { tenantId: tenantA }))?.displayName, 'Tenant A Quickstart');
  assert.equal((await reg.get('quickstart-agent', { tenantId: tenantB }))?.displayName, 'Tenant B Quickstart');
  assert.equal(await reg.get('quickstart-agent', { tenantId: '33333333-3333-4333-8333-333333333333' }), null);

  assert.equal((await reg.list({ tenantId: tenantA })).length, 1);
  assert.equal((await reg.list({ tenantId: tenantB })).length, 1);

  await reg.update('quickstart-agent', { tenantId: tenantA, displayName: 'Tenant A Updated' });
  assert.equal((await reg.get('quickstart-agent', { tenantId: tenantA }))?.displayName, 'Tenant A Updated');
  assert.equal((await reg.get('quickstart-agent', { tenantId: tenantB }))?.displayName, 'Tenant B Quickstart');

  // Tenant B cannot rotate a nonexistent tenant C agent, and rotating tenant A must not invalidate tenant B
  await assert.rejects(
    () => reg.rotateToken('quickstart-agent', { tenantId: '33333333-3333-4333-8333-333333333333' }),
    (err) => err.statusCode === 404
  );
  const rotatedA = await reg.rotateToken('quickstart-agent', { tenantId: tenantA });
  assert.equal(await reg.authenticateToken(a.token), null);
  assert.equal((await reg.authenticateToken(rotatedA.token))?.tenantId, tenantA);
  assert.equal((await reg.authenticateToken(b.token))?.tenantId, tenantB);

  // Also works with omitted tenantId (_default namespace) without colliding with tenant A/B
  const d = await reg.create({ agentId: 'quickstart-agent', displayName: 'Default Keyspace' });
  assert.equal((await reg.get('quickstart-agent'))?.displayName, 'Default Keyspace');
  assert.equal((await reg.list({ tenantId: tenantA })).length, 1);
  assert.ok(await reg.authenticateToken(d.token));
});
