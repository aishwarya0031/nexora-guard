import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from '../../apps/gateway/node_modules/pg/lib/index.js';
import Redis from '../../apps/gateway/node_modules/ioredis/built/index.js';
import { loadPolicyFromFile } from '../../apps/gateway/src/config.mjs';
import { PolicyEngine } from '../../apps/gateway/src/policy.mjs';
import { PostgresAuditStore, verifyAuditChainStreaming } from '../../apps/gateway/src/audit.mjs';
import { PostgresApprovalInbox } from '../../apps/gateway/src/approvals.mjs';
import { PostgresSessionRecorder } from '../../apps/gateway/src/replay.mjs';
import { RedisRateLimiter } from '../../apps/gateway/src/rate-limiter.mjs';
import { PostgresAgentRegistry } from '../../apps/gateway/src/agents.mjs';
import { PostgresPolicyStore } from '../../apps/gateway/src/policy-store.mjs';
import { PostgresTenantStore } from '../../apps/gateway/src/tenancy.mjs';
import { DEFAULT_TENANT_ID, withTenant } from '../../apps/gateway/src/tenant-db.mjs';
import { SecurityGateway } from '../../apps/gateway/src/gateway.mjs';

const ENABLED = process.env.LIVE_INFRA_TEST === '1';
const DB_URL = process.env.TEST_DATABASE_URL || '';
const REDIS_URL = process.env.TEST_REDIS_URL || '';
const PEPPER = process.env.API_KEY_PEPPER || 'phase1-rls-test-pepper-at-least-32chars';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const basePolicy = loadPolicyFromFile(path.resolve(__dirname, '../../apps/gateway/policy.example.json'));

test('LIVE INFRA (PHASE 1): PostgreSQL FORCE RLS, tenant isolation, per-tenant audit chains, and Redis TIME limiter', { skip: !ENABLED }, async (t) => {
  assert.ok(DB_URL, 'TEST_DATABASE_URL is required when LIVE_INFRA_TEST=1');
  assert.ok(REDIS_URL, 'TEST_REDIS_URL is required when LIVE_INFRA_TEST=1');

  const pool = new pg.Pool({ connectionString: DB_URL, max: 25, application_name: 'nexora-p1-rls-test' });
  const redis = new Redis(REDIS_URL, { maxRetriesPerRequest: 2 });

  t.after(async () => {
    await redis.quit().catch(() => {});
    await pool.end().catch(() => {});
  });

  const tenantStore = new PostgresTenantStore(pool);
  const agentRegistry = new PostgresAgentRegistry(pool, { apiKeyPepper: PEPPER });
  const policyStore = new PostgresPolicyStore(pool);
  const auditStore = new PostgresAuditStore(pool);
  const approvalInbox = new PostgresApprovalInbox(pool);
  const sessionRecorder = new PostgresSessionRecorder(pool);
  const rateLimiter = new RedisRateLimiter(redis);

  const suffix = crypto.randomBytes(4).toString('hex');
  const tenantA = await tenantStore.createTenant({ slug: `acme-a-${suffix}`, name: 'Acme A' });
  const tenantB = await tenantStore.createTenant({ slug: `acme-b-${suffix}`, name: 'Acme B' });

  // 1. FORCE RLS denies table reads when app.tenant_id is NOT set
  await t.test('FORCE RLS returns 0 rows when app.tenant_id is unset (nexora_app has NOBYPASSRLS)', async () => {
    const tables = [
      'workspaces',
      'memberships',
      'agents',
      'policy_rules',
      'approvals',
      'audit_logs',
      'session_traces',
      'session_events',
      'upstream_servers',
      'upstream_tools',
      'audit_chain_heads',
      'audit_checkpoints',
      'tenant_audit_verification_state',
    ];
    for (const tbl of tables) {
      const res = await pool.query(`SELECT * FROM ${tbl} LIMIT 5`);
      assert.equal(res.rows.length, 0, `Expected 0 rows from ${tbl} without app.tenant_id`);
    }
  });

  // 2. Identical agent_id and session_id coexist cleanly across tenants with zero bleed
  await t.test('identical agent_id, session_id, and upstream server_id isolate strictly across tenants', async () => {
    const createdA = await agentRegistry.create({
      tenantId: tenantA.id,
      agentId: 'notes-agent',
      displayName: 'Notes Agent A',
    });
    const createdB = await agentRegistry.create({
      tenantId: tenantB.id,
      agentId: 'notes-agent',
      displayName: 'Notes Agent B',
    });
    assert.notEqual(createdA.token, createdB.token);

    // SECURITY DEFINER lookup resolves exact (tenantId, agentId) without bypassing RLS table scans
    const authA = await agentRegistry.authenticateToken(createdA.token);
    const authB = await agentRegistry.authenticateToken(createdB.token);
    assert.equal(authA?.tenantId, tenantA.id);
    assert.equal(authA?.id, 'notes-agent');
    assert.equal(authB?.tenantId, tenantB.id);
    assert.equal(authB?.id, 'notes-agent');

    // Cross-tenant WITH CHECK violation on direct INSERT
    await assert.rejects(
      () =>
        withTenant(pool, tenantA.id, (client) =>
          client.query(
            `INSERT INTO workspaces (id, tenant_id, slug, name) VALUES ($1, $2, $3, $4)`,
            [crypto.randomUUID(), tenantB.id, 'spoof', 'Spoofed']
          )
        ),
      /row-level security/i
    );

    // Tenant A cannot read Tenant B's row even with explicit WHERE tenant_id = tenantB.id
    const crossRead = await withTenant(pool, tenantA.id, (client) =>
      client.query('SELECT * FROM workspaces WHERE tenant_id = $1', [tenantB.id])
    );
    assert.equal(crossRead.rows.length, 0);

    // Upstream server & tool registry isolation with identical serverId
    await tenantStore.registerUpstreamServer(tenantA.id, { id: 'shared-mcp', transport: 'streamable_http', url: 'https://a.example/mcp' });
    await tenantStore.registerUpstreamServer(tenantB.id, { id: 'shared-mcp', transport: 'streamable_http', url: 'https://b.example/mcp' });
    await tenantStore.upsertUpstreamTools(tenantA.id, 'shared-mcp', [{ toolName: 'secret_a_tool', description: 'A only' }]);
    await tenantStore.upsertUpstreamTools(tenantB.id, 'shared-mcp', [{ toolName: 'secret_b_tool', description: 'B only' }]);
    const toolsA = await tenantStore.listUpstreamTools(tenantA.id, 'shared-mcp');
    const toolsB = await tenantStore.listUpstreamTools(tenantB.id, 'shared-mcp');
    assert.deepEqual(toolsA.map((x) => x.toolName), ['secret_a_tool']);
    assert.deepEqual(toolsB.map((x) => x.toolName), ['secret_b_tool']);

    // Policy isolation
    const ruleA = await policyStore.create({ tenantId: tenantA.id, agentId: 'notes-agent', server: 'alpha', tool: 'read', action: 'allow' }, 'owner-a');
    assert.equal(await policyStore.get(ruleA.id, { tenantId: tenantB.id }), null);
    assert.equal((await policyStore.list({ tenantId: tenantB.id })).length, 0);

    // Approval isolation
    const aprA = await approvalInbox.create({
      tenantId: tenantA.id,
      sessionId: 'shared-sess',
      agentId: 'notes-agent',
      serverId: 'crm',
      toolName: 'delete_customer',
      argsHash: 'a'.repeat(64),
      argsRedacted: { id: 'a-1' },
      riskLevel: 'critical',
      reason: 'A approval',
      guardrailFlags: [],
    });
    assert.equal(await approvalInbox.get(aprA.id, { tenantId: tenantB.id }), null);
    await assert.rejects(
      () => approvalInbox.resolve(aprA.id, { tenantId: tenantB.id, decision: 'approve', reviewer: 'bob' }),
      (err) => err.statusCode === 404
    );

    // Session trace isolation with identical session_id = 'shared-sess'
    const pe = new PolicyEngine(basePolicy);
    const gw = new SecurityGateway({
      policyEngine: pe,
      auditStore,
      approvalInbox,
      sessionRecorder,
      defaultUpstreamExecutor: async (req) => ({ tenant: req.tenantId }),
    });
    await gw.handleToolCall({ tenantId: tenantA.id, sessionId: 'shared-sess', agentId: 'notes-agent', serverId: 'notes', toolName: 'search', args: { q: 'alpha-only' } });
    await gw.handleToolCall({ tenantId: tenantB.id, sessionId: 'shared-sess', agentId: 'notes-agent', serverId: 'notes', toolName: 'search', args: { q: 'beta-only' } });

    const traceA = await sessionRecorder.get('shared-sess', { tenantId: tenantA.id });
    const traceB = await sessionRecorder.get('shared-sess', { tenantId: tenantB.id });
    assert.ok(traceA && traceB);
    assert.equal(JSON.stringify(traceA.events).includes('beta-only'), false);
    assert.equal(JSON.stringify(traceB.events).includes('alpha-only'), false);
  });

  // 3. Per-tenant parallel audit chains (50 concurrent appends split across Tenant A & Tenant B)
  await t.test('per-tenant audit_chain_heads verify independently under concurrent cross-tenant appends', async () => {
    const writes = [];
    for (let i = 0; i < 25; i += 1) {
      writes.push(
        auditStore.append(
          {
            sessionId: `ct-a-${suffix}`,
            agentId: 'notes-agent',
            serverId: 'notes',
            toolName: 'search',
            decision: 'allowed',
            riskLevel: 'low',
            reason: `a-${i}`,
            latencyMs: 1,
            argsHash: crypto.createHash('sha256').update(`a-${i}`).digest('hex'),
            argsRedacted: { i },
            approvalId: null,
            guardrailFlags: [],
            redactions: { count: 0, categories: {} },
            resultSummary: null,
            metadata: {},
          },
          { tenantId: tenantA.id }
        )
      );
      writes.push(
        auditStore.append(
          {
            sessionId: `ct-b-${suffix}`,
            agentId: 'notes-agent',
            serverId: 'notes',
            toolName: 'search',
            decision: 'allowed',
            riskLevel: 'low',
            reason: `b-${i}`,
            latencyMs: 1,
            argsHash: crypto.createHash('sha256').update(`b-${i}`).digest('hex'),
            argsRedacted: { i },
            approvalId: null,
            guardrailFlags: [],
            redactions: { count: 0, categories: {} },
            resultSummary: null,
            metadata: {},
          },
          { tenantId: tenantB.id }
        )
      );
    }
    await Promise.all(writes);

    const verifyA = await verifyAuditChainStreaming(auditStore, { tenantId: tenantA.id, batchSize: 10 });
    const verifyB = await verifyAuditChainStreaming(auditStore, { tenantId: tenantB.id, batchSize: 10 });
    assert.equal(verifyA.valid, true, JSON.stringify(verifyA));
    assert.equal(verifyB.valid, true, JSON.stringify(verifyB));
    assert.ok(verifyA.count >= 25);
    assert.ok(verifyB.count >= 25);

    // Ensure default tenant's pre-existing audit chain (if any) remained valid and unmixed
    const verifyDefault = await verifyAuditChainStreaming(auditStore, { tenantId: DEFAULT_TENANT_ID, batchSize: 500 });
    assert.equal(verifyDefault.valid, true, JSON.stringify(verifyDefault));

    // Per-tenant verification state isolation & monotonic non-regression
    const stateA = await auditStore.getVerificationState({ tenantId: tenantA.id });
    const stateB = await auditStore.getVerificationState({ tenantId: tenantB.id });
    const stateDefault = await auditStore.getVerificationState({ tenantId: DEFAULT_TENANT_ID });
    assert.ok(stateA && stateB && stateDefault);
    assert.equal(stateA.lastVerifiedSeq, verifyA.lastVerifiedSeq);
    assert.equal(stateA.lastVerifiedHeadHash, verifyA.headHash);
    assert.equal(stateB.lastVerifiedSeq, verifyB.lastVerifiedSeq);
    assert.equal(stateB.lastVerifiedHeadHash, verifyB.headHash);
    assert.ok(stateDefault.lastVerifiedSeq >= verifyDefault.lastVerifiedSeq);
    if (stateDefault.lastVerifiedSeq === verifyDefault.lastVerifiedSeq) {
      assert.equal(stateDefault.lastVerifiedHeadHash, verifyDefault.headHash);
    }
    assert.notEqual(stateDefault.lastVerifiedHeadHash, stateA.lastVerifiedHeadHash);
    assert.notEqual(stateDefault.lastVerifiedHeadHash, stateB.lastVerifiedHeadHash);

    // Lower sequence or conflicting hash at same sequence must not overwrite/regress state
    await auditStore.recordVerificationState(1, 'f'.repeat(64), { tenantId: tenantA.id });
    await auditStore.recordVerificationState(verifyA.lastVerifiedSeq, 'f'.repeat(64), { tenantId: tenantA.id });
    const stateAAfterRegressionAttempt = await auditStore.getVerificationState({ tenantId: tenantA.id });
    assert.equal(stateAAfterRegressionAttempt?.lastVerifiedSeq, verifyA.lastVerifiedSeq);
    assert.equal(stateAAfterRegressionAttempt?.lastVerifiedHeadHash, verifyA.headHash);

    // Re-verifying tenant B must not affect tenant A or default tenant verification state
    await verifyAuditChainStreaming(auditStore, { tenantId: tenantB.id, batchSize: 10 });
    const stateAAfterB = await auditStore.getVerificationState({ tenantId: tenantA.id });
    const stateDefaultAfterB = await auditStore.getVerificationState({ tenantId: DEFAULT_TENANT_ID });
    assert.equal(stateAAfterB?.lastVerifiedSeq, verifyA.lastVerifiedSeq);
    assert.equal(stateAAfterB?.lastVerifiedHeadHash, verifyA.headHash);
    assert.ok(stateDefaultAfterB && stateDefaultAfterB.lastVerifiedSeq >= stateDefault.lastVerifiedSeq);
  });

  // 4. Redis server-clock Lua sliding window (no app-server clock passed)
  await t.test('Redis limiter uses Redis TIME inside Lua script when nowMs omitted', async () => {
    const key = `t:${tenantA.id}:rl-${suffix}`;
    const results = await Promise.all(
      Array.from({ length: 15 }, () => rateLimiter.check(key, { maxRequests: 6, windowSeconds: 60 }))
    );
    assert.equal(results.filter((r) => r.allowed).length, 6);
  });

  // 5. Append-only audit_checkpoints & destructive SQL blocked under nexora_app
  await t.test('nexora_app cannot delete or truncate audit_checkpoints, audit_logs, or session_events', async () => {
    for (const sql of [
      'DELETE FROM audit_checkpoints',
      'TRUNCATE audit_checkpoints',
      'DELETE FROM tenant_audit_verification_state',
      'TRUNCATE tenant_audit_verification_state',
      'DELETE FROM audit_logs',
      'DELETE FROM session_events',
      'DROP TABLE tenants',
    ]) {
      await assert.rejects(
        () => pool.query(sql),
        /permission denied|append-only|cannot|not allowed|must be owner/i,
        `Expected nexora_app to be rejected for: ${sql}`
      );
    }
  });
});
