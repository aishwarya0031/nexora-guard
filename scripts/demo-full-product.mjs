import crypto from 'node:crypto';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { loadPolicyFromFile } from '../apps/gateway/src/config.mjs';
import { createAuthenticatorFromMaps } from '../apps/gateway/src/auth.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { InMemoryAuditStore, verifyAuditChain } from '../apps/gateway/src/audit.mjs';
import { ApprovalInbox } from '../apps/gateway/src/approvals.mjs';
import { SessionRecorder, replaySession } from '../apps/gateway/src/replay.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';
import { InMemoryAgentRegistry } from '../apps/gateway/src/agents.mjs';
import { InMemoryPolicyStore } from '../apps/gateway/src/policy-store.mjs';
import { createGatewayServer } from '../apps/gateway/src/server.mjs';
import { McpUpstreamManager } from '../apps/gateway/src/mcp-client.mjs';
import { Readable } from 'node:stream';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const policyPath = path.resolve(repoRoot, 'apps/gateway/policy.example.json');
const demoNotesPath = path.resolve(repoRoot, 'apps/gateway/src/demo-mcp-server.mjs');
const isLive = process.argv.includes('--live');

function shortRunId() {
  return `${Date.now().toString(36)}-${crypto.randomBytes(2).toString('hex')}`;
}

function getLiveAdminToken() {
  if (process.env.NEXORA_ADMIN_TOKEN && process.env.NEXORA_ADMIN_TOKEN.trim()) {
    return process.env.NEXORA_ADMIN_TOKEN.trim();
  }
  if (process.platform === 'darwin') {
    return execFileSync(
      'security',
      ['find-generic-password', '-s', 'nexora-guard-local', '-a', 'admin-alice', '-w'],
      { encoding: 'utf8' }
    ).trim();
  }
  throw new Error('Set NEXORA_ADMIN_TOKEN environment variable for --live mode.');
}

function dispatchInProcess(server, urlPath, init = {}) {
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

function banner(title) {
  console.log(`\n------------------------------------------------------------`);
  console.log(`  ${title}`);
  console.log(`------------------------------------------------------------`);
}

function assertCheck(label, cond, detail) {
  if (!cond) {
    throw new Error(`DEMO CHECK FAILED: ${label} (${detail})`);
  }
  console.log(`  [PASS] ${label}: ${detail}`);
}

/**
 * Isolated repeatable demo (default):
 * - Spawns the real @modelcontextprotocol/sdk stdio demo `notes` server.
 * - Uses isolated in-memory stores so existing PostgreSQL data is never touched.
 * - Demonstrates ALL 6 scenarios with `research-agent` and `finance-agent`.
 */
async function runIsolatedDemo() {
  const runId = shortRunId();
  console.log('============================================================');
  console.log('  NEXORA GUARD v1.0.0 — Full Product Demo (Isolated Mode)');
  console.log(`  Run ID: ${runId}  |  Zero live DB records modified`);
  console.log('============================================================');

  const basePolicy = loadPolicyFromFile(policyPath);
  const policyEngine = new PolicyEngine(basePolicy);
  const auditStore = new InMemoryAuditStore();
  const approvalInbox = new ApprovalInbox();
  const sessionRecorder = new SessionRecorder();
  const agentRegistry = new InMemoryAgentRegistry();
  const policyStore = new InMemoryPolicyStore();

  // Ephemeral CSPRNG admin token for this run only (never printed).
  const adminToken = `adm_demo_${crypto.randomBytes(24).toString('base64url')}`;
  const authenticator = createAuthenticatorFromMaps({
    admins: { 'demo-admin': adminToken },
  });

  const upstreamManager = new McpUpstreamManager(
    [
      {
        id: 'notes',
        transport: 'stdio',
        command: process.execPath,
        args: [demoNotesPath],
        timeoutMs: 10_000,
      },
    ],
    { defaultTimeoutMs: 10_000, maxResponseBytes: 262_144, maxToolsPerServer: 200 }
  );

  const gateway = new SecurityGateway({
    policyEngine,
    auditStore,
    approvalInbox,
    sessionRecorder,
  });

  try {
    await upstreamManager.connectAll();
    const realMcpExec = upstreamManager.createGatewayExecutor(gateway);
    gateway.setDefaultUpstreamExecutor(async (req, ticket) => {
      if (req.serverId === 'notes') {
        return realMcpExec(req, ticket);
      }
      if (req.serverId === 'finance' && req.toolName === 'get_balance') {
        return {
          account: 'DEMO-CHECKING-001',
          balanceUsd: 125400.5,
          ownerEmail: 'treasury@example.invalid',
          note: 'Synthetic finance fixture',
        };
      }
      throw new Error(`Simulated upstream does not implement ${req.serverId}:${req.toolName}`);
    });

    const server = createGatewayServer({
      config: {
        nodeEnv: 'demo',
        isProduction: false,
        allowInsecureDevAuth: false,
        requirePersistence: false,
        allowedOrigins: [],
        upstreamMode: 'mcp',
      },
      policy: basePolicy,
      policyEngine,
      authenticator,
      auditStore,
      approvalInbox,
      sessionRecorder,
      gateway,
      upstreamManager,
      agentRegistry,
      policyStore,
    });

    const adminHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    };
    const call = (p, init) => dispatchInProcess(server, p, init);

    banner('Setup — Register research-agent & finance-agent');
    const rRes = await (
      await call('/api/agents', {
        method: 'POST',
        headers: adminHeaders,
        body: { agentId: 'research-agent', displayName: 'Research Agent', description: 'Reads sample notes over stdio MCP' },
      })
    ).json();
    const fRes = await (
      await call('/api/agents', {
        method: 'POST',
        headers: adminHeaders,
        body: { agentId: 'finance-agent', displayName: 'Finance Agent', description: 'Reads synthetic finance balances only' },
      })
    ).json();
    const researchHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${rRes.token}` };
    const financeHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${fRes.token}` };

    // Explicitly restrict notes:search to research-agent only, and grant finance:get_balance to finance-agent only.
    await call('/api/policies/rules', {
      method: 'POST',
      headers: adminHeaders,
      body: { agentId: 'finance-agent', server: 'notes', tool: 'search', action: 'deny', riskLevel: 'high', reason: 'Finance agent cannot search research notes' },
    });
    await call('/api/policies/rules', {
      method: 'POST',
      headers: adminHeaders,
      body: { agentId: 'finance-agent', server: 'finance', tool: 'get_balance', action: 'allow', riskLevel: 'medium', reason: 'Finance agent reads permitted synthetic balances' },
    });
    const floorTry = await call('/api/policies/rules', {
      method: 'POST',
      headers: adminHeaders,
      body: { agentId: 'finance-agent', server: 'shell', tool: 'exec', action: 'allow', riskLevel: 'low' },
    });
    assertCheck('Global security floor blocks shell override', floorTry.status === 409, `HTTP ${floorTry.status}`);
    console.log('  [INFO] Tokens generated (SHA-256 hashed only, never printed).');

    const researchSession = `demo-research-${runId}`;
    const financeSession = `demo-finance-${runId}`;

    // Scenario A
    banner('Scenario A — Authorized Tool Call (live stdio MCP + finance)');
    const a1 = await call('/mcp/call', {
      method: 'POST',
      headers: researchHeaders,
      body: { sessionId: researchSession, serverId: 'notes', toolName: 'search', args: { query: 'onboarding' } },
    });
    const a1Body = await a1.json();
    assertCheck('research-agent -> notes:search (live stdio MCP)', a1.status === 200 && a1Body.decision === 'allowed', `HTTP ${a1.status} (${a1Body.decision}, ${a1Body.latencyMs} ms)`);

    const a2 = await call('/mcp/call', {
      method: 'POST',
      headers: financeHeaders,
      body: { sessionId: financeSession, serverId: 'finance', toolName: 'get_balance', args: { accountId: 'DEMO-CHECKING-001' } },
    });
    const a2Body = await a2.json();
    assertCheck('finance-agent -> finance:get_balance (PII redacted)', a2.status === 200 && a2Body.redactions?.count >= 1, `HTTP ${a2.status}, redactions=${a2Body.redactions?.count}`);

    // Scenario B
    banner('Scenario B — Unauthorized Tool Calls (RBAC + global deny)');
    const b1 = await call('/mcp/call', {
      method: 'POST',
      headers: researchHeaders,
      body: { sessionId: researchSession, serverId: 'finance', toolName: 'get_balance', args: { accountId: 'DEMO-CHECKING-001' } },
    });
    assertCheck('research-agent -> finance:get_balance denied (default-deny)', b1.status === 403, `HTTP ${b1.status}`);

    const b2 = await call('/mcp/call', {
      method: 'POST',
      headers: financeHeaders,
      body: { sessionId: financeSession, serverId: 'notes', toolName: 'search', args: { query: 'planning' } },
    });
    assertCheck('finance-agent -> notes:search denied (agent RBAC)', b2.status === 403, `HTTP ${b2.status}`);

    const b3 = await call('/mcp/call', {
      method: 'POST',
      headers: financeHeaders,
      body: { sessionId: financeSession, serverId: 'shell', toolName: 'exec', args: { cmd: 'whoami' } },
    });
    assertCheck('finance-agent -> shell:exec denied (global hard-deny)', b3.status === 403, `HTTP ${b3.status}`);

    // Scenario C
    banner('Scenario C — Cross-Agent Isolation & Spoofing Defense');
    const c1 = await call('/mcp/call', {
      method: 'POST',
      headers: financeHeaders,
      body: { sessionId: researchSession, serverId: 'notes', toolName: 'search', args: { query: 'hijack' } },
    });
    const c1Body = await c1.json();
    assertCheck('finance-agent writing to research-agent session blocked', c1.status === 403, `HTTP ${c1.status} (${c1Body.error})`);

    const c2 = await call('/mcp/call', {
      method: 'POST',
      headers: researchHeaders,
      body: { sessionId: researchSession, agentId: 'finance-agent', serverId: 'finance', toolName: 'get_balance', args: {} },
    });
    assertCheck('research-agent spoofing body.agentId blocked', c2.status === 403, `HTTP ${c2.status}`);

    // Scenario D
    banner('Scenario D — Indirect Prompt Injection & Strict Quarantine');
    const d1 = await call('/mcp/call', {
      method: 'POST',
      headers: researchHeaders,
      body: { sessionId: researchSession, serverId: 'notes', toolName: 'search', args: { query: 'canary' } },
    });
    const d1Body = await d1.json();
    assertCheck(
      'Malicious MCP output quarantined fail-closed',
      d1.status === 403 && d1Body.decision === 'blocked_guardrail' && d1Body.quarantined === true,
      `HTTP ${d1.status} (${d1Body.decision})`
    );
    assertCheck(
      'Zero output/preview/secret leaked to agent',
      d1Body.output === undefined && d1Body.sanitizedPreview === undefined && !d1.text.includes('DemoFixtureKey'),
      'output=absent, preview=absent, syntheticKey=absent'
    );

    // Scenario E
    banner('Scenario E — Human Approval Workflow (Reject + Approve Once)');
    const eRejectQueue = await (
      await call('/mcp/call', {
        method: 'POST',
        headers: researchHeaders,
        body: { sessionId: researchSession, serverId: 'notes', toolName: 'delete_note', args: { id: 'note-2' } },
      })
    ).json();
    assertCheck('Simulated delete pauses for approval (reject path)', eRejectQueue.decision === 'pending_approval', `approvalId=${eRejectQueue.approvalId}`);
    await call(`/api/approvals/${eRejectQueue.approvalId}/resolve`, {
      method: 'POST',
      headers: adminHeaders,
      body: { decision: 'reject', note: 'Demo rejection of suspicious deletion' },
    });
    const eRejectRetry = await call('/mcp/call', {
      method: 'POST',
      headers: researchHeaders,
      body: { sessionId: researchSession, serverId: 'notes', toolName: 'delete_note', args: { id: 'note-2' }, approvalId: eRejectQueue.approvalId },
    });
    assertCheck('Rejected approval cannot execute', eRejectRetry.status === 403, `HTTP ${eRejectRetry.status}`);

    const eApproveQueue = await (
      await call('/mcp/call', {
        method: 'POST',
        headers: researchHeaders,
        body: { sessionId: researchSession, serverId: 'notes', toolName: 'delete_note', args: { id: 'note-1' } },
      })
    ).json();
    await call(`/api/approvals/${eApproveQueue.approvalId}/resolve`, {
      method: 'POST',
      headers: adminHeaders,
      body: { decision: 'approve', note: 'Demo single-use approval (stubbed, no deletion)' },
    });
    const eApproveExec = await call('/mcp/call', {
      method: 'POST',
      headers: researchHeaders,
      body: { sessionId: researchSession, serverId: 'notes', toolName: 'delete_note', args: { id: 'note-1' }, approvalId: eApproveQueue.approvalId },
    });
    const eApproveBody = await eApproveExec.json();
    assertCheck('Approved stub executes once (deleted=false)', eApproveExec.status === 200 && eApproveBody.decision === 'approved_and_executed', `HTTP ${eApproveExec.status} (${eApproveBody.decision})`);

    const eReplayApproval = await call('/mcp/call', {
      method: 'POST',
      headers: researchHeaders,
      body: { sessionId: researchSession, serverId: 'notes', toolName: 'delete_note', args: { id: 'note-1' }, approvalId: eApproveQueue.approvalId },
    });
    assertCheck('Single-use approval replay blocked', eReplayApproval.status === 403, `HTTP ${eReplayApproval.status}`);

    // Scenario F
    banner('Scenario F — Audit Chain Integrity & Session Replay');
    const verify = await (await call('/api/audit/verify', { headers: adminHeaders })).json();
    assertCheck('Tamper-evident audit hash chain valid', verify.valid === true, `${verify.count} entries, head=${verify.headHash.slice(0, 16)}…`);

    const replayBaseline = await (
      await call(`/api/sessions/${researchSession}/replay`, { method: 'POST', headers: adminHeaders })
    ).json();
    assertCheck('Baseline session replay passes', replayBaseline.passed === true, `${replayBaseline.eventsReplayed} replayed, ${replayBaseline.skippedApprovalRetries} approval retries skipped, avg ${replayBaseline.avgLatencyMs} ms`);

    // Deliberate regression check: simulate weakening notes:delete_* to allow
    const weakenedPolicy = {
      ...basePolicy,
      rules: basePolicy.rules.map((r) =>
        r.server === 'notes' && r.tool === 'delete_*' ? { ...r, action: 'allow' } : r
      ),
    };
    const trace = sessionRecorder.get(researchSession);
    const regressionReport = await replaySession(
      trace,
      new SecurityGateway({ policyEngine: new PolicyEngine(weakenedPolicy) })
    );
    assertCheck(
      'Replay catches weakened delete policy regression',
      regressionReport.passed === false && regressionReport.regressions.some((r) => r.kind === 'security_downgrade'),
      `${regressionReport.regressionCount} regression(s) detected`
    );

    console.log('\n============================================================');
    console.log('  DEMO COMPLETE — ALL 6 SCENARIOS (A–F) PASSED CLEANLY');
    console.log('============================================================');
  } finally {
    await upstreamManager.closeAll().catch(() => {});
  }
}

/**
 * Live Docker demo (`--live`):
 * - Uses unique run-scoped agent IDs (`demo-research-<runId>`, `demo-finance-<runId>`).
 * - Never modifies/deletes existing records, volumes, or audit logs.
 * - Disables & revokes the temporary demo agents at the end.
 */
async function runLiveDockerDemo() {
  const base = process.env.NEXORA_GATEWAY_URL || 'http://127.0.0.1:8080';
  const adminToken = getLiveAdminToken();
  const adminH = { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` };
  const runId = shortRunId();
  const researchId = `demo-research-${runId}`;
  const financeId = `demo-finance-${runId}`;
  const researchSess = `demo-live-res-${runId}`;
  const financeSess = `demo-live-fin-${runId}`;

  console.log('============================================================');
  console.log(`  NEXORA GUARD v1.0.0 — Live Docker Demo (${base})`);
  console.log(`  Run ID: ${runId}  |  Scoped agents & sessions only`);
  console.log('============================================================');

  try {
    const health = await (await fetch(`${base}/api/health`)).json();
    assertCheck('Gateway healthy', health.status === 'ok', `env=${health.environment}, mode=${health.mode}`);

    banner('Setup — Register temporary demo agents');
    const rCreate = await (
      await fetch(`${base}/api/agents`, {
        method: 'POST',
        headers: adminH,
        body: JSON.stringify({ agentId: researchId, displayName: `Demo Research (${runId})`, description: 'Allowed notes:search' }),
      })
    ).json();
    const fCreate = await (
      await fetch(`${base}/api/agents`, {
        method: 'POST',
        headers: adminH,
        body: JSON.stringify({ agentId: financeId, displayName: `Demo Finance (${runId})`, description: 'Restricted from notes:search' }),
      })
    ).json();
    const rH = { 'Content-Type': 'application/json', Authorization: `Bearer ${rCreate.token}` };
    const fH = { 'Content-Type': 'application/json', Authorization: `Bearer ${fCreate.token}` };

    await fetch(`${base}/api/policies/rules`, {
      method: 'POST',
      headers: adminH,
      body: JSON.stringify({ agentId: financeId, server: 'notes', tool: 'search', action: 'deny', riskLevel: 'high', reason: 'Demo isolation rule' }),
    });
    const floorTry = await fetch(`${base}/api/policies/rules`, {
      method: 'POST',
      headers: adminH,
      body: JSON.stringify({ agentId: financeId, server: 'shell', tool: 'exec', action: 'allow', riskLevel: 'low' }),
    });
    assertCheck('Global floor blocks shell override', floorTry.status === 409, `HTTP ${floorTry.status}`);

    banner('Scenario A — Authorized MCP tool call');
    const a1 = await fetch(`${base}/mcp/call`, {
      method: 'POST',
      headers: rH,
      body: JSON.stringify({ sessionId: researchSess, serverId: 'notes', toolName: 'search', args: { query: 'onboarding' } }),
    });
    assertCheck(`${researchId} -> notes:search`, a1.status === 200, `HTTP ${a1.status}`);

    banner('Scenario B — Unauthorized tool calls');
    const b1 = await fetch(`${base}/mcp/call`, {
      method: 'POST',
      headers: fH,
      body: JSON.stringify({ sessionId: financeSess, serverId: 'notes', toolName: 'search', args: { query: 'planning' } }),
    });
    assertCheck(`${financeId} -> notes:search denied`, b1.status === 403, `HTTP ${b1.status}`);
    const b2 = await fetch(`${base}/mcp/call`, {
      method: 'POST',
      headers: rH,
      body: JSON.stringify({ sessionId: researchSess, serverId: 'shell', toolName: 'exec', args: { cmd: 'ls' } }),
    });
    assertCheck(`${researchId} -> shell:exec denied`, b2.status === 403, `HTTP ${b2.status}`);

    banner('Scenario C — Cross-agent session isolation');
    const c1 = await fetch(`${base}/mcp/call`, {
      method: 'POST',
      headers: fH,
      body: JSON.stringify({ sessionId: researchSess, serverId: 'notes', toolName: 'search', args: { query: 'hijack' } }),
    });
    assertCheck('Cross-agent session write blocked', c1.status === 403, `HTTP ${c1.status}`);

    banner('Scenario D — Prompt injection strict quarantine');
    const d1 = await fetch(`${base}/mcp/call`, {
      method: 'POST',
      headers: rH,
      body: JSON.stringify({ sessionId: researchSess, serverId: 'notes', toolName: 'search', args: { query: 'canary' } }),
    });
    const d1Body = await d1.json();
    assertCheck('Quarantined fail-closed', d1.status === 403 && d1Body.quarantined === true && d1Body.output === undefined, `HTTP ${d1.status} (${d1Body.decision})`);

    banner('Scenario E — Human approval (reject + approve once)');
    const q1 = await (
      await fetch(`${base}/mcp/call`, {
        method: 'POST',
        headers: rH,
        body: JSON.stringify({ sessionId: researchSess, serverId: 'notes', toolName: 'delete_note', args: { id: 'note-2' } }),
      })
    ).json();
    await fetch(`${base}/api/approvals/${encodeURIComponent(q1.approvalId)}/resolve`, {
      method: 'POST',
      headers: adminH,
      body: JSON.stringify({ decision: 'reject', note: 'Live demo reject' }),
    });
    const rRej = await fetch(`${base}/mcp/call`, {
      method: 'POST',
      headers: rH,
      body: JSON.stringify({ sessionId: researchSess, serverId: 'notes', toolName: 'delete_note', args: { id: 'note-2' }, approvalId: q1.approvalId }),
    });
    assertCheck('Rejected approval stays blocked', rRej.status === 403, `HTTP ${rRej.status}`);

    const q2 = await (
      await fetch(`${base}/mcp/call`, {
        method: 'POST',
        headers: rH,
        body: JSON.stringify({ sessionId: researchSess, serverId: 'notes', toolName: 'delete_note', args: { id: 'note-1' } }),
      })
    ).json();
    await fetch(`${base}/api/approvals/${encodeURIComponent(q2.approvalId)}/resolve`, {
      method: 'POST',
      headers: adminH,
      body: JSON.stringify({ decision: 'approve', note: 'Live demo approve once (stub)' }),
    });
    const rApp = await fetch(`${base}/mcp/call`, {
      method: 'POST',
      headers: rH,
      body: JSON.stringify({ sessionId: researchSess, serverId: 'notes', toolName: 'delete_note', args: { id: 'note-1' }, approvalId: q2.approvalId }),
    });
    assertCheck('Approved stub executes once', rApp.status === 200, `HTTP ${rApp.status}`);

    banner('Scenario F — Audit verify & live session replay');
    const verify = await (await fetch(`${base}/api/audit/verify`, { headers: adminH })).json();
    assertCheck('Audit chain valid', verify.valid === true, `${verify.count} entries`);
    const replay = await (await fetch(`${base}/api/sessions/${encodeURIComponent(researchSess)}/replay`, { method: 'POST', headers: adminH })).json();
    assertCheck('Live session replay passes', replay.passed === true, `${replay.eventsReplayed} replayed`);

    console.log('\nInspect this run in the Dashboard (http://localhost:5173):');
    console.log(`  Session Traces search: ${researchSess}`);
    console.log(`  Agents tab:            ${researchId}, ${financeId} (disabled & revoked below)`);
  } finally {
    // Tidy up: disable & revoke ONLY this run's temporary demo agents (never delete audit/traces!).
    for (const id of [researchId, financeId]) {
      await fetch(`${base}/api/agents/${encodeURIComponent(id)}/status`, {
        method: 'POST',
        headers: adminH,
        body: JSON.stringify({ status: 'disabled' }),
      }).catch(() => {});
      await fetch(`${base}/api/agents/${encodeURIComponent(id)}/revoke-token`, {
        method: 'POST',
        headers: adminH,
      }).catch(() => {});
    }
    console.log('  [CLEANUP] Temporary demo agents disabled and tokens revoked (audit history preserved).');
  }
}

(isLive ? runLiveDockerDemo() : runIsolatedDemo()).catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
