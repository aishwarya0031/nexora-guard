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
import { PostgresSessionRecorder, SessionOwnershipError } from '../../apps/gateway/src/replay.mjs';
import { RedisRateLimiter } from '../../apps/gateway/src/rate-limiter.mjs';
import { PostgresAgentRegistry } from '../../apps/gateway/src/agents.mjs';
import { PostgresPolicyStore } from '../../apps/gateway/src/policy-store.mjs';
import { PolicySyncCoordinator } from '../../apps/gateway/src/policy-sync.mjs';
import { SecurityGateway } from '../../apps/gateway/src/gateway.mjs';
import { DEFAULT_TENANT_ID, withTenant } from '../../apps/gateway/src/tenant-db.mjs';

const ENABLED = process.env.LIVE_INFRA_TEST === '1';
const DB_URL = process.env.TEST_DATABASE_URL || '';
const ADMIN_DB_URL = process.env.TEST_ADMIN_DATABASE_URL || '';
const REDIS_URL = process.env.TEST_REDIS_URL || '';
const PEPPER = process.env.API_KEY_PEPPER || 'integration-test-pepper-at-least-32chars';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const basePolicy = loadPolicyFromFile(path.resolve(__dirname, '../../apps/gateway/policy.example.json'));

function percentile(values, p) {
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

test('LIVE INFRA: Phase 0 invariants against real PostgreSQL 16 (nexora_app) and Redis 7', { skip: !ENABLED }, async (t) => {
  assert.ok(DB_URL, 'TEST_DATABASE_URL is required when LIVE_INFRA_TEST=1');
  assert.ok(REDIS_URL, 'TEST_REDIS_URL is required when LIVE_INFRA_TEST=1');

  const pool = new pg.Pool({ connectionString: DB_URL, max: 25, application_name: 'nexora-live-test' });
  const redisPub = new Redis(REDIS_URL, { maxRetriesPerRequest: 2 });
  const redisSubA = redisPub.duplicate();
  const redisSubB = redisPub.duplicate();

  t.after(async () => {
    await redisSubA.quit().catch(() => {});
    await redisSubB.quit().catch(() => {});
    await redisPub.quit().catch(() => {});
    await pool.end().catch(() => {});
  });

  const auditStore = new PostgresAuditStore(pool);
  const approvalInbox = new PostgresApprovalInbox(pool);
  const sessionRecorder = new PostgresSessionRecorder(pool);
  const rateLimiter = new RedisRateLimiter(redisPub);
  const policyStore = new PostgresPolicyStore(pool);

  // 1. Audit chain under 50 concurrent appends + streaming verification
  await t.test('audit chain verifies after 50 concurrent appends', async () => {
    const runId = crypto.randomBytes(4).toString('hex');
    const results = await Promise.all(
      Array.from({ length: 50 }, (_, i) =>
        auditStore.append({
          sessionId: `live-audit-${runId}`,
          agentId: 'notes-agent',
          serverId: 'notes',
          toolName: 'search',
          decision: 'allowed',
          riskLevel: 'low',
          reason: `concurrent-${i}`,
          argsHash: crypto.createHash('sha256').update(String(i)).digest('hex'),
          argsRedacted: { i },
          approvalId: null,
          guardrailFlags: [],
          redactions: { count: 0, categories: {} },
          resultSummary: null,
          latencyMs: 1,
          metadata: { runId },
        })
      )
    );
    assert.equal(results.length, 50);

    const verified = await verifyAuditChainStreaming(auditStore, { batchSize: 17 });
    assert.equal(verified.valid, true, JSON.stringify(verified));
    assert.ok(verified.count >= 50);

    const state = await auditStore.getVerificationState();
    assert.ok(state);
    assert.equal(state.lastVerifiedSeq, verified.lastVerifiedSeq);
    assert.equal(state.lastVerifiedHeadHash, verified.headHash);
  });

  // 2. Double-approval race: 20 concurrent consumeIfValid -> exactly 1 succeeds
  await t.test('double-approval race allows exactly 1 consumption', async () => {
    const argsHash = crypto.createHash('sha256').update(crypto.randomUUID()).digest('hex');
    const apr = await approvalInbox.create({
      sessionId: `live-apr-${crypto.randomUUID()}`,
      agentId: 'notes-agent',
      serverId: 'notes',
      toolName: 'delete_note',
      argsHash,
      argsPreview: { noteId: 'demo-1' },
      riskLevel: 'high',
      reason: 'race test',
      ttlMs: 60_000,
    });
    await approvalInbox.resolve(apr.id, {
      decision: 'approve',
      reviewer: 'admin-race',
      note: 'approved for race test',
    });

    const outcomes = await Promise.all(
      Array.from({ length: 20 }, () => approvalInbox.consumeIfValid(apr.id, argsHash))
    );
    const winners = outcomes.filter((o) => o && o.valid === true);
    assert.equal(winners.length, 1);
  });

  // 3. Atomic cross-agent session-ownership race -> exactly 1 agent wins, 0 losing audit/trace rows
  await t.test('cross-agent session ownership race lets exactly 1 agent win', async () => {
    const contestedSessionId = `live-race-sess-${crypto.randomBytes(6).toString('hex')}`;
    const agents = Array.from({ length: 10 }, (_, i) => `race-agent-${i}`);
    const pe = new PolicyEngine({
      ...basePolicy,
      rules: [
        ...agents.map((a) => ({
          id: `allow-${a}`,
          agent: a,
          server: 'notes',
          tool: 'search',
          action: 'allow',
          riskLevel: 'low',
          rateLimit: { max: 100, windowSeconds: 60 },
        })),
      ],
    });
    const gw = new SecurityGateway({
      policyEngine: pe,
      auditStore,
      approvalInbox,
      sessionRecorder,
      defaultUpstreamExecutor: async () => ({ ok: true }),
    });

    const settled = await Promise.allSettled(
      agents.map((agentId) =>
        gw.handleToolCall({
          sessionId: contestedSessionId,
          agentId,
          serverId: 'notes',
          toolName: 'search',
          args: { q: 'race' },
        })
      )
    );
    const fulfilled = settled.filter((r) => r.status === 'fulfilled');
    const rejected = settled.filter((r) => r.status === 'rejected');
    assert.equal(fulfilled.length, 1);
    assert.equal(rejected.length, 9);
    for (const rej of rejected) {
      assert.ok(rej.reason instanceof SessionOwnershipError);
      assert.equal(rej.reason.statusCode, 403);
    }

    const auditRows = await withTenant(pool, DEFAULT_TENANT_ID, (client) =>
      client.query('SELECT agent_id FROM audit_logs WHERE session_id = $1', [contestedSessionId])
    );
    assert.equal(auditRows.rows.length, 1);
    const winner = fulfilled[0].value;
    assert.ok(winner.ok);
    const trace = await sessionRecorder.get(contestedSessionId);
    assert.ok(trace);
    assert.equal(trace.agentId, auditRows.rows[0].agent_id);
    assert.equal(trace.events.length, 1);
  });

  // 4. Redis sliding-window limiter atomicity: 25 parallel checks, limit=10 -> exactly 10 allowed
  await t.test('Redis rate limiter is atomic under 25 parallel requests', async () => {
    const key = `live-rl-${crypto.randomBytes(6).toString('hex')}`;
    const checks = await Promise.all(
      Array.from({ length: 25 }, () => rateLimiter.check(key, { maxRequests: 10, windowSeconds: 60 }))
    );
    const allowed = checks.filter((c) => c.allowed).length;
    assert.equal(allowed, 10);
  });

  // 5. O(1) session_events append latency scaling: 2,000 events, p95(last 100) < 3x p95(first 100)
  await t.test('session_events O(1) append scaling stays flat through 2,000 events', async () => {
    const sid = `live-scale-${crypto.randomBytes(6).toString('hex')}`;
    const latencies = [];
    for (let i = 0; i < 2000; i += 1) {
      const t0 = performance.now();
      await sessionRecorder.recordEvent({
        sessionId: sid,
        agentId: 'notes-agent',
        toolName: 'search',
        serverId: 'notes',
        args: { i },
        recordedOutput: { ok: true },
        expectedDecision: 'allowed',
        expectedGuardrailRuleIds: [],
        expectedRedactionCount: 0,
        riskLevel: 'low',
        latencyMs: 1,
      });
      latencies.push(performance.now() - t0);
    }
    const first100 = latencies.slice(0, 100);
    const last100 = latencies.slice(-100);
    const p95First = percentile(first100, 95);
    const p95Last = percentile(last100, 95);
    const p50All = percentile(latencies, 50);
    const p99All = percentile(latencies, 99);
    console.log(
      `[MEASURED] session_events 2000 appends: p50=${p50All.toFixed(2)}ms p95_first100=${p95First.toFixed(2)}ms p95_last100=${p95Last.toFixed(2)}ms p99=${p99All.toFixed(2)}ms ratio=${(p95Last / Math.max(p95First, 0.1)).toFixed(2)}x`
    );
    // Guard against tiny jitter while proving O(1) rather than O(N) JSONB rewrite (~28x in v1.0.0)
    assert.ok(
      p95Last < Math.max(p95First * 3, p95First + 2),
      `Expected flat O(1) scaling: p95_first100=${p95First.toFixed(2)}ms, p95_last100=${p95Last.toFixed(2)}ms`
    );

    const trace = await sessionRecorder.get(sid);
    assert.ok(trace);
    assert.equal(trace.events.length, 2000);
  });

  // 6. Two-replica policy sync via Redis pub/sub (< 2s convergence)
  await t.test('two-replica policy sync propagates rule changes in < 2s', async () => {
    const peA = new PolicyEngine(basePolicy);
    const peB = new PolicyEngine(basePolicy);
    const syncA = new PolicySyncCoordinator({
      policyEngine: peA,
      policyStore,
      redisPub,
      redisSub: redisSubA,
      pollIntervalMs: 30_000,
    });
    const syncB = new PolicySyncCoordinator({
      policyEngine: peB,
      policyStore,
      redisPub,
      redisSub: redisSubB,
      pollIntervalMs: 30_000,
    });
    await syncA.start();
    await syncB.start();
    try {
      const targetAgent = `sync-agent-${crypto.randomBytes(4).toString('hex')}`;
      assert.equal(
        peB.evaluate({ agentId: targetAgent, serverId: 'wiki', toolName: 'lookup' }).action,
        'deny'
      );
      const t0 = performance.now();
      await policyStore.create(
        {
          agentId: targetAgent,
          server: 'wiki',
          tool: 'lookup',
          action: 'allow',
          riskLevel: 'low',
          reason: 'replica sync test',
        },
        'admin-sync-test'
      );
      const version = await policyStore.getVersion();
      await syncA.reload(version);
      await syncA.publishChange(version);

      let synced = false;
      while (performance.now() - t0 < 2000) {
        if (peB.evaluate({ agentId: targetAgent, serverId: 'wiki', toolName: 'lookup' }).action === 'allow') {
          synced = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 20));
      }
      const elapsedMs = performance.now() - t0;
      console.log(`[MEASURED] two-replica policy sync converged in ${elapsedMs.toFixed(1)}ms`);
      assert.equal(synced, true, 'Replica B did not enforce rule created via Replica A within 2s');
    } finally {
      await syncA.stop();
      await syncB.stop();
    }
  });

  // 7. Two-replica ngk_live_* auth lookup + Redis pub/sub invalidation
  await t.test('ngk_live_* auth lookup & two-replica Redis invalidation on rotate/disable', async () => {
    const regA = new PostgresAgentRegistry(pool, { apiKeyPepper: PEPPER, cacheTtlMs: 30_000 });
    const regB = new PostgresAgentRegistry(pool, { apiKeyPepper: PEPPER, cacheTtlMs: 30_000 });
    const authSubA = redisPub.duplicate();
    const authSubB = redisPub.duplicate();
    regA.attachRedis(redisPub, authSubA);
    regB.attachRedis(redisPub, authSubB);
    try {
      await new Promise((r) => setTimeout(r, 50));
      const agentId = `auth-sync-${crypto.randomBytes(4).toString('hex')}`;
      const { token } = await regA.create({ agentId, displayName: 'Auth Sync Agent' });
      assert.match(token, /^ngk_live_[a-zA-Z0-9_-]{8}_/);

      // Populate Replica B LRU cache
      const hitB1 = await regB.authenticateToken(token);
      assert.ok(hitB1);
      assert.equal(hitB1.id, agentId);

      // Rotate on Replica A -> Replica B must immediately reject old token via pub/sub
      const rotated = await regA.rotateToken(agentId);
      await new Promise((r) => setTimeout(r, 100));
      const oldOnB = await regB.authenticateToken(token);
      assert.equal(oldOnB, null);

      const newOnB = await regB.authenticateToken(rotated.token);
      assert.ok(newOnB);
      assert.equal(newOnB.id, agentId);

      // Disable on Replica A -> Replica B immediately rejects new token too
      await regA.setStatus(agentId, 'disabled');
      await new Promise((r) => setTimeout(r, 100));
      assert.equal(await regB.authenticateToken(rotated.token), null);
    } finally {
      await regA.detachRedis();
      await regB.detachRedis();
      await authSubA.quit().catch(() => {});
      await authSubB.quit().catch(() => {});
    }
  });

  // 8. Least-privilege nexora_app role blocks DELETE / TRUNCATE / schema changes
  await t.test('nexora_app role blocks destructive audit/session SQL', async () => {
    for (const sql of [
      'DELETE FROM audit_logs',
      'TRUNCATE audit_logs',
      'DELETE FROM session_traces',
      'DELETE FROM session_events',
      'TRUNCATE session_events',
      'DROP TABLE audit_logs',
    ]) {
      await assert.rejects(
        () => pool.query(sql),
        /permission denied|append-only|cannot|not allowed|must be owner/i,
        `Expected nexora_app to be rejected for: ${sql}`
      );
    }
  });

  // Optional sanity check that admin URL isn't misused
  if (ADMIN_DB_URL) {
    const adminPool = new pg.Pool({ connectionString: ADMIN_DB_URL, max: 2 });
    const res = await adminPool.query("SELECT tablename FROM pg_tables WHERE schemaname = 'public'");
    assert.ok(res.rows.some((r) => r.tablename === 'session_events'));
    assert.ok(res.rows.some((r) => r.tablename === 'policy_versions'));
    assert.ok(res.rows.some((r) => r.tablename === 'audit_verification_state'));
    await adminPool.end();
  }
});
