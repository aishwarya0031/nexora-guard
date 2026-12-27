import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPolicyFromFile } from '../apps/gateway/src/config.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { InMemoryAuditStore, PostgresAuditStore, verifyAuditChain, verifyAuditChainStreaming } from '../apps/gateway/src/audit.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const policyPath = path.resolve(__dirname, '../apps/gateway/policy.example.json');

const IS_LIVE = process.argv.includes('--live');
const TOTAL_REQUESTS = Math.min(Math.max(Number(process.env.BENCH_REQUESTS || 500), 50), 5000);
const CONCURRENCY = Math.min(Math.max(Number(process.env.BENCH_CONCURRENCY || 20), 1), 100);
const DURATION_SEC = Math.min(Math.max(Number(process.env.BENCH_DURATION_SEC || 10), 3), 60);

function pct(sorted, p) {
  if (sorted.length === 0) return 0;
  return Number(sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))].toFixed(3));
}

async function runInProcessBenchmark() {
  const policy = loadPolicyFromFile(policyPath);
  const policyEngine = new PolicyEngine(policy);
  policyEngine.policy = {
    ...policy,
    defaultRateLimit: { maxRequests: TOTAL_REQUESTS + 1000, windowSeconds: 60 },
    rules: policy.rules.map((r) => ({
      ...r,
      rateLimit: { maxRequests: TOTAL_REQUESTS + 1000, windowSeconds: 60 },
    })),
  };

  const auditStore = new InMemoryAuditStore();
  const gateway = new SecurityGateway({
    policyEngine,
    auditStore,
    defaultUpstreamExecutor: async () => ({
      count: 1,
      notes: [{ id: 'n1', body: 'Quarterly roadmap summary for contact@example.com' }],
    }),
  });

  const memBefore = process.memoryUsage();
  const latencies = [];
  let errors = 0;
  let nextIdx = 0;
  const startedAt = performance.now();

  async function worker() {
    while (true) {
      const idx = nextIdx++;
      if (idx >= TOTAL_REQUESTS) break;
      const t0 = performance.now();
      const agentNum = idx % 4;
      try {
        const res = await gateway.handleToolCall({
          sessionId: `bench-session-a${agentNum}-${idx % 10}`,
          agentId: `bench-agent-${agentNum}`,
          serverId: 'notes',
          toolName: 'search',
          args: { query: `item-${idx}` },
        });
        if (!res.ok) errors += 1;
      } catch {
        errors += 1;
      }
      latencies.push(performance.now() - t0);
    }
  }

  await Promise.all(Array.from({ length: CONCURRENCY }, () => worker()));
  const elapsedMs = performance.now() - startedAt;
  const memAfter = process.memoryUsage();
  const sorted = [...latencies].sort((a, b) => a - b);
  const integrity = verifyAuditChain(await auditStore.allOrdered());

  console.log(
    JSON.stringify(
      {
        mode: 'in_process_mock_upstream',
        note: 'Measures gateway pipeline CPU/policy/redaction/hashing overhead only (no network, DB, or Redis).',
        nodeVersion: process.version,
        requests: TOTAL_REQUESTS,
        concurrency: CONCURRENCY,
        elapsedMs: Number(elapsedMs.toFixed(1)),
        throughputReqPerSec: Number(((TOTAL_REQUESTS / elapsedMs) * 1000).toFixed(1)),
        errors,
        latencyMs: {
          p50: pct(sorted, 0.5),
          p95: pct(sorted, 0.95),
          p99: pct(sorted, 0.99),
          max: pct(sorted, 1),
        },
        memoryDeltaMB: {
          rss: Number(((memAfter.rss - memBefore.rss) / (1024 * 1024)).toFixed(2)),
          heapUsed: Number(((memAfter.heapUsed - memBefore.heapUsed) / (1024 * 1024)).toFixed(2)),
        },
        auditChainValid: integrity.valid,
        auditEntries: integrity.count,
      },
      null,
      2
    )
  );
}

async function runLiveBenchmark() {
  const { default: autocannon } = await import('../apps/gateway/node_modules/autocannon/autocannon.js');
  const { default: pg } = await import('../apps/gateway/node_modules/pg/lib/index.js');
  const { default: Redis } = await import('../apps/gateway/node_modules/ioredis/built/index.js');
  const { createAuthenticatorFromMaps } = await import('../apps/gateway/src/auth.mjs');
  const { PostgresAgentRegistry, computeKeyHash } = await import('../apps/gateway/src/agents.mjs');
  const { PostgresApprovalInbox } = await import('../apps/gateway/src/approvals.mjs');
  const { PostgresSessionRecorder } = await import('../apps/gateway/src/replay.mjs');
  const { RedisRateLimiter } = await import('../apps/gateway/src/rate-limiter.mjs');
  const { PostgresPolicyStore } = await import('../apps/gateway/src/policy-store.mjs');
  const { createFastifyApp } = await import('../apps/gateway/src/http/app.mjs');
  const { createLogger } = await import('../apps/gateway/src/http/logger.mjs');

  const dbUrl = process.env.TEST_DATABASE_URL || '';
  const redisUrl = process.env.TEST_REDIS_URL || '';
  const pepper = process.env.API_KEY_PEPPER || 'bench-pepper-at-least-32-characters';
  const seedAgents = Math.max(Number(process.env.BENCH_SEED_AGENTS || 5000), 10);

  if (!dbUrl || !redisUrl) {
    throw new Error('LIVE benchmark requires TEST_DATABASE_URL and TEST_REDIS_URL env vars.');
  }

  const pool = new pg.Pool({ connectionString: dbUrl, max: 20, application_name: 'nexora-bench' });
  const redis = new Redis(redisUrl, { maxRetriesPerRequest: 2 });
  const pgVer = (await pool.query('SHOW server_version')).rows[0].server_version;
  const redisVerLine = (await redis.info('server')).split('\n').find((l) => l.startsWith('redis_version:')) || '';

  const agentRegistry = new PostgresAgentRegistry(pool, { apiKeyPepper: pepper, cacheTtlMs: 30_000 });
  const policyStore = new PostgresPolicyStore(pool);
  const auditStore = new PostgresAuditStore(pool);
  const approvalInbox = new PostgresApprovalInbox(pool);
  const sessionRecorder = new PostgresSessionRecorder(pool);
  const rateLimiter = new RedisRateLimiter(redis);

  // Bulk seed 5,000 ngk_live_* agents to benchmark indexed prefix auth lookup at scale
  const batchPrefix = `b${crypto.randomBytes(2).toString('hex')}`;
  let benchToken = '';
  let benchAgentId = '';
  for (let offset = 0; offset < seedAgents; offset += 500) {
    const count = Math.min(500, seedAgents - offset);
    const values = [];
    const params = [];
    for (let i = 0; i < count; i += 1) {
      const idx = offset + i;
      const agentId = `${batchPrefix}-agent-${idx}`;
      const keyPrefix = crypto.randomBytes(6).toString('base64url').slice(0, 8);
      const secret = crypto.randomBytes(24).toString('base64url');
      const token = `ngk_live_${keyPrefix}_${secret}`;
      const keyHash = computeKeyHash(token, pepper);
      if (idx === Math.floor(seedAgents / 2)) {
        benchToken = token;
        benchAgentId = agentId;
      }
      const p = i * 5;
      params.push(agentId, `Bench Agent ${idx}`, keyPrefix, keyHash, keyHash);
      values.push(`($${p + 1}, $${p + 2}, 'bench', 'active', $${p + 3}, $${p + 4}, $${p + 5})`);
    }
    await pool.query(
      `INSERT INTO agents (agent_id, display_name, description, status, key_prefix, key_hash, token_hash)
       VALUES ${values.join(', ')} ON CONFLICT DO NOTHING`,
      params
    );
  }

  // Cold lookup benchmark (LRU bypassed each iteration)
  const coldLatencies = [];
  for (let i = 0; i < 200; i += 1) {
    agentRegistry.authCache.clear();
    const t0 = performance.now();
    const p = await agentRegistry.authenticateToken(benchToken);
    coldLatencies.push(performance.now() - t0);
    if (!p || p.id !== benchAgentId) throw new Error('Cold auth lookup failed');
  }
  const warmLatencies = [];
  for (let i = 0; i < 500; i += 1) {
    const t0 = performance.now();
    const p = await agentRegistry.authenticateToken(benchToken);
    warmLatencies.push(performance.now() - t0);
    if (!p || p.id !== benchAgentId) throw new Error('Warm auth lookup failed');
  }

  // Start real Fastify gateway bound to ephemeral loopback port
  const policy = loadPolicyFromFile(policyPath);
  const benchPolicy = {
    ...policy,
    defaultRateLimit: { maxRequests: 1_000_000, windowSeconds: 60 },
    rules: [
      {
        id: 'bench-allow-search',
        agent: benchAgentId,
        server: 'notes',
        tool: 'search',
        action: 'allow',
        riskLevel: 'low',
        rateLimit: { maxRequests: 1_000_000, windowSeconds: 60 },
      },
    ],
  };
  const policyEngine = new PolicyEngine(benchPolicy);
  const gateway = new SecurityGateway({
    policyEngine,
    rateLimiter,
    auditStore,
    approvalInbox,
    sessionRecorder,
    defaultUpstreamExecutor: async () => ({
      count: 1,
      notes: [{ id: 'n1', body: 'Safe benchmark payload.' }],
    }),
  });
  const app = createFastifyApp({
    config: {
      nodeEnv: 'production',
      isProduction: true,
      allowInsecureDevAuth: false,
      allowedOrigins: ['https://bench.example.com'],
      upstreamMode: 'mock',
      approvalTtlMs: 300_000,
      mcpRequestTimeoutMs: 5_000,
      mcpMaxResponseBytes: 262_144,
      mcpMaxToolsPerServer: 200,
      metricsToken: 'bench-metrics-token-123456',
    },
    policy,
    policyEngine,
    authenticator: createAuthenticatorFromMaps({ admins: { bench: 'bench-admin-token-123456' }, agents: {} }),
    auditStore,
    approvalInbox,
    sessionRecorder,
    gateway,
    agentRegistry,
    policyStore,
    pgPool: pool,
    rateLimiter,
    backends: {
      auditStore: 'postgres',
      approvalInbox: 'postgres',
      rateLimiter: 'redis',
      sessionRecorder: 'postgres',
      agentRegistry: 'postgres',
      policyStore: 'postgres',
    },
    logger: createLogger({ enabled: false }),
  });

  await app.listen({ port: 0, host: '127.0.0.1' });
  const addr = app.server.address();
  const baseUrl = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
  const sessionId = `ac-bench-${crypto.randomBytes(4).toString('hex')}`;

  const httpResult = await autocannon({
    url: `${baseUrl}/mcp/call`,
    method: 'POST',
    connections: CONCURRENCY,
    duration: DURATION_SEC,
    headers: {
      authorization: `Bearer ${benchToken}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      sessionId,
      serverId: 'notes',
      toolName: 'search',
      args: { query: 'roadmap' },
    }),
  });

  const v0 = performance.now();
  const verified = await verifyAuditChainStreaming(auditStore, { batchSize: 500 });
  const verifyMs = performance.now() - v0;

  await app.close();
  await redis.quit();
  await pool.end();

  const coldSorted = coldLatencies.sort((a, b) => a - b);
  const warmSorted = warmLatencies.sort((a, b) => a - b);

  console.log(
    JSON.stringify(
      {
        mode: 'live_fastify_postgres16_redis7_autocannon',
        hardware: {
          platform: `${os.platform()} ${os.arch()}`,
          cpus: os.cpus().length,
          cpuModel: os.cpus()[0]?.model || 'unknown',
          totalMemGB: Number((os.totalmem() / 1024 ** 3).toFixed(1)),
          nodeVersion: process.version,
          postgresVersion: pgVer,
          redisVersion: redisVerLine.replace('redis_version:', '').trim(),
        },
        seededAgents: seedAgents,
        authLookupMs: {
          coldIndexedDb: { p50: pct(coldSorted, 0.5), p95: pct(coldSorted, 0.95), p99: pct(coldSorted, 0.99) },
          warmLruCache: { p50: pct(warmSorted, 0.5), p95: pct(warmSorted, 0.95), p99: pct(warmSorted, 0.99) },
        },
        autocannonPostMcpCall: {
          connections: CONCURRENCY,
          durationSec: DURATION_SEC,
          totalRequests: httpResult.requests.total,
          reqPerSecAvg: httpResult.requests.average,
          status2xx: httpResult['2xx'],
          non2xx: httpResult.non2xx,
          errors: httpResult.errors,
          latencyMs: {
            p50: httpResult.latency.p50,
            p95: httpResult.latency.p97_5,
            p99: httpResult.latency.p99,
            max: httpResult.latency.max,
          },
        },
        streamingAuditVerify: {
          valid: verified.valid,
          entriesChecked: verified.count,
          elapsedMs: Number(verifyMs.toFixed(1)),
        },
      },
      null,
      2
    )
  );
}

(IS_LIVE ? runLiveBenchmark() : runInProcessBenchmark()).catch((err) => {
  console.error(err);
  process.exit(1);
});
