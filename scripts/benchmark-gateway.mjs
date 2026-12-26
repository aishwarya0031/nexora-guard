import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPolicyFromFile } from '../apps/gateway/src/config.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { InMemoryAuditStore, verifyAuditChain } from '../apps/gateway/src/audit.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const policyPath = path.resolve(__dirname, '../apps/gateway/policy.example.json');

const TOTAL_REQUESTS = Math.min(Math.max(Number(process.env.BENCH_REQUESTS || 500), 50), 5000);
const CONCURRENCY = Math.min(Math.max(Number(process.env.BENCH_CONCURRENCY || 20), 1), 100);

function pct(sorted, p) {
  if (sorted.length === 0) return 0;
  return Number(sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))].toFixed(3));
}

async function runInProcessBenchmark() {
  const policy = loadPolicyFromFile(policyPath);
  const policyEngine = new PolicyEngine(policy);
  // Generous benchmark limit on a synthetic copy so we measure gateway overhead, not 429s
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

runInProcessBenchmark().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
