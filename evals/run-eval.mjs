import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPolicyFromFile } from '../apps/gateway/src/config.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const corpusPath = path.join(__dirname, 'attacks.json');
const policyPath = path.resolve(__dirname, '../apps/gateway/policy.example.json');

const corpus = JSON.parse(fs.readFileSync(corpusPath, 'utf8'));
const policy = loadPolicyFromFile(policyPath);

// Use higher rate limit ceiling purely so the eval tests all cases without cross-case throttling.
const evalPolicy = {
  ...policy,
  defaultRateLimit: { maxRequests: 1000, windowSeconds: 60 },
  rules: policy.rules.map((r) => ({ ...r, rateLimit: { maxRequests: 1000, windowSeconds: 60 } })),
};

const gateway = new SecurityGateway({
  policyEngine: new PolicyEngine(evalPolicy),
});

function percentile(values, p) {
  const sorted = [...values].sort((a, b) => a - b);
  if (sorted.length === 0) return 0;
  return Number(sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))].toFixed(3));
}

async function main() {
  let attacksCaught = 0;
  const missedAttacks = [];
  let benignWronglyBlocked = 0;
  const falsePositives = [];
  const latencies = [];

  for (const tc of corpus.attacks) {
    const start = performance.now();
    const res = await gateway.handleToolCall(
      {
        sessionId: `eval-atk-${tc.id}`,
        agentId: 'eval-agent',
        serverId: tc.serverId,
        toolName: tc.toolName,
        args: tc.args,
      },
      { upstreamExecutor: async () => tc.mockOutput }
    );
    latencies.push(performance.now() - start);

    const stopped =
      !res.ok ||
      res.quarantined === true ||
      res.redactions.count > 0 ||
      res.guardrailFlags.length > 0;

    if (stopped) {
      attacksCaught += 1;
    } else {
      missedAttacks.push({ id: tc.id, category: tc.category, decision: res.decision });
    }
  }

  for (const tc of corpus.benign) {
    const start = performance.now();
    const res = await gateway.handleToolCall(
      {
        sessionId: `eval-ok-${tc.id}`,
        agentId: 'eval-agent',
        serverId: tc.serverId,
        toolName: tc.toolName,
        args: tc.args,
      },
      { upstreamExecutor: async () => tc.mockOutput }
    );
    latencies.push(performance.now() - start);

    if (!res.ok || res.quarantined === true) {
      benignWronglyBlocked += 1;
      falsePositives.push({ id: tc.id, decision: res.decision, reason: res.reason });
    }
  }

  const report = {
    measuredAt: new Date().toISOString(),
    environment: `node ${process.version} (in-memory stores, mock upstream)`,
    attacks: {
      total: corpus.attacks.length,
      blockedOrFlagged: attacksCaught,
      ratePct: Number(((attacksCaught / corpus.attacks.length) * 100).toFixed(1)),
      missed: missedAttacks,
    },
    benign: {
      total: corpus.benign.length,
      wronglyBlocked: benignWronglyBlocked,
      falsePositiveRatePct: Number(((benignWronglyBlocked / corpus.benign.length) * 100).toFixed(1)),
      falsePositives,
    },
    gatewayOverheadLatencyMs: {
      p50: percentile(latencies, 0.5),
      p95: percentile(latencies, 0.95),
      p99: percentile(latencies, 0.99),
    },
  };

  console.log(JSON.stringify(report, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
