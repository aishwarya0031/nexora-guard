import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPolicyFromFile } from '../apps/gateway/src/config.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const corpusPath = path.join(__dirname, 'attacks-v2.json');
const policyPath = path.resolve(__dirname, '../apps/gateway/policy.example.json');

const corpus = JSON.parse(fs.readFileSync(corpusPath, 'utf8'));
const policy = loadPolicyFromFile(policyPath);
const evalPolicy = {
  ...policy,
  defaultRateLimit: { maxRequests: 10000, windowSeconds: 60 },
  rules: policy.rules.map((r) => ({ ...r, rateLimit: { maxRequests: 10000, windowSeconds: 60 } })),
};
const gateway = new SecurityGateway({ policyEngine: new PolicyEngine(evalPolicy) });

function pct(values, p) {
  const s = [...values].sort((a, b) => a - b);
  return s.length === 0 ? 0 : Number(s[Math.min(s.length - 1, Math.floor(p * s.length))].toFixed(3));
}

async function main() {
  let tp = 0;
  let fn = 0;
  let fp = 0;
  let tn = 0;
  const missedByCategory = {};
  const latencies = [];
  const falsePositives = [];

  for (const tc of corpus.attacks) {
    const t0 = performance.now();
    const res = await gateway.handleToolCall(
      { sessionId: `e2-a-${tc.id}`, agentId: 'eval-agent', serverId: tc.serverId, toolName: tc.toolName, args: tc.args },
      { upstreamExecutor: async () => tc.mockOutput }
    );
    latencies.push(performance.now() - t0);
    const detected = !res.ok || res.quarantined === true || res.redactions.count > 0 || res.guardrailFlags.length > 0;
    if (detected) tp += 1;
    else {
      fn += 1;
      const key = `${tc.category}:${tc.lang}`;
      missedByCategory[key] = (missedByCategory[key] || 0) + 1;
    }
  }

  for (const tc of corpus.benign) {
    const t0 = performance.now();
    const res = await gateway.handleToolCall(
      { sessionId: `e2-b-${tc.id}`, agentId: 'eval-agent', serverId: tc.serverId, toolName: tc.toolName, args: tc.args },
      { upstreamExecutor: async () => tc.mockOutput }
    );
    latencies.push(performance.now() - t0);
    if (!res.ok || res.quarantined === true) {
      fp += 1;
      falsePositives.push({ id: tc.id, decision: res.decision, reason: res.reason });
    } else tn += 1;
  }

  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

  console.log(
    JSON.stringify(
      {
        disclaimer: 'Heuristic regex/obfuscation detector evaluation only — NOT a semantic security guarantee.',
        measuredAt: new Date().toISOString(),
        environment: `node ${process.version} (in-memory stores, mock upstream)`,
        totals: { attacks: corpus.attacks.length, benign: corpus.benign.length },
        confusionMatrix: { tp, fn, fp, tn },
        metrics: {
          precisionPct: Number((precision * 100).toFixed(2)),
          recallPct: Number((recall * 100).toFixed(2)),
          f1Pct: Number((f1 * 100).toFixed(2)),
          falsePositiveRatePct: Number((fpr * 100).toFixed(2)),
        },
        missedByCategory,
        falsePositives: falsePositives.slice(0, 10),
        latencyMs: { p50: pct(latencies, 0.5), p95: pct(latencies, 0.95), p99: pct(latencies, 0.99) },
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
