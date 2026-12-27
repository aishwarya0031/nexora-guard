import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPolicyFromFile } from '../apps/gateway/src/config.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const policyPath = path.resolve(__dirname, '../apps/gateway/policy.example.json');
const tunePath = path.join(__dirname, 'attacks-v2-tune.json');
const heldOutPath = path.join(__dirname, 'attacks-v2-heldout.json');
const lockPath = path.join(__dirname, 'heldout-lock.json');

const policy = loadPolicyFromFile(policyPath);
const evalPolicy = {
  ...policy,
  defaultRateLimit: { maxRequests: 100000, windowSeconds: 60 },
  rules: policy.rules.map((r) => ({ ...r, rateLimit: { maxRequests: 100000, windowSeconds: 60 } })),
};

function pct(values, p) {
  const s = [...values].sort((a, b) => a - b);
  return s.length === 0 ? 0 : Number(s[Math.min(s.length - 1, Math.floor(p * s.length))].toFixed(3));
}

function sha256File(absPath) {
  return crypto.createHash('sha256').update(fs.readFileSync(absPath)).digest('hex');
}

async function runSplit(name, corpus) {
  const gateway = new SecurityGateway({ policyEngine: new PolicyEngine(evalPolicy) });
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
      { sessionId: `e2-${name}-a-${tc.id}`, agentId: 'eval-agent', serverId: tc.serverId, toolName: tc.toolName, args: tc.args },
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
      { sessionId: `e2-${name}-b-${tc.id}`, agentId: 'eval-agent', serverId: tc.serverId, toolName: tc.toolName, args: tc.args },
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

  return {
    split: name,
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
  };
}

async function main() {
  const splitArg = process.argv.find((a) => a.startsWith('--split='))?.split('=')[1] || 'both';
  const lock = fs.existsSync(lockPath) ? JSON.parse(fs.readFileSync(lockPath, 'utf8')) : null;
  const heldOutSha256 = fs.existsSync(heldOutPath) ? sha256File(heldOutPath) : null;
  const heldOutIntegrityOk = lock ? heldOutSha256 === lock.heldOutSha256 : false;

  const ruleFilesChanged = [];
  if (lock) {
    for (const [rel, expected] of Object.entries(lock.ruleFiles || {})) {
      const abs = path.join(repoRoot, rel);
      if (!fs.existsSync(abs) || sha256File(abs) !== expected) ruleFilesChanged.push(rel);
    }
  }

  if (splitArg !== 'tune' && (!heldOutIntegrityOk || ruleFilesChanged.length > 0)) {
    if (process.argv.includes('--strict-heldout')) {
      console.error('ERROR: Held-out integrity check failed or rule files changed since held-out lock.');
      process.exit(1);
    }
  }

  const tune = JSON.parse(fs.readFileSync(tunePath, 'utf8'));
  const heldOut = JSON.parse(fs.readFileSync(heldOutPath, 'utf8'));

  const output = {
    disclaimer:
      'Heuristic regex/obfuscation detector evaluation ONLY — NOT a measure of general semantic accuracy. Both TUNE and HELD-OUT splits derive from evals/attacks-v2.json (which was previously used to tune detectors). Use external public datasets in evals/DATASETS.md for truly unseen benchmarking.',
    measuredAt: new Date().toISOString(),
    environment: `node ${process.version} (in-memory stores, mock upstream)`,
    heldOutLock: {
      integrityOk: heldOutIntegrityOk,
      heldOutSha256,
      ruleFilesChangedSinceLock: ruleFilesChanged,
    },
    ...(splitArg === 'tune' || splitArg === 'both' ? { tune: await runSplit('tune', tune) } : {}),
    ...(splitArg === 'heldout' || splitArg === 'both' ? { heldOut: await runSplit('heldout', heldOut) } : {}),
  };
  console.log(JSON.stringify(output, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
