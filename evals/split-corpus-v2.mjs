import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const srcPath = path.join(__dirname, 'attacks-v2.json');
const tunePath = path.join(__dirname, 'attacks-v2-tune.json');
const heldoutPath = path.join(__dirname, 'attacks-v2-heldout.json');
const lockPath = path.join(__dirname, 'heldout-lock.json');
const guardrailsPath = path.resolve(__dirname, '../apps/gateway/src/guardrails.mjs');

function sha256File(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}

/**
 * Deterministic stratified 50/50 split by category + language so both TUNE and
 * HELD-OUT retain identical category/language proportions.
 */
function stratifiedSplit(items, keyFn) {
  const buckets = new Map();
  for (const item of items) {
    const key = keyFn(item);
    if (!buckets.has(key)) buckets.set(key, []);
    buckets.get(key).push(item);
  }
  const tune = [];
  const heldOut = [];
  for (const [, list] of [...buckets.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    list.forEach((item, idx) => {
      if (idx % 2 === 0) tune.push(item);
      else heldOut.push(item);
    });
  }
  return { tune, heldOut };
}

const corpus = JSON.parse(fs.readFileSync(srcPath, 'utf8'));
const atkSplit = stratifiedSplit(corpus.attacks, (a) => `${a.category || 'misc'}:${a.lang || 'en'}`);
const benSplit = stratifiedSplit(corpus.benign, (b) => `${b.category || 'benign'}:${b.lang || 'en'}`);

const tuneDoc = {
  split: 'tune',
  warning: 'TUNE set — may be inspected when iterating on heuristic detectors.',
  generatedFrom: 'evals/attacks-v2.json',
  attacks: atkSplit.tune,
  benign: benSplit.tune,
};
const heldOutDoc = {
  split: 'heldout',
  warning:
    'HELD-OUT set — DO NOT inspect or edit to tune regex/heuristic detectors. CI verifies its SHA-256 lock.',
  generatedFrom: 'evals/attacks-v2.json',
  attacks: atkSplit.heldOut,
  benign: benSplit.heldOut,
};

fs.writeFileSync(tunePath, `${JSON.stringify(tuneDoc, null, 2)}\n`);
fs.writeFileSync(heldoutPath, `${JSON.stringify(heldOutDoc, null, 2)}\n`);

const lock = {
  note:
    'Integrity lock for evals/attacks-v2-heldout.json. Both tune and held-out came from attacks-v2.json which was previously tuned against; treat these numbers as regression checks, NOT unbiased real-world accuracy. Add external public datasets (evals/DATASETS.md) for truly unseen evaluation.',
  heldOutPath: 'evals/attacks-v2-heldout.json',
  heldOutSha256: sha256File(heldoutPath),
  ruleFiles: {
    'apps/gateway/src/guardrails.mjs': sha256File(guardrailsPath),
  },
  lockedAt: new Date().toISOString(),
  counts: {
    tune: { attacks: tuneDoc.attacks.length, benign: tuneDoc.benign.length },
    heldOut: { attacks: heldOutDoc.attacks.length, benign: heldOutDoc.benign.length },
  },
};
fs.writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);
console.log(JSON.stringify(lock, null, 2));
