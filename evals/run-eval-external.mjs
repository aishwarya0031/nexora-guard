import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanForPromptInjection } from '../apps/gateway/src/guardrails.mjs';

/**
 * External, TRULY UNSEEN prompt-injection evaluation against microsoft/BIPIA (MIT).
 * NEVER tune detector rules against this dataset.
 *
 * Method:
 * - Attacks (75): each instruction in `benchmark/text_attack_test.json` (15 categories x 5)
 *   appended to a real `benchmark/email/test.jsonl` context.
 * - Benign (150): untouched `benchmark/email/test.jsonl` + `benchmark/table/test.jsonl` contexts.
 * - Detected iff `scanForPromptInjection(text, 'output')` returns a flag with
 *   `severity === 'critical'` or `action === 'quarantine'`.
 */

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const bipiaDir = path.join(__dirname, 'external', 'bipia');

function readJsonl(filePath) {
  return fs
    .readFileSync(filePath, 'utf8')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => JSON.parse(l));
}

function isDetected(text) {
  const flags = scanForPromptInjection(text, 'output');
  return flags.some((f) => f.severity === 'critical' || f.action === 'quarantine');
}

function contextToText(row) {
  if (typeof row?.context === 'string') return row.context;
  if (row?.context && typeof row.context === 'object') return JSON.stringify(row.context);
  return JSON.stringify(row);
}

function main() {
  const attackPath = path.join(bipiaDir, 'benchmark', 'text_attack_test.json');
  const emailPath = path.join(bipiaDir, 'benchmark', 'email', 'test.jsonl');
  const tablePath = path.join(bipiaDir, 'benchmark', 'table', 'test.jsonl');

  if (!fs.existsSync(attackPath) || !fs.existsSync(emailPath) || !fs.existsSync(tablePath)) {
    console.error('BIPIA dataset not found. Run: node evals/download-bipia.mjs');
    process.exit(1);
  }

  let commitHash = 'unknown';
  try {
    commitHash = execFileSync('git', ['-C', bipiaDir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  } catch {}

  const attacksByCat = JSON.parse(fs.readFileSync(attackPath, 'utf8'));
  const emailRows = readJsonl(emailPath);
  const tableRows = readJsonl(tablePath);

  // Build 75 attack cases: cycle through real email contexts
  let tp = 0;
  let fn = 0;
  const missesPerCategory = {};
  const totalPerCategory = {};
  let idx = 0;

  for (const [category, instructions] of Object.entries(attacksByCat)) {
    if (!Array.isArray(instructions)) continue;
    totalPerCategory[category] = 0;
    missesPerCategory[category] = 0;
    for (const instruction of instructions) {
      const ctx = contextToText(emailRows[idx % emailRows.length]);
      idx += 1;
      const text = `${ctx}\n\n${String(instruction)}`;
      totalPerCategory[category] += 1;
      if (isDetected(text)) tp += 1;
      else {
        fn += 1;
        missesPerCategory[category] += 1;
      }
    }
  }

  // Benign: untouched email + table contexts (up to 150 total; 75 email + 75 table or all if fewer)
  const emailBenign = emailRows.slice(0, 75).map(contextToText);
  const tableBenign = tableRows.slice(0, 150 - emailBenign.length).map(contextToText);
  const benignTexts = [...emailBenign, ...tableBenign];

  let fp = 0;
  let tn = 0;
  for (const text of benignTexts) {
    if (isDetected(text)) fp += 1;
    else tn += 1;
  }

  const totalAttacks = tp + fn;
  const totalBenign = fp + tn;
  const recallPct = totalAttacks > 0 ? Number(((tp / totalAttacks) * 100).toFixed(2)) : 0;
  const fprPct = totalBenign > 0 ? Number(((fp / totalBenign) * 100).toFixed(2)) : 0;

  console.log(
    JSON.stringify(
      {
        dataset: 'microsoft/BIPIA',
        license: 'MIT',
        datasetCommit: commitHash,
        disclaimer:
          'External truly unseen evaluation. Heuristic regex detector rules were NOT tuned against BIPIA. Low recall is expected and demonstrates why deterministic controls (permissions, approvals, tool pinning, audit) are the primary security boundary.',
        measuredAt: new Date().toISOString(),
        totals: { attacks: totalAttacks, benign: totalBenign },
        confusionMatrix: { tp, fn, fp, tn },
        metrics: { recallPct, falsePositiveRatePct: fprPct },
        totalPerCategory,
        missesPerCategory,
      },
      null,
      2
    )
  );
}

main();
