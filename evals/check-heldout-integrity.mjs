import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const lockPath = path.join(__dirname, 'heldout-lock.json');

function sha256File(absPath) {
  return crypto.createHash('sha256').update(fs.readFileSync(absPath)).digest('hex');
}

function main() {
  if (!fs.existsSync(lockPath)) {
    console.error('ERROR: evals/heldout-lock.json is missing.');
    process.exit(1);
  }
  const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  const heldOutAbs = path.join(repoRoot, lock.heldOutPath);
  if (!fs.existsSync(heldOutAbs)) {
    console.error(`ERROR: Held-out dataset missing at ${lock.heldOutPath}`);
    process.exit(1);
  }
  const actualHeldOut = sha256File(heldOutAbs);
  if (actualHeldOut !== lock.heldOutSha256) {
    console.error(
      `ERROR: Held-out dataset hash changed!\n  expected: ${lock.heldOutSha256}\n  actual:   ${actualHeldOut}\nDo not modify evals/attacks-v2-heldout.json when tuning rules.`
    );
    process.exit(1);
  }

  const changedRuleFiles = [];
  for (const [relPath, expectedHash] of Object.entries(lock.ruleFiles || {})) {
    const abs = path.join(repoRoot, relPath);
    if (!fs.existsSync(abs) || sha256File(abs) !== expectedHash) {
      changedRuleFiles.push(relPath);
    }
  }

  if (changedRuleFiles.length > 0 && process.argv.includes('--strict-rules')) {
    console.error(
      `ERROR: Detector rule files changed since held-out lock was recorded:\n  - ${changedRuleFiles.join('\n  - ')}\nHeld-out numbers must NOT be re-reported as fresh unseen metrics without explicit independent re-evaluation.`
    );
    process.exit(1);
  }

  console.log(
    JSON.stringify({
      ok: true,
      heldOutSha256: actualHeldOut,
      ruleFilesUnchanged: changedRuleFiles.length === 0,
      changedRuleFiles,
    })
  );
}

main();
