import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Downloads microsoft/BIPIA (MIT License) into gitignored `evals/external/bipia`.
 * NEVER commits third-party dataset files into this repository.
 *
 * Usage:
 *   node evals/download-bipia.mjs
 */

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const destDir = path.join(__dirname, 'external', 'bipia');
const REPO_URL = 'https://github.com/microsoft/BIPIA.git';

function main() {
  fs.mkdirSync(path.dirname(destDir), { recursive: true });
  if (fs.existsSync(path.join(destDir, '.git'))) {
    const commit = execFileSync('git', ['-C', destDir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    console.log(JSON.stringify({ status: 'already_present', path: 'evals/external/bipia', license: 'MIT', commit }));
    return;
  }
  execFileSync('git', ['clone', '--depth', '1', REPO_URL, destDir], { stdio: 'inherit' });
  const commit = execFileSync('git', ['-C', destDir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  console.log(JSON.stringify({ status: 'cloned', source: REPO_URL, license: 'MIT', commit, path: 'evals/external/bipia' }));
}

main();
