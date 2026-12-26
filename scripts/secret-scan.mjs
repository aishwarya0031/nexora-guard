import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage']);
const SKIP_FILES = new Set(['.env', 'setup-nexora.zsh', 'package-lock.json', 'secret-scan.mjs']);
const TEXT_EXTS = new Set([
  '.mjs', '.js', '.ts', '.tsx', '.jsx', '.json', '.sql', '.sh', '.zsh',
  '.yml', '.yaml', '.md', '.env', '.example', '.css', '.html', '.tf', '.tfvars',
]);

// Known real credential signatures (excluding intentional synthetic test/canary fixtures).
const SECRET_PATTERNS = [
  { name: 'AWS Access Key', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'GitHub PAT', re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g },
  { name: 'Slack Token', re: /\bxox[baprs]-[0-9]{10,}-[A-Za-z0-9-]+\b/g },
  { name: 'PEM Private Key', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { name: 'NEXORA Generated Agent Token', re: /\bnxg_[A-Za-z0-9_-]{32,}\b/g },
  { name: 'OpenAI-like Live Key', re: /\bsk-[A-Za-z0-9_-]{28,}\b/g },
];

const TEST_FIXTURE_ALLOWLIST = [
  'AbCdEfGhIjKlMnOpQrStUvWxYz123456',
  'AKIAIOSFODNN7EXAMPLE',
  '1234567890abcdefghijklmnop',
  'LeakInExcerpt999999999999999999',
  'RealCustomerSecret999999999999',
];

const ALLOWLIST_SUBSTRINGS = [
  'CanaryTestKey',
  'CANARY',
  'Synthetic',
  'DemoSecret',
  'LeakSecret',
  'TestSecret',
  'ReplayKey',
  'fake',
  'placeholder',
  '000000000000',
  'replace-with-',
  'change-me',
  'example',
  'YOUR_',
  'REDACTED',
];

function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    if (SKIP_FILES.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full, out);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name);
      if (TEXT_EXTS.has(ext) || entry.name === '.env.example' || entry.name.startsWith('Dockerfile')) {
        out.push(full);
      }
    }
  }
  return out;
}

const files = walk(repoRoot);
const findings = [];

for (const file of files) {
  const rel = path.relative(repoRoot, file);
  const content = fs.readFileSync(file, 'utf8');
  const lines = content.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (ALLOWLIST_SUBSTRINGS.some((sub) => line.includes(sub))) continue;
    if (
      (rel.startsWith('tests/') || rel.startsWith('evals/')) &&
      TEST_FIXTURE_ALLOWLIST.some((sub) => line.includes(sub))
    ) {
      continue;
    }
    for (const pat of SECRET_PATTERNS) {
      pat.re.lastIndex = 0;
      if (pat.re.test(line)) {
        findings.push({ file: rel, line: i + 1, pattern: pat.name });
      }
    }
  }
}

if (findings.length > 0) {
  console.error(`SECRET SCAN FAILED: ${findings.length} potential secret(s) found:`);
  for (const f of findings) {
    console.error(`- ${f.file}:${f.line} (${f.pattern})`);
  }
  process.exit(1);
}

console.log(`SECRET SCAN PASSED: scanned ${files.length} repository files, 0 unallowlisted secrets found.`);
