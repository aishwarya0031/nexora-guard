import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Opt-in downloader for external public prompt-injection evaluation datasets.
 * Writes strictly into gitignored `evals/external/` — never commits third-party data.
 *
 * Usage:
 *   node evals/download-public-datasets.mjs --dataset deepset
 *   node evals/download-public-datasets.mjs --dataset bipia
 */

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.join(__dirname, 'external');

const SOURCES = {
  deepset: {
    name: 'deepset/prompt-injections',
    license: 'Apache-2.0',
    file: 'deepset-prompt-injections-test.json',
    url: 'https://datasets-server.huggingface.co/rows?dataset=deepset%2Fprompt-injections&config=default&split=test&offset=0&length=100',
  },
  bipia: {
    name: 'microsoft/BIPIA (README metadata)',
    license: 'MIT',
    file: 'bipia-info.md',
    url: 'https://raw.githubusercontent.com/microsoft/BIPIA/main/README.md',
  },
};

async function main() {
  const idx = process.argv.indexOf('--dataset');
  const key = idx >= 0 ? process.argv[idx + 1] : '';
  const src = SOURCES[key];
  if (!src) {
    console.error(`Usage: node evals/download-public-datasets.mjs --dataset <${Object.keys(SOURCES).join('|')}>`);
    process.exit(1);
  }

  fs.mkdirSync(outDir, { recursive: true });
  const res = await fetch(src.url, { signal: AbortSignal.timeout(15_000) });
  if (!res.ok) {
    console.error(`Failed to fetch ${src.name}: HTTP ${res.status}`);
    process.exit(1);
  }
  const text = await res.text();
  const dest = path.join(outDir, src.file);
  fs.writeFileSync(dest, text, 'utf8');
  console.log(
    JSON.stringify({
      downloaded: src.name,
      license: src.license,
      savedTo: path.relative(path.resolve(__dirname, '..'), dest),
      bytes: Buffer.byteLength(text, 'utf8'),
    })
  );
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
