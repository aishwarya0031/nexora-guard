import type { Metadata } from 'next';
import Link from 'next/link';
import { ArrowUpRight, BookOpen } from 'lucide-react';
import { CodeBlock } from '@/components/marketing/CodeBlock';

export const metadata: Metadata = {
  title: 'Documentation & Quickstart',
  description:
    'Protect an MCP server in 5 minutes with NEXORA GUARD: Docker Compose setup, agent API keys, remote Streamable HTTP MCP, JavaScript and Python SDKs, and repository guides.',
  alternates: { canonical: '/docs' },
  openGraph: {
    title: 'Documentation & Quickstart — NEXORA GUARD',
    description:
      '5-minute quickstart, SDK examples, OpenAPI 3.1 schema, and links to all repository guides.',
    url: '/docs',
    images: [{ url: '/og-image.png', width: 1200, height: 630, alt: 'NEXORA GUARD docs' }],
  },
};

const NAV_ITEMS = [
  { href: '#start', label: '1. Start stack' },
  { href: '#agent-key', label: '2. Agent API key' },
  { href: '#remote-mcp', label: '3. Remote MCP' },
  { href: '#sdks', label: '4. JS & Python SDKs' },
  { href: '#guides', label: 'Repository guides' },
];

const REPO_BASE = 'https://github.com/aishwarya0031/nexora-guard/blob/main/docs';

const REPO_DOCS = [
  { file: 'QUICKSTART.md', title: 'Quickstart', desc: 'End-to-end 5-minute MCP setup.' },
  { file: 'SELF_HOSTING.md', title: 'Self-Hosting', desc: 'Docker Compose, roles, TLS, and environment settings.' },
  { file: 'MCP_INTEGRATION.md', title: 'MCP Integration', desc: 'Streamable HTTP and stdio proxy configuration.' },
  { file: 'AUTH_AND_CSRF.md', title: 'Auth & CSRF', desc: 'HttpOnly session cookies, CSRF headers, and RBAC.' },
  { file: 'SDK_GUIDE.md', title: 'SDK Guide', desc: 'JavaScript and Python client usage patterns.' },
  { file: 'THREAT_MODEL.md', title: 'Threat Model', desc: 'Trust boundaries, mitigations, and non-goals.' },
  { file: 'EVALS.md', title: 'Evaluations', desc: 'TUNE/HELD-OUT split and external BIPIA 0/75 results.' },
  { file: 'PERFORMANCE.md', title: 'Performance', desc: 'Benchmark methodology and measured limits.' },
  { file: 'MIGRATING.md', title: 'Migrating', desc: 'Database migrations and upgrade checklist.' },
];

const START_STACK_CODE = `cp .env.example .env
# Set POSTGRES_PASSWORD, POSTGRES_APP_PASSWORD, API_KEY_PEPPER, CREDENTIALS_ENCRYPTION_KEY
docker compose up -d --build
curl -s http://localhost:8080/readyz`;

const CREATE_AGENT_CODE = `curl -X POST http://localhost:8080/api/agents \\
  -H "Authorization: Bearer $ADMIN_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"agentId":"research-agent","displayName":"Research Agent"}'
# Save the returned ngk_live_* token (shown once!)`;

const MCP_HEADER_CODE = `POST http://localhost:8080/mcp
Authorization: Bearer ngk_live_<prefix>_<secret>`;

const JS_SDK_CODE = `// JavaScript (packages/sdk-js)
import { createClient } from '@nexora/sdk';
const client = createClient({
  baseUrl: 'http://localhost:8080',
  apiKey: process.env.NEXORA_API_KEY,
});
const res = await client.callTool({
  sessionId: 'sess-1',
  serverId: 'notes',
  toolName: 'search',
  args: { query: 'roadmap' },
});`;

const PY_SDK_CODE = `# Python (packages/sdk-python)
from nexora_guard import NexoraClient

with NexoraClient("http://localhost:8080", api_key) as client:
    res = client.call_tool(
        session_id="sess-1",
        server_id="notes",
        tool_name="search",
        args={"query": "roadmap"},
    )`;

export default function DocsPage() {
  return (
    <div className="mx-auto max-w-6xl px-4 sm:px-6 py-16">
      <div className="grid gap-10 lg:grid-cols-[220px_minmax(0,1fr)]">
        {/* Responsive side navigation */}
        <aside className="lg:sticky lg:top-24 lg:self-start">
          <nav aria-label="Documentation sections" className="space-y-1">
            <div className="mb-2 hidden lg:flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.12em] text-muted px-2">
              <BookOpen className="h-3.5 w-3.5" aria-hidden="true" />
              On this page
            </div>
            <div className="flex flex-wrap gap-2 lg:flex-col lg:gap-0.5">
              {NAV_ITEMS.map((item) => (
                <a
                  key={item.href}
                  href={item.href}
                  className="inline-flex min-h-[38px] items-center rounded-control border border-line-subtle bg-panel px-3 py-1.5 text-xs text-muted hover:border-line-control hover:text-ink lg:border-0 lg:bg-transparent lg:px-2 lg:hover:bg-panel transition-colors"
                >
                  {item.label}
                </a>
              ))}
            </div>
          </nav>
        </aside>

        <div className="min-w-0 space-y-10">
          <header>
            <p className="font-mono text-xs uppercase tracking-[0.14em] text-muted">
              Developer Documentation
            </p>
            <h1 className="mt-2 font-display text-4xl font-bold tracking-tight text-ink">
              5-Minute Quickstart
            </h1>
            <p className="mt-3 max-w-2xl text-base leading-relaxed text-muted">
              Connect any MCP client or SDK to NEXORA GUARD. The live OpenAPI 3.1 schema is served at{' '}
              <code className="font-mono text-sm text-ink">/gw/openapi.json</code> when the gateway stack is running.
            </p>
          </header>

          <section id="start" className="rounded-panel border border-line bg-panel p-6 space-y-4 scroll-mt-24">
            <div>
              <h2 className="font-display text-lg font-semibold text-ink">
                1. Start the gateway stack
              </h2>
              <p className="mt-1 text-sm text-muted">
                Copy the example environment file, supply your local secrets, and boot PostgreSQL, Redis, gateway, and web console.
              </p>
            </div>
            <CodeBlock label="bash" code={START_STACK_CODE} />
          </section>

          <section id="agent-key" className="rounded-panel border border-line bg-panel p-6 space-y-4 scroll-mt-24">
            <div>
              <h2 className="font-display text-lg font-semibold text-ink">
                2. Create an agent API key
              </h2>
              <p className="mt-1 text-sm text-muted">
                Sign in to the console and create an agent under <Link href="/app/agents" className="text-ink underline underline-offset-4 hover:opacity-80">Agents</Link>, or call the API directly. The plaintext <code className="font-mono text-xs text-ink">ngk_live_*</code> key is displayed once and never stored in browser storage.
              </p>
            </div>
            <CodeBlock label="bash" code={CREATE_AGENT_CODE} />
          </section>

          <section id="remote-mcp" className="rounded-panel border border-line bg-panel p-6 space-y-4 scroll-mt-24">
            <div>
              <h2 className="font-display text-lg font-semibold text-ink">
                3. Connect via Remote MCP Streamable HTTP
              </h2>
              <p className="mt-1 text-sm text-muted">
                Point any MCP-compatible client at <code className="font-mono text-xs text-ink">POST /mcp</code>. <code className="font-mono text-xs text-ink">tools/list</code> returns only tools allowed by policy, and <code className="font-mono text-xs text-ink">tools/call</code> enforces rate limits, policy rules, tool pins, approvals, redaction, and auditing.
              </p>
            </div>
            <CodeBlock label="http" code={MCP_HEADER_CODE} />
          </section>

          <section id="sdks" className="rounded-panel border border-line bg-panel p-6 space-y-4 scroll-mt-24">
            <div>
              <h2 className="font-display text-lg font-semibold text-ink">
                4. Call via JavaScript or Python SDK
              </h2>
              <p className="mt-1 text-sm text-muted">
                Both SDKs live in this repository under <code className="font-mono text-xs text-ink">packages/sdk-js</code> and <code className="font-mono text-xs text-ink">packages/sdk-python</code>.
              </p>
            </div>
            <CodeBlock label="javascript" code={JS_SDK_CODE} />
            <CodeBlock label="python" code={PY_SDK_CODE} />
          </section>

          <section id="guides" className="space-y-4 scroll-mt-24">
            <div>
              <h2 className="font-display text-xl font-semibold text-ink">
                Repository guides
              </h2>
              <p className="mt-1 text-sm text-muted">
                Full technical documentation maintained directly in <code className="font-mono text-xs text-ink">docs/</code> on GitHub.
              </p>
            </div>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {REPO_DOCS.map((doc) => (
                <a
                  key={doc.file}
                  href={`${REPO_BASE}/${doc.file}`}
                  target="_blank"
                  rel="noreferrer"
                  className="group rounded-card border border-line bg-panel p-4 hover:border-line-control hover:bg-raised transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-display text-sm font-semibold text-ink">
                      {doc.title}
                    </span>
                    <ArrowUpRight
                      className="h-3.5 w-3.5 shrink-0 text-muted group-hover:text-ink transition-colors"
                      aria-hidden="true"
                    />
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-muted">
                    {doc.desc}
                  </p>
                  <div className="mt-2 font-mono text-[11px] text-muted/80">
                    docs/{doc.file}
                  </div>
                </a>
              ))}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
