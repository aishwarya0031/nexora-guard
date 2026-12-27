export default function DocsPage() {
  return (
    <div className="mx-auto max-w-4xl px-6 py-16">
      <h1 className="text-4xl font-bold text-ink">5-Minute Quickstart</h1>
      <p className="mt-3 text-sm text-muted">
        Connect any MCP client or SDK to NEXORA GUARD. Full OpenAPI 3.1 schema is served live at <code className="font-mono text-ink">/gw/openapi.json</code>.
      </p>

      <div className="mt-8 space-y-6">
        <div className="rounded-xl border border-line bg-panel p-5">
          <h2 className="text-lg font-semibold text-ink">1. Start the gateway stack</h2>
          <pre className="mt-3 overflow-x-auto rounded-lg bg-bg p-4 font-mono text-xs text-ink">
{`cp .env.example .env
docker compose up -d --build
curl -s http://localhost:8080/readyz`}
          </pre>
        </div>

        <div className="rounded-xl border border-line bg-panel p-5">
          <h2 className="text-lg font-semibold text-ink">2. Create an agent API key in /app/agents</h2>
          <p className="mt-2 text-sm text-muted">
            Sign in via cookie session, open <strong>Agents</strong>, create an agent, and copy its <code className="font-mono text-allow">ngk_live_*</code> key (shown once).
          </p>
        </div>

        <div className="rounded-xl border border-line bg-panel p-5">
          <h2 className="text-lg font-semibold text-ink">3. Call through remote MCP or SDKs</h2>
          <pre className="mt-3 overflow-x-auto rounded-lg bg-bg p-4 font-mono text-xs text-ink">
{`// JavaScript (packages/sdk-js)
import { createClient } from '@nexora/sdk';
const client = createClient({ baseUrl: 'http://localhost:8080', apiKey: process.env.NEXORA_API_KEY });
const res = await client.callTool({
  sessionId: 'sess-1',
  serverId: 'notes',
  toolName: 'search',
  args: { query: 'roadmap' },
});`}
          </pre>
        </div>
      </div>
    </div>
  );
}
