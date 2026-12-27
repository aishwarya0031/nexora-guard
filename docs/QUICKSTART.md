# Protect an MCP Server in 5 Minutes

## 1. Start NEXORA GUARD

```bash
cp .env.example .env
# Set POSTGRES_PASSWORD, POSTGRES_APP_PASSWORD, API_KEY_PEPPER, CREDENTIALS_ENCRYPTION_KEY
docker compose up -d --build
curl -s http://localhost:8080/readyz
```

## 2. Create an Agent API Key

```bash
curl -X POST http://localhost:8080/api/agents \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"agentId":"research-agent","displayName":"Research Agent"}'
# Save the returned ngk_live_* token (shown once!)
```

## 3. Connect via Remote MCP Streamable HTTP (`POST /mcp`)

Point any MCP-compatible client at `http://localhost:8080/mcp` with header:

```text
Authorization: Bearer ngk_live_<prefix>_<secret>
```

- `tools/list` returns only tools permitted by the agent's policy, namespaced `<serverId>__<toolName>`.
- `tools/call` runs rate limiting, policy evaluation, tool-pin rug-pull verification, guardrails, approvals, output quarantine, redaction, and tamper-evident auditing.

## 4. Or Call via JavaScript / Python SDK

**JavaScript (`packages/sdk-js`):**

```js
import { createClient } from '@nexora/sdk';
const client = createClient({ baseUrl: 'http://localhost:8080', apiKey: process.env.NEXORA_API_KEY });
const res = await client.callTool({ sessionId: 'sess-1', serverId: 'notes', toolName: 'search', args: { query: 'roadmap' } });
```

**Python (`packages/sdk-python`):**

```python
from nexora_guard import NexoraClient
with NexoraClient("http://localhost:8080", api_key) as client:
    res = client.call_tool(session_id="sess-1", server_id="notes", tool_name="search", args={"query": "roadmap"})
```
