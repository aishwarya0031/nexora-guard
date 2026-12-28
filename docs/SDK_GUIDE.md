# Developer SDK Guide

NEXORA GUARD ships lightweight JavaScript/TypeScript and Python SDK clients under `packages/`.

## Authentication

All agent tool calls authenticate using a database-managed API key (`ngk_live_...`), created in **Console → Agents** and displayed once:

```bash
export NEXORA_GATEWAY_URL="http://127.0.0.1:8080"
export NEXORA_AGENT_API_KEY="ngk_live_replace_me"
```

Never hardcode API keys or commit `.env` files.

## JavaScript / TypeScript SDK

Located under `packages/sdk-js/` (zero heavy dependencies, uses native `fetch`). Pass your gateway URL and API key, then call `callTool({ sessionId, serverId, toolName, args })`:

```js
import { NexoraClient } from './packages/sdk-js/src/index.mjs';

const client = new NexoraClient({
  baseUrl: process.env.NEXORA_GATEWAY_URL,
  apiKey: process.env.NEXORA_AGENT_API_KEY,
});

const res = await client.callTool({
  sessionId: 'sess-demo-1',
  serverId: 'notes',
  toolName: 'search',
  args: { query: 'roadmap' },
});
```

Handles `200` (allowed), `202` (`pending_approval` with `approvalId`), `403` (`denied` or `blocked_guardrail`), `429` (`rate_limited` or `quota_exceeded`), and `502` (`upstream_error`).

## Python SDK

Located under `packages/sdk-python/`. Install into a virtual environment and run tests:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e packages/sdk-python
pytest packages/sdk-python
```

The Python SDK connects directly to `POST /mcp/call` (verified live against the Docker gateway in Phase 2 reliability testing).

## OpenAPI Specification

Inspect the generated OpenAPI 3.1 contract from any running gateway at `GET /openapi.json`.
