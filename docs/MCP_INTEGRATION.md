# MCP Integration Guide

NEXORA GUARD sits between AI agents and real Model Context Protocol (MCP) servers over **stdio** or **Streamable HTTP**.

## Transports Supported

1. **REST Interception (`POST /mcp/call` and `POST /v1/tool-calls`)**
   - Authenticates the agent via `Authorization: Bearer ngk_live_...` (or legacy SHA-256 token).
   - Ignores/rejects spoofed `agentId` fields in request bodies.
   - Enforces monthly quota when `BILLING_ENFORCED=true` (HTTP `429 quota_exceeded`).
   - Runs `SecurityGateway.handleToolCall()` (atomic session ownership claim, Redis rate limit, default-deny RBAC policy, inbound guardrails, human approval check, tool schema pin check, upstream call, outbound redaction/quarantine, tamper-evident audit append, session event append).

2. **Stdio Proxy (`apps/gateway/src/mcp-proxy.mjs`)**
   - Allows any MCP client to speak stdio MCP directly to NEXORA GUARD without bypassing gateway security controls.

3. **Remote Streamable HTTP MCP Endpoint**
   - Exposed under `apps/gateway/src/http/routes/mcp-remote.mjs` for MCP-native clients connecting over HTTP.

## Connecting Upstream MCP Servers

Configure static upstreams via `MCP_UPSTREAM_SERVERS` (or per-tenant encrypted upstreams via the web console `/app/tools` and admin API):

```env
UPSTREAM_MODE=mcp
# Local repository run:
MCP_UPSTREAM_SERVERS=[{"id":"notes","transport":"stdio","command":"node","args":["apps/gateway/src/demo-mcp-server.mjs"]}]
# Inside Docker container (WORKDIR /app):
MCP_UPSTREAM_SERVERS=[{"id":"notes","transport":"stdio","command":"node","args":["src/demo-mcp-server.mjs"]}]
```

### Security Rules Enforced Automatically
- Bearer tokens and credential-shaped env vars are never forwarded to upstream MCP servers.
- Remote URLs pass SSRF validation blocking private/loopback/metadata IP ranges (unless explicitly listed in `SSRF_ALLOWLIST_HOSTS`).
- Response payloads are capped at `MCP_MAX_RESPONSE_BYTES` (default 256 KiB).
- Tool schema changes trigger drift detection when pinned in `tool_pins`.
- Critical prompt-injection flags trigger fail-closed quarantine (HTTP `403`, `decision: "blocked_guardrail"`, no `sanitizedPreview`).
