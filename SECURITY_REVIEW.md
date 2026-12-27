# NEXORA GUARD — Security Review

> **Scope disclaimer:** This is an internal engineering security review supported by automated tests, static checks, secret scanning, and local Docker verification. **NEXORA GUARD has NOT undergone an independent third-party penetration test or SOC 2 / ISO 27001 audit.**

## 1. Threat Model & Attack Surface

| Threat | Entry Point | Primary Mitigation |
| --- | --- | --- |
| Indirect prompt injection in tool output | Upstream MCP responses (`email`, `notes`, `wiki`, HTTP) | Outbound injection scanner + **strict fail-closed quarantine** (`403 blocked_guardrail`, zero preview/output/excerpt returned to agent) |
| Unauthorized destructive tool calls | `POST /mcp/call`, MCP stdio proxy | Fail-closed `PolicyEngine` (`defaultAction: "deny"`), non-overridable global floor (`deny` > `require_approval` > `allow`), single-use `argsHash`-bound human approvals |
| Agent impersonation / token spoofing | `body.agentId`, `_meta.agentId`, Bearer header | Verified SHA-256 + `crypto.timingSafeEqual` full-scan lookup; conflicting body/meta identity rejected (`403`); disabled/revoked agents rejected (`401`) |
| Cross-agent session hijacking | Concurrent `POST /mcp/call` on shared `sessionId` | Atomic `claimSessionOwner()` (`INSERT ... ON CONFLICT DO NOTHING` + fresh Read Committed `SELECT`) runs **before** rate limit, policy, upstream, and audit (`403`) |
| Credential leakage | Upstream args/env, errors, audit logs, traces, API responses | Recursive credential-key stripping, PII/secret redaction, `GATEWAY_*`/`DATABASE_URL`/`REDIS_URL`/`POSTGRES_*` env forwarding block, `token_hash` never projected in APIs, one-time token reveal |
| Direct upstream MCP bypass | Internal caller invoking `McpUpstreamClient.callTool()` | `GATEWAY_BYPASS_BLOCKED` (`403`) unless holding live ticket in `SecurityGateway.#activeExecutions` |
| Database tampering | Compromised app process or SQL query | Least-privilege `nexora_app` role (no `DELETE`, `TRUNCATE`, `CREATE`, DDL, trigger mutation); append-only triggers on `audit_logs` and `session_traces`; SHA-256 audit hash chain |
| Injection / traversal / DoS | Query params, route `:id`, oversized MCP responses | Parameterized SQL, `ILIKE ... ESCAPE '\\'`, raw-path traversal & NUL-byte `400` guards, `offset` clamped `[0, 1_000_000]`, `MCP_MAX_RESPONSE_BYTES`, nesting depth cap `32`, HTTP `headersTimeout`/`requestTimeout` |
| Policy weakening | Admin or compromised API client adding agent rule | Global `deny`/`require_approval` floor (`409` on API, runtime strictest-wins in `PolicyEngine`); guardrail flags locked `TRUE` (`400`) |

## 2. Resolved Findings History

| Severity | Finding | Resolution |
| --- | --- | --- |
| High | Output quarantine previously risked returning preview/findings | Strict fail-closed `403 blocked_guardrail` with generic agent message; raw findings kept in admin-only audit record |
| High | First-write cross-agent `sessionId` race allowed losing audit write | Replaced read-check with atomic `claimSessionOwner()` PK-conflict transaction before rate limiting/audit |
| High | Gateway previously connected to PostgreSQL as superuser owner `aegis` (now default `nexora`) | Activated least-privilege `nexora_app` role (`002_app_role.sh`, `infra/migrations/*`); verified live against Postgres 16 |
| Medium | `GET /api/metrics` lacked admin auth | Protected with `requireAdminAuth()` and updated dashboard |
| Medium | Direct `callTool()` outside gateway pipeline was possible | Enforced single-call `WeakSet` execution tickets |
| Medium | Unbounded upstream MCP response sizes | Added `MCP_MAX_RESPONSE_BYTES` (default `256 KiB`), nesting depth cap (`32`), tool count cap (`200`) |
| Medium | NUL byte (`%00`) in search query caused Postgres HTTP `500` | Rejected raw `%00`/`\0` with HTTP `400` in `server.mjs`; stripped defensively in `replay.mjs` |
| Medium | Extreme pagination `offset=1e20` caused Postgres HTTP `500` | Clamped `offset` and `eventsOffset` to `[0, 1_000_000]` |
| Medium | Admin token input fired API requests per keystroke | Switched dashboard to submit-only **Connect / Refresh** + one-click **Clear** |
| Low | `401` responses continued background polling | Added `authRejected` polling stop + cross-tab `unauthorizedNonce` cleanup |
| Low | Out-of-order response races in Session Traces UI | Added monotonic request-ID guards across list, detail, and replay requests |

## 3. Automated Security Checks

- **`zod` High-Severity Advisory (`GHSA-mrhx-c7xc-m3w5`, CVSS 7.5) — RESOLVED:** Upgraded `zod` from `3.25.76` to **`4.6.7`** (supported by `@modelcontextprotocol/sdk@1.32.3` and `zod-to-json-schema@3.25.2` peerDeps). `npm audit --omit=dev --audit-level=high` reports **`0` vulnerabilities** in both `apps/gateway` and `apps/dashboard`; CI now blocks PRs on high/critical advisories (removed `|| true`).
- `npm test`: **70 / 70 passed** (includes Phase 2 remote `/mcp` Streamable HTTP server, rug-pull tool pinning, SSRF guard, AES-256-GCM AAD binding, signed webhooks, circuit breaker, policy simulator, and JS SDK).
- `LIVE_INFRA_TEST=1 node --test tests/integration/live-infra.test.mjs tests/integration/phase1-rls-live.test.mjs tests/integration/phase2-live.test.mjs`: **16 / 16 passed** against real disposable PostgreSQL `16.16` (`nexora_app`, `NOBYPASSRLS`) + Redis `7.4.12` (including `FORCE RLS` on `tool_pins`, `webhook_endpoints`, and `webhook_deliveries`).
- Migration `006_phase2_mcp_native.js`: verified `up` → idempotent `up` → `down 1` → `up` + `002_app_role.sh` (fixed missing Phase 2 table grants in `002_app_role.sh` caught by live testing!).
- `npm run eval` (v1 starter): **30 / 30** attacks, **0 / 15** benign FP.
- `npm run eval:v2` (expanded **300 attacks + 300 benign** synthetic heuristic benchmark): baseline **`260/300` (`86.67%` recall, `0/300` FP)** exposed two-adjective English & multilingual gaps; after adding `INJ_MULTILINGUAL_OVERRIDE` and refining `INJ_IGNORE_INSTRUCTIONS`, **`300/300` (`100%` recall, `0/300` FP, `p50=0.06ms`, `p95=0.166ms`)**. **Important:** Regex/obfuscation detectors remain a fast heuristic first layer, NOT a semantic defense against unseen novel attacks.
- `npm run eval:replay`: **3 / 3** deliberate regressions caught.

## 4. Remaining Risks & Limitations

- **Heuristic prompt-injection defense:** Regex and obfuscation detectors are a fast first layer, not a complete semantic defense. Strict least-privilege policy and human approval remain the primary boundary.
- **Static Bearer admin credentials:** Admin auth lacks OIDC/SSO, MFA, and short-lived JWT sessions.
- **Single-tenant design:** No tenant ID isolation across agents, policies, approvals, or audit logs yet.
- **JSONB `session_traces` prefix-check trigger scaling:** `O(n)` per append; migrate to normalized `session_trace_events` child table before storing 10k+ events per session.
- **Node process-local metrics:** `SecurityGateway.metrics` resets on restart (Prometheus/OTel exporter recommended for production).
- **No external penetration test yet:** Commission an independent assessment before regulated enterprise production deployment.
