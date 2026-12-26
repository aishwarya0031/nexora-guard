# NEXORA GUARD — Architecture (Phase 1: Security Hardening)

NEXORA GUARD sits between AI agents and real company tools/data over HTTP and the Model Context Protocol (MCP). Every tool call must authenticate to a verified agent principal and pass through one deterministic pipeline before reaching any upstream system; every tool response is scanned and redacted before returning to the model.

> **Status disclaimer:** Phase 1 security hardening is implemented in code and verified with unit, in-process HTTP handler, and mocked-driver contract tests. **It is not yet verified against live PostgreSQL, live Redis, Docker Compose, or `@modelcontextprotocol/sdk` transport processes, and should not be claimed production-ready until those end-to-end checks pass.**

## High-Level System Architecture

```mermaid
flowchart LR
  Agent["AI Agent / MCP Client"] -->|"Bearer Token / Bound Stdio"| Auth["1. TokenAuthenticator (SHA-256 + timingSafeEqual)"]
  Auth --> Gateway["NEXORA GUARD Gateway"]
  subgraph Pipeline["Gateway Pipeline"]
    RL["2. Rate Limiter"]
    Pol["3. Policy Engine (fail-closed)"]
    InG["4. Inbound Guardrails (args redact + injection)"]
    Appr["5. Approval Inbox (single-use, argsHash bound)"]
    OutG["6. Outbound Guardrails (scan + PII/secret redact)"]
    Aud["7. Append-Only Audit Log (SHA-256 hash chain)"]
    Rec["8. Session Recorder (redacted + canary replay)"]
  end
  Gateway --> RL --> Pol --> InG --> Appr
  Appr -->|"allowed or approved once"| Tools["Upstream MCP Tool Servers"]
  Tools --> OutG --> Agent
  RL --> Aud
  Pol --> Aud
  Appr --> Aud
  OutG --> Aud
  OutG --> Rec
  Aud --> PG[("PostgreSQL (append-only triggers)")]
  Appr --> PG
  RL --> Redis[("Redis (Lua sliding window)")]
  Dash["React Dashboard"] -->|"Admin Bearer Token"| Gateway
  Dash -->|"POST /api/approvals/:id/resolve"| Appr
```

## Phase 1 Security Decisions

1. **Verified Agent Identity (`auth.mjs`, `server.mjs`, `mcp-proxy.mjs`):**
   - `POST /mcp/call` verifies `Authorization: Bearer <token>` against `GATEWAY_AGENT_TOKENS` or SHA-256 `GATEWAY_AGENT_TOKEN_HASHES` using fixed-length digests and `crypto.timingSafeEqual` (scanning the full credential list without early exit).
   - `agentId` is always derived from the verified credential. Supplying a conflicting `body.agentId` returns **`403 Forbidden`**.
   - `mcp-proxy.mjs` never trusts bare `_meta.agentId` and never falls back to `'mcp-agent'`. It requires either a startup-verified `agentToken` (`bound_stdio`) or per-request `_meta.authorization` / `_meta.authToken`, rejects conflicts, and strips credentials before forwarding or auditing.
2. **Mandatory Fail-Closed Admin Auth & Startup Validation (`config.mjs`, `server.mjs`):**
   - `validateConfig()` aborts startup when `NODE_ENV=production` (or `GATEWAY_ENV=production`) if admin credentials, agent credentials, `DATABASE_URL`, or `REDIS_URL` are missing, if plaintext tokens are `< 16` chars or known placeholders, if `ALLOWED_ORIGINS` contains `*`, or if `ALLOW_INSECURE_DEV_AUTH=true`.
   - Outside production, protected routes still fail closed (`401`) unless credentials are configured or `ALLOW_INSECURE_DEV_AUTH=true` is explicitly opted into (which logs a startup warning).
3. **Authenticated Reviewer Binding (`server.mjs`, `approvals.mjs`, `App.tsx`):**
   - `POST /api/approvals/:id/resolve` derives `resolvedBy` strictly from the authenticated admin principal. Supplying a conflicting `body.reviewer` returns **`403 Forbidden`**.
   - Approval resolution events (`approval_granted` / `approval_rejected`) are appended to the tamper-evident audit chain.
   - `ApprovalInbox.resolve()` and `PostgresApprovalInbox.resolve()` reject empty reviewer identities and map errors cleanly to `400`, `401`, `404`, and `409`.
4. **PostgreSQL Persistence (`stores.mjs`, `audit.mjs`, `approvals.mjs`, `infra/postgres/001_init.sql`):**
   - `createRuntimeStores()` initializes `PostgresAuditStore` and `PostgresApprovalInbox` whenever `DATABASE_URL` is configured, verifies connectivity with `SELECT 1`, and **fails closed** on error (never falls back silently to in-memory stores).
   - `PostgresAuditStore` serializes hash-chain appends with `pg_advisory_xact_lock(741852963)` and exposes `allOrdered()` for `/api/audit/verify`. PostgreSQL triggers forbid `UPDATE` and `DELETE` on `audit_logs`.
   - `PostgresApprovalInbox` performs atomic conditional `UPDATE ... WHERE status = ... AND expires_at > NOW()` transitions to prevent TOCTOU double-resolution or double-consumption across replicas.
5. **Redis Rate Limiting (`rate-limiter.mjs`, `stores.mjs`):**
   - When `REDIS_URL` is set, `createRuntimeStores()` connects `ioredis`, checks `PING`, and instantiates `RedisRateLimiter` (atomic Lua sliding window using `crypto.randomUUID()` ZSET members). Errors propagate rather than silently failing open.
6. **Zero-Raw-Secret Session Recording & Canary Replay (`replay.mjs`, `gateway.mjs`):**
   - `gateway.mjs` passes redacted `args`, redacted `output`, and redacted `metadata` to `SessionRecorder`; `SessionRecorder.recordEvent()` also redacts defensively on ingest (plus optional `captureArgsMode: 'hash_only'`).
   - Redaction regressions are verified during `replaySession()` using **synthetic category canaries** (`expectedRedactionCategories`), so baseline replay passes cleanly without storing real customer secrets or PII.

## Remaining Limitations

- **Live infra verification pending:** No Docker, PostgreSQL, Redis, or `@modelcontextprotocol/sdk` package installation was available during Phase 1 verification. Postgres and Redis stores are verified with mocked-driver contract tests only.
- **Session traces in memory:** `session_traces` table exists in `infra/postgres/001_init.sql`, but a `PostgresSessionRecorder` is not yet wired into `stores.mjs`.
- **Token-based auth vs. OIDC/SSO & RBAC:** Current admin/agent authentication uses static Bearer tokens (or SHA-256 hashes). Per-tool/per-tenant RBAC, token rotation APIs, and OIDC/SSO for human reviewers remain future phases.
- **Heuristic guardrails:** Regex/obfuscation detection is a fast first layer, not a complete semantic prompt-injection defense; strict permissions and human approval remain the primary boundary.
- **Metrics in memory:** Gateway latency/count metrics in `SecurityGateway` are process-local rather than exported to Prometheus/OTel.
