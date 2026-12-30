# NEXORA GUARD — Architecture (Phase 1: Security Hardening)

NEXORA GUARD sits between AI agents and real company tools/data over HTTP and the Model Context Protocol (MCP). Every tool call must authenticate to a verified agent principal and pass through one deterministic pipeline before reaching any upstream system; every tool response is scanned and redacted before returning to the model.

> **Status disclaimer (Phase 4 — `phase4/launch`):** **Implemented and verified:** multi-tenancy (`FORCE RLS`, `withTenant()`), cookie+`ng_csrf` auth, tenant-scoped `GET /api/metrics`, account flows (`007`), `list_tenants_for_user` (`008`), monthly usage metering (`009_billing_and_usage.js`, `billing.mjs`), dummy-`scrypt2` login enumeration defense, atomic Redis Lua throttle, tenant-scoped SSE (`GET /v1/events`), OpenAPI 3.1, Fastify HTTP, `ngk_live_*` HMAC keys, O(1) `session_events`, remote `/mcp`, `AES-256-GCM` secrets, SSRF guard, tool pinning, dedicated `src/worker.mjs`, Ed25519 checkpoints, least-privilege `nexora_app`, `brand/` SVG kit, and `apps/web` (Next.js `15.5.31`, axe `0` violations across `22/22` routes in Phase 3.5). **Implemented, not verified:** live Stripe billing (`STRIPE_ENABLED=false`), `prod-like` Caddy TLS multi-replica runtime boot, AWS Terraform apply (RDS Proxy, S3 Object Lock, autoscaling, CloudWatch alarms), k6 load test (`k6` not installed locally), live `resend`/`smtp`, live CAPTCHA hook, CodeQL/Trivy CI runs. **Missing:** PNG/ICO raster exports, legacy `apps/dashboard` retirement, OIDC/SSO/MFA, third-party pentesting. Default regex scanner recall on unseen BIPIA is `0/75`; deterministic controls are primary.

## Production-Like Topology (`docker compose --profile prod-like`)

```mermaid
flowchart LR
  Client["Browser / AI Agent"] -->|"HTTPS + HSTS"| Caddy["Caddy Reverse Proxy"]
  Caddy -->|"/api/* /v1/* /mcp* /webhooks/*"| G1["gateway-a (stateless)"]
  Caddy --> G2["gateway-b (stateless)"]
  Caddy -->|"UI routes"| Web["Next.js web:3000"]
  G1 --> PG[("PostgreSQL 16 (FORCE RLS, nexora_app)")]
  G2 --> PG
  G1 --> Redis[("Redis 7 (rate limit, usage, pub/sub)")]
  G2 --> Redis
  Worker["worker (webhooks + Ed25519 checkpoints)"] --> PG
  Worker --> Redis
```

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

- **Atomic Cross-Agent Session Ownership (`replay.mjs`, `gateway.mjs`, `server.mjs`):**
  - Both `SessionRecorder` and `PostgresSessionRecorder` expose `claimSessionOwner(sessionId, agentId)` (and read-only `assertSessionOwner()`). Mismatches throw a typed `SessionOwnershipError` (`code: 'SESSION_OWNERSHIP_CONFLICT'`, `statusCode: 403`) whose message omits `ownerAgentId`.
  - `SecurityGateway.handleToolCall()` calls `claimSessionOwner()` **before** rate limiting, policy evaluation, upstream tool execution, and `auditStore.append()`.
  - In PostgreSQL, `claimSessionOwner()` runs `INSERT ... ON CONFLICT (session_id) DO NOTHING` followed by a fresh Read Committed `SELECT agent_id FROM session_traces WHERE session_id = $1` inside one transaction. Competing agents targeting the same brand-new `sessionId` block on the primary-key conflict until the winner commits, then read the winning `agent_id` and abort with HTTP `403`—preventing losing agents from writing audit or trace records. Concurrent requests from the **same** agent succeed and serialize appends cleanly via `FOR UPDATE`.
  - `server.mjs` maps `SessionOwnershipError` to **HTTP `403`**.
- **PostgreSQL Session Trace Integrity & Least-Privilege Role (`infra/postgres/001_init.sql`, `infra/postgres/002_app_role.sh`):**
  - `enforce_session_trace_integrity()` installs `trg_session_traces_no_delete` and `trg_session_traces_append_only`.
  - Rejects `DELETE`, modifications to immutable columns (`session_id`, `agent_id`, `recorded_at`, `label`), non-array `events`, truncation/same-length replacement (`new_len <= old_len`), and mutations of any existing element `events[0..old_len-1]`, while permitting legitimate appends (`events = events || $2::jsonb`).
  - Tradeoff: the PL/pgSQL prefix loop runs in `O(n)` relative to existing events per append. For very large long-lived sessions (10k+ events), migrating events to a normalized append-only `session_trace_events` child table with a `BEFORE UPDATE OR DELETE` trigger will keep appends `O(1)`.
  - `infra/postgres/002_app_role.sh` activates the restricted `nexora_app` role (`LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT`), revokes `PUBLIC` access on database/schema/tables/default privileges, and grants only:
    - `CONNECT` on DB `nexora` and `USAGE` on schema `public` (no `CREATE`).
    - `SELECT, INSERT` on `audit_logs`.
    - `SELECT, INSERT, UPDATE (status, resolved_at, resolved_by, resolution_note)` on `approvals`.
    - `SELECT, INSERT, UPDATE (events)` on `session_traces`.
  - Schema initialization, trigger updates, and migrations remain isolated to the privileged `nexora` owner role (via the dedicated `migrate` service running `node-pg-migrate`). Verified live against PostgreSQL 16 (`nexora_app`): `DELETE`, `TRUNCATE`, and `DROP TABLE` on `audit_logs`, `session_traces`, and `session_events` are rejected.
- **Multi-Agent Registry & Policy Administration (`agents.mjs`, `policy-store.mjs`, `policy.mjs`, `infra/postgres/003_agents_and_policies.sql`):**
  - `agents` table stores `agent_id`, `display_name`, `description`, `status` (`active`/`disabled`), unique nullable `token_hash` (lowercase 64-char SHA-256 hex only, never plaintext), `token_version`, `token_rotated_at`, `created_at`, `updated_at`.
  - Agent authentication checks `agentRegistry` first with constant-time `crypto.timingSafeEqual` and immediately rejects `disabled` or revoked agents. If an env-configured `agentId` is present in `agents`, its DB state overrides the static env credential.
  - `policy_rules` stores global (`agent_id IS NULL`) and agent-specific rules with soft revocation (`enabled = FALSE`), zero `DELETE` privileges for `nexora_app`, and guardrails locked ON.
  - `PolicyEngine` enforces strict floor precedence (`deny` > `require_approval` > `allow`), OR-combined guardrails (`redactOutput`, `scanOutputForInjection`, `quarantineOnHighInjection`), and stricter requests/second rate limits across matching global and agent rules. Admin APIs additionally reject weakening global restrictions with HTTP `409`.
  - All agent/policy mutations require `requireAdminAuth()` and append sanitized admin audit entries (`agent_registered`, `agent_updated`, `agent_enabled`, `agent_disabled`, `agent_token_rotated`, `agent_token_revoked`, `policy_rule_created`, `policy_rule_updated`, `policy_rule_revoked`) with zero credentials or token hashes.
- **Live infra verification status:** Local Docker Compose verification covers PostgreSQL 16 (running gateway as `nexora_app` with `audit_logs` + `session_traces` triggers, least-privilege grants on `agents` and `policy_rules`, approvals, session recording, replay, and restart persistence), Redis 7 sliding-window rate limiting, stdio MCP (`notes`), local `streamable_http` MCP, and two-hop `startMcpStdioProxy()`.
- **Token-based auth vs. OIDC/SSO:** Current admin/agent authentication uses static Bearer tokens (or SHA-256 hashes). Token rotation APIs, multi-tenant isolation, and OIDC/SSO for human reviewers remain future phases.
- **Heuristic guardrails:** Regex/obfuscation detection is a fast first layer, not a complete semantic prompt-injection defense; strict permissions and human approval remain the primary boundary.
- **Phase 0 Foundations implemented & verified:**
  - **Fastify HTTP layer (`apps/gateway/src/http/`):** `zod` request validation, structured `pino` JSON logging (redacting `authorization`/tokens), `X-Request-Id` propagation, compact JSON, 1 MiB body limit, CORS allowlist, raw-path traversal/malformed-encoding `400` guards, tolerant empty JSON body parsing, central typed error mapper, and encapsulated admin-route `onRequest` auth (rejects unauthenticated requests before body parsing).
  - **Observability:** `GET /healthz` (liveness), `GET /readyz` (Postgres + Redis readiness), `GET /api/health` (compat), and `GET /metrics` (`prom-client` `ng_*` series protected by `METRICS_TOKEN` or loopback-only in prod).
  - **Indexed `ngk_live_*` agent auth (`agents.mjs`):** HMAC-SHA256 with required `API_KEY_PEPPER` in prod, unique `key_prefix` lookup + `crypto.timingSafeEqual`, 30s in-memory LRU cache, Redis pub/sub `ng:auth:invalidate` cross-replica invalidation, async throttled `last_used_at`, and cached `hasAnyAgents()` removing `registry.list()` from the hot path.
  - **O(1) `session_events` (`infra/migrations/002_session_events.js`, `replay.mjs`):** Normalized append-only child table with atomic `event_count` increment on `session_traces`, replacing the O(N) JSONB array rewrite.
  - **Streaming audit verification (`audit.mjs`):** Keyset-paginated `iterateAuditEntries()` + `verifyAuditChainStreaming()` persisting per-tenant `last_verified_seq` / `last_verified_head_hash` in `tenant_audit_verification_state` (`FORCE RLS`, Migration 010). Checkpoint persistence failures are logged via pino (`audit_checkpoint_persist_failed`) and counted in `ng_audit_checkpoint_persist_failures_total` without failing integrity verification. Legacy singleton `audit_verification_state` is kept read-only for one release for rollback safety (Migration 011).
  - **Cross-replica policy sync (`policy-sync.mjs`):** `policy_versions` table bumped on create/update/revoke, Redis pub/sub `ng:policy:changed`, and 30s polling fallback. *(Known limitation: `policy_versions` is a global counter, so any tenant's policy change triggers every replica to reload all enabled tenant rules.)*
  - **Real Postgres 16 + Redis 7 benchmarks:** See [docs/PERFORMANCE.md](./docs/PERFORMANCE.md).
- **Phase 1 Multi-Tenant SaaS Core implemented & verified:**
  - **Hierarchy & Identity (`infra/migrations/005_multi_tenant_core.js`, `tenancy.mjs`, `tenant-db.mjs`):** `tenants`, `workspaces`, `users`, `memberships` (`owner`/`admin`/`reviewer`/`viewer`), `user_sessions` (SHA-256-hashed session & CSRF tokens, `HttpOnly` + `SameSite=Lax` + `Secure` in prod), and `scrypt` password hashing. Existing v1.0.0/Phase 0 records migrate cleanly into `default` tenant (`00000000-0000-0000-0000-000000000001`).
  - **PostgreSQL `FORCE ROW LEVEL SECURITY`:** Enabled and forced on all tenant-scoped tables (enforced automatically by `tests/integration/schema-rls-guard.live.test.mjs`), including `workspaces`, `memberships`, `agents`, `policy_rules`, `approvals`, `audit_logs`, `audit_chain_heads`, `audit_checkpoints`, `tenant_audit_verification_state`, `session_traces`, `session_events`, `upstream_servers`, `upstream_tools`, `tool_pins`, `webhook_endpoints`, `webhook_deliveries`, `tenant_usage_monthly`, and `tenant_billing`. Every tenant query runs through `withTenant(pool, tenantId, fn)` using transaction-local `set_config('app.tenant_id', $1, true)`. Unauthenticated `ngk_live_*` key prefix lookups use tightly scoped `SECURITY DEFINER` SQL functions (`lookup_agent_by_key_prefix`, `lookup_agent_by_legacy_token_hash`, `has_any_registered_agents`, `is_agent_registered_in_tenant`) so `nexora_app` (`NOBYPASSRLS`) can never scan `agents`.
  - **RLS Allowlist — Pre-Auth Tables (`account_tokens`, `user_sessions`):**
    - `account_tokens` (Migration 007) has a nullable `tenant_id` for pre-auth flows (email verification, password reset, invitations) queried before a tenant context exists. Cross-tenant exposure is prevented by storing SHA-256 token hashes only (never plaintext), atomic single-use `UPDATE ... SET consumed_at = NOW() WHERE consumed_at IS NULL`, strict expiry checks, and scoped lookup/consume methods in `account-flows.mjs`.
    - `user_sessions` (Migration 005) stores `tenant_id` for the user's active organization and is looked up by `HttpOnly` cookie before `app.tenant_id` is known. Cross-tenant exposure is prevented by storing SHA-256 session and CSRF token hashes only, checking `revoked_at IS NULL` and expiry, verifying membership via `list_tenants_for_user()` / `memberships` RLS on tenant switch, and confining `UPDATE` grants for `nexora_app` to `(tenant_id, revoked_at, last_seen_at)`.
  - **Global Tables Readable by `nexora_app` (`tenants`, `users`):** Neither table contains a `tenant_id` RLS key because organizations and user identities span tenants (users can hold memberships in multiple organizations). Compensating controls: strictly parameterized SQL queries (zero string interpolation), all lookups confined to `tenancy.mjs` / `account-flows.mjs` / `SECURITY DEFINER` `list_tenants_for_user(UUID)`, `scrypt2` password hashes never projected in API responses, and column-scoped `UPDATE` grants for `nexora_app`.
  - **Per-Tenant Composite Keys & Audit Chains:** Composite PKs `(tenant_id, agent_id)`, `(tenant_id, session_id)`, `(tenant_id, session_id, idx)`, and `UNIQUE(tenant_id, seq)` on `audit_logs`. Per-tenant `audit_chain_heads` (`SELECT ... FOR UPDATE`) replaces the global `pg_advisory_xact_lock(741852963)`. `audit_checkpoints` table is provisioned with append-only triggers (Ed25519 signing worker pending).
  - **Tenant-Scoped MCP Registry:** `upstream_servers` and `upstream_tools` tables with schema hashes, isolated per tenant.
  - **Redis Server-Clock Limiter:** `RedisRateLimiter` executes `redis.call('TIME')` inside Lua and prefixes keys with `t:<tenantId>:` for non-default tenants.
  - **RBAC & CSRF (`routes/auth.mjs`, `routes/tenants.mjs`, `routes/admin.mjs`):** `viewer` (read) → `reviewer` (resolve approvals) → `admin` (agents/policies/upstreams/replay) → `owner` (tenant/workspace/member management). Cookie mutations require constant-time `X-CSRF-Token`. Break-glass env Bearer tokens remain supported (`owner` role).
- **Still missing (Phases 2–4):** Ed25519 checkpoint signer worker, OIDC/SSO & magic-link login, remote Streamable HTTP MCP endpoint (`/mcp`), encrypted upstream credentials + tool pinning, and Next.js web app.
