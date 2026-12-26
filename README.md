# NEXORA GUARD (MCP Security & Reliability Gateway)

An AI agent security and reliability gateway built around MCP (Model Context Protocol). Every agent tool call authenticates to a verified principal and passes through a single control plane enforcing permissions, human-in-the-loop approvals, guardrails, tamper-evident auditing, and replay-based regression tests.

See [ARCHITECTURE.md](./ARCHITECTURE.md) for system diagrams, Phase 1 security decisions, and remaining limitations.

## Phase 1 Security Hardening Status

| Requirement | Status | Notes |
| --- | --- | --- |
| 1. Agent auth on `POST /mcp/call` | Implemented & tested | Bearer token / SHA-256 hash verification via `timingSafeEqual`; `agentId` derived from credential; conflicting `body.agentId` returns `403`. |
| 2. Mandatory admin auth in production | Implemented & tested | `validateConfig()` aborts startup on missing/weak/placeholder tokens, missing `DATABASE_URL`/`REDIS_URL`, wildcard CORS, or `ALLOW_INSECURE_DEV_AUTH=true`. |
| 3. Authenticated approval reviewer identity | Implemented & tested | `POST /api/approvals/:id/resolve` derives `resolvedBy` from authenticated principal; conflicting `body.reviewer` returns `403`; resolutions logged to audit chain; dashboard no longer sends `reviewer`. |
| 4. PostgreSQL audit log + approvals | Implemented (contract-tested only) | `PostgresAuditStore` (with `allOrdered()` + `ping()`) and `PostgresApprovalInbox` (atomic `UPDATE` transitions) wired via `stores.mjs`. **Not yet tested against a live PostgreSQL server.** |
| 5. Redis sliding-window rate limiting | Implemented (contract-tested only) | `RedisRateLimiter` (atomic Lua + `crypto.randomUUID()` members + `ping()`) wired via `stores.mjs` with fail-closed startup. **Not yet tested against a live Redis server.** |
| 6. Authenticated MCP proxy | Implemented (handler-tested only) | `createMcpToolCallHandler()` & `startMcpStdioProxy()` enforce startup-bound or per-request credentials, reject `_meta.agentId` spoofing, and strip auth fields. **Not yet tested over live `@modelcontextprotocol/sdk` stdio transport.** |
| 7. No raw sensitive data in session recordings | Implemented & tested | `SessionRecorder` defensively redacts `args`, `recordedOutput`, and `metadata` (plus `hash_only` mode). `replaySession()` verifies redaction rules via synthetic category canaries. |

> **Production readiness note:** Phase 1 hardening is **not yet verified end-to-end** against live PostgreSQL, Redis, Docker Compose, or `@modelcontextprotocol/sdk` packages because Docker and network access (`npm install`) are unavailable in this environment. Do not deploy to production until live integration tests, TLS termination, secret management, and full dashboard builds are verified.

## Quickstart (Zero Dependencies — Node 20+)

```bash
npm test              # Runs tests/gateway.test.mjs + tests/security-hardening.test.mjs
npm run demo          # Malicious email -> CRM delete blocked -> human rejection
npm run eval          # 30-attack / 15-benign starter suite
npm run eval:replay   # Deliberate regression catch-rate test (with synthetic canary replay)
```

To run the HTTP server locally with authentication configured:

```bash
GATEWAY_ADMIN_TOKENS='{"alice":"<strong-admin-token-min-16-chars>"}' \
GATEWAY_AGENT_TOKENS='{"support-agent":"<strong-agent-token-min-16-chars>"}' \
npm run dev:gateway
```

Prefer SHA-256 hash maps in production (`GATEWAY_ADMIN_TOKEN_HASHES`, `GATEWAY_AGENT_TOKEN_HASHES`). Generate a hash with:

```bash
node -e "import('./apps/gateway/src/auth.mjs').then(m => console.log(m.hashToken('your-strong-token')))"
```

## Full Stack (Postgres + Redis + React Dashboard)

```bash
cp .env.example .env
# Edit .env with strong POSTGRES_PASSWORD, GATEWAY_ADMIN_TOKENS/HASHES, and GATEWAY_AGENT_TOKENS/HASHES
docker compose up --build
```

## Verified Results (Current Environment — Node `v20.17.0`)

Measured with in-memory stores and mock upstream executors (no live Postgres/Redis network hop; Postgres and Redis store tests use explicitly mocked drivers):

| Check | Measured Result |
| --- | --- |
| Unit, HTTP handler & contract tests (`npm test`) | **21 / 21 passed** (`82.4 ms`) |
| Malicious email demo (`npm run demo`) | Email quarantined, `2` redactions, `crm:delete_customer` paused & rejected, audit chain valid (`3` entries), replay baseline passed (`2` replayed, `1` approval retry skipped) |
| Attack suite (`npm run eval`) | **30 / 30 (100%)** blocked/flagged; **0 / 15 (0%)** benign wrongly blocked (small synthetic starter corpus) |
| In-process gateway latency (`npm run eval`) | **p50 `0.067 ms` / p95 `0.939 ms` / p99 `5.29 ms`** |
| Replay regression check (`npm run eval:replay`) | **3 / 3 (100%)** deliberate regressions caught (`security_downgrade`, `missed_guardrail`, `redaction_regression`); `0` false alarms on baseline |

## Not Yet Verified in This Environment

- `docker compose up --build` (Docker not installed)
- Live PostgreSQL execution of `infra/postgres/001_init.sql` triggers, `PostgresAuditStore`, and `PostgresApprovalInbox` under concurrent replicas
- Live Redis execution of `RedisRateLimiter` Lua script
- Live `@modelcontextprotocol/sdk` stdio transport (`npm install` unavailable offline)
- React dashboard `tsc -b && vite build` (`npm install` unavailable offline)
- Real TCP loopback binding tests (this sandbox blocks local loopback `connect EPERM`; HTTP integration tests dispatch directly through `server.emit('request', req, res)`)
