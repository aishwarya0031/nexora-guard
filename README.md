# NEXORA GUARD (MCP Security & Reliability Gateway)

An AI agent security and reliability gateway built around the Model Context Protocol (MCP). Every agent tool call authenticates to a verified principal and passes through a single deterministic pipeline enforcing rate limits, fail-closed permissions, human-in-the-loop approvals, prompt-injection guardrails, PII/secret redaction, tamper-evident append-only auditing, and replay-based regression tests.

See [DEMO_GUIDE.md](./DEMO_GUIDE.md), [ARCHITECTURE.md](./ARCHITECTURE.md), [SECURITY.md](./SECURITY.md), [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md), [docs/SELF_HOSTING.md](./docs/SELF_HOSTING.md), [docs/MCP_INTEGRATION.md](./docs/MCP_INTEGRATION.md), [docs/SDK_GUIDE.md](./docs/SDK_GUIDE.md), [SECURITY_REVIEW.md](./SECURITY_REVIEW.md), [DEPLOYMENT_GUIDE.md](./DEPLOYMENT_GUIDE.md), [OPERATIONS_RUNBOOK.md](./OPERATIONS_RUNBOOK.md), [PROJECT_COMPLETION.md](./PROJECT_COMPLETION.md), [CHANGELOG.md](./CHANGELOG.md), and [CONTRIBUTING.md](./CONTRIBUTING.md).

## 5-Minute Quickstart

```bash
git clone https://github.com/aishwarya0031/nexora-guard.git
cd nexora-guard
cp .env.example .env && chmod 600 .env
# Fill POSTGRES_PASSWORD, POSTGRES_APP_PASSWORD, API_KEY_PEPPER, CREDENTIALS_ENCRYPTION_KEY
# (and NEXORA_DOMAIN=localhost for local TLS).
docker compose --profile prod-like up -d --build
curl -k https://localhost/readyz
```

For local email-flow testing, add `--profile dev` to start Mailpit at `http://127.0.0.1:8025`.
See [docs/SELF_HOSTING.md](./docs/SELF_HOSTING.md) for Render/Fly.io and [docs/SDK_GUIDE.md](./docs/SDK_GUIDE.md) for JS/Python clients.

## Status and Limitations (Phase 4 — `phase4/launch`, Not Production-Ready)

- **Implemented and verified:** Multi-tenant RLS (`FORCE RLS`, `withTenant()`), cookie + `ng_csrf` auth, RBAC matrix, tenant-scoped `GET /api/metrics`, per-tenant `audit_chain_heads` + Ed25519 checkpoints, remote MCP Streamable HTTP (`POST /mcp`) + `POST /v1/tool-calls`, `AES-256-GCM` secrets, DNS SSRF guard, tool pinning, continuous webhook worker (`FOR UPDATE SKIP LOCKED`), account flows (`007`), `list_tenants_for_user` (`008`), dummy-`scrypt2` login enumeration defense, atomic Redis Lua login throttle, tenant-scoped SSE (`GET /v1/events`), OpenAPI 3.1 (`GET /openapi.json`), JS & Python SDKs, `brand/` SVG kit, Next.js `15.5.31` web console (`apps/web`, axe `0` violations across `22/22` routes in Phase 3.5), **Phase 4 monthly usage metering (`009_billing_and_usage.js`, `billing.mjs`, `routes/billing.mjs`), env-flagged Stripe HMAC-SHA256 webhook verification + idempotency, multi-stage non-root gateway Dockerfile + dedicated `src/worker.mjs`, `dev`/`prod-like` Compose profiles with Caddy TLS+HSTS, CodeQL + Trivy/CycloneDX CI workflows, `SECURITY.md`, `docs/THREAT_MODEL.md`, `docs/SELF_HOSTING.md`, `docs/MCP_INTEGRATION.md`, `docs/SDK_GUIDE.md`, and `scripts/loadtest-k6.js`**.
- **Implemented, not verified:** **Live Stripe mode** (`STRIPE_ENABLED=false` default — Checkout/Portal/webhooks tested with mocks only), **AWS Terraform cloud apply** (`infra/cloud/terraform/` — no AWS account provisioned), **k6 sustained load test** (`k6` is not installed locally — no k6 numbers claimed), **full `prod-like` Caddy stack boot** (validated with `docker compose --profile prod-like config --quiet` only to preserve tight host disk), real transactional email (`resend`/`smtp`), live CAPTCHA provider integration, Trivy/CodeQL GitHub Actions runs (awaiting CI).
- **Missing:** Raster PNG/ICO brand exports, retirement of legacy `apps/dashboard`, OIDC/SSO & MFA, external third-party penetration testing, SOC 2 / ISO 27001 certification.
- **Honest eval disclaimer (external unseen BIPIA = `0/75` recall):** The default regex/obfuscation scanner (`apps/gateway/src/guardrails.mjs`) does **NOT** protect against indirect prompt injection in general. Against the external, unseen **`microsoft/BIPIA`** benchmark (MIT, commit `a004b69ec0dd446e0afd461d98cb5e96e120a5d0`), it detected **`0 / 75` attacks (`0.0%` recall)** and **`0 / 150` benign false positives (`0.0%` FPR)**. **Deterministic controls** (fail-closed permissions, single-use human approvals, tool pinning, tenant isolation, and tamper-evident audit logging) are the **primary protection**. See [docs/EVALS.md](./docs/EVALS.md).

## Current Architecture

Every tool call (HTTP `POST /mcp/call` or MCP proxy `tools/call`) flows through one pipeline:

1. **Authentication (`auth.mjs`)** — Bearer tokens or SHA-256 token hashes verified with `crypto.timingSafeEqual` (full-list scan). Agent IDs and approval reviewer IDs come strictly from verified credentials; conflicting `body.agentId`, `body.reviewer`, or `_meta.agentId` values are rejected (`403`).
2. **Edge Validation (`server.mjs`, `mcp-proxy.mjs`, `mcp-client.mjs`)** — Raw-pathname traversal/encoding guard (`400`), `decodeRouteParam()` on `:id` routes, unambiguous `serverId` (dots disallowed) and `toolName` validation.
3. **Rate Limiting (`rate-limiter.mjs`)** — Sliding-window per `(agentId, serverId, toolName)` (`InMemoryRateLimiter` locally; atomic Lua `RedisRateLimiter` when `REDIS_URL` is configured).
4. **Fail-Closed Policy Engine (`policy.mjs`, `policy.example.json`)** — Explicit `allow`, `require_approval`, or `deny` rules with `defaultAction: "deny"`.
5. **Inbound Guardrails & Redaction (`guardrails.mjs`)** — Redacts arguments & metadata for auditing and blocks critical prompt-injection payloads in tool arguments.
6. **Human Approval Inbox (`approvals.mjs`)** — Mutating/sensitive tools pause (`pending_approval`, HTTP `202`). Approvals bind to `sha256(canonical({ agentId, serverId, toolName, args }))`, expire after `APPROVAL_TTL_MS`, and are **single-use** (`approved` → `consumed`). Resolution events are audited.
7. **Gateway-Only Upstream MCP Execution (`gateway.mjs`, `mcp-client.mjs`)** — Direct calls to `McpUpstreamClient.callTool()` or `McpUpstreamManager.callTool()` throw `GATEWAY_BYPASS_BLOCKED` (`403`). Only `createGatewayExecutor(gateway)` with a live, short-lived execution ticket held in `SecurityGateway.#activeExecutions` can invoke upstream tools (API-boundary control within one Node process).
8. **Outbound Guardrails, Limits & Quarantine (`mcp-client.mjs`, `guardrails.mjs`, `gateway.mjs`)** — Bounded response byte limits (`MCP_MAX_RESPONSE_BYTES`), nesting depth (`32`), tool-count caps (`MCP_MAX_TOOLS_PER_SERVER`), per-call timeouts, redacted upstream error messages, injection scanning/quarantine, PII/secret redaction, and redacted `guardrailFlags[].excerpt`.
9. **Tamper-Evident Audit Log (`audit.mjs`, `infra/postgres/001_init.sql`)** — SHA-256 `prevHash -> entryHash` chain (in-memory, JSONL, or PostgreSQL with advisory lock and `BEFORE UPDATE OR DELETE` append-only triggers).
10. **Persistent PostgreSQL Session Tracing, Atomic Ownership Claim & Canary Replay (`replay.mjs`, `stores.mjs`, `infra/postgres/001_init.sql`, `infra/postgres/002_app_role.sh`)** — When `DATABASE_URL` is configured, `PostgresSessionRecorder` persists sanitized traces to `session_traces` with transactional `FOR UPDATE` row locking and append-only JSONB event arrays. On every non-replay tool call, `gateway.mjs` calls `claimSessionOwner(sessionId, agentId)` **before** rate limiting, policy evaluation, upstream execution, or auditing. In PostgreSQL, `claimSessionOwner()` executes `INSERT ... ON CONFLICT (session_id) DO NOTHING` followed by a fresh Read Committed `SELECT agent_id` inside one transaction—so competing agents racing for the same brand-new `sessionId` block on the primary-key conflict and fail deterministically with `SessionOwnershipError` (`SESSION_OWNERSHIP_CONFLICT`, HTTP `403`) without writing any losing audit or trace record (error messages omit `ownerAgentId`). PostgreSQL triggers (`trg_session_traces_no_delete`, `trg_session_traces_append_only`) reject `DELETE`, metadata mutation (`session_id`, `agent_id`, `recorded_at`, `label`), truncation, replacement, and historical event modification while allowing legitimate appends. `infra/postgres/002_app_role.sh` provisions the least-privilege `nexora_app` runtime role (`CONNECT`, `USAGE`, `SELECT/INSERT` on `audit_logs`, and column-scoped `UPDATE` on `approvals` and `session_traces`, withholding `DELETE`, `TRUNCATE`, `CREATE`, and DDL); schema migrations remain isolated to the privileged `nexora` owner role (run via the dedicated `migrate` job). Defensively strips credential keys and redacts `args`, `recordedOutput`, and `metadata` (plus `hash_only` mode). `GET /api/sessions` and `GET /api/sessions/:id` expose admin-authenticated paginated inspection. `replaySession()` verifies redaction coverage with synthetic category canaries.
11. **Multi-Agent Registry & Policy Administration (`agents.mjs`, `policy-store.mjs`, `policy.mjs`, `infra/postgres/003_agents_and_policies.sql`)** — Admins can register independent agents with CSPRNG credentials (`nxg_` + 256-bit base64url), storing **SHA-256 hashes only** (`token_hash` unique index, `NULL` on revocation; plaintext returned once on creation/rotation). Disabling, rotating, or revoking takes effect immediately and overrides static env credentials for the same `agentId`. Dynamic policy rules live in `policy_rules` (soft-revoked via `enabled = FALSE`; no SQL `DELETE` privilege granted to `nexora_app`). `PolicyEngine` enforces strict floor precedence (`deny` > `require_approval` > `allow`), OR-combined guardrails, and stricter rate limits so agent-specific rules can never weaken global restrictions or disable output redaction/injection scanning/quarantine. Every admin action is appended to the tamper-evident audit chain without credentials or hashes.

## Folder Structure

```text
agent-gateway/
├── .env.example                       # Environment variable template (safe placeholders only)
├── .gitignore                         # Excludes node_modules, dist, .env*, *.tsbuildinfo, *.zip
├── ARCHITECTURE.md                    # Diagrams, threat model, Phase 1 decisions
├── README.md                          # Project handover & usage documentation
├── docker-compose.yml                 # Postgres 16 + Redis 7 + Gateway + Dashboard (not yet tested live)
├── package.json                       # Root scripts: dev:gateway, demo:mcp-server, test, demo, eval, eval:replay
├── apps/
│   ├── gateway/
│   │   ├── Dockerfile                 # node:20-alpine, npm ci --omit=dev, USER node (not yet built)
│   │   ├── package.json               # @modelcontextprotocol/sdk, pg, ioredis, zod, typescript
│   │   ├── package-lock.json
│   │   ├── tsconfig.json              # checkJs typechecking config
│   │   ├── policy.example.json        # Fail-closed starter policy (notes, crm, email, db, shell)
│   │   └── src/
│   │       ├── approvals.mjs          # ApprovalInbox + atomic PostgresApprovalInbox
│   │       ├── audit.mjs              # InMemory, JSONL, PostgresAuditStore + hash-chain verifier
│   │       ├── auth.mjs               # Constant-time Bearer token / SHA-256 verifier
│   │       ├── config.mjs             # Env loader + fail-closed production validator
│   │       ├── demo-mcp-server.mjs    # Harmless stdio demo MCP server (notes.search, stub delete_note)
│   │       ├── gateway.mjs            # Core SecurityGateway pipeline + execution ticket guard
│   │       ├── guardrails.mjs         # Prompt-injection scanner + PII/secret redactor
│   │       ├── mcp-client.mjs         # @modelcontextprotocol/sdk client + atomic refresh + size limits
│   │       ├── mcp-proxy.mjs          # Authenticated MCP stdio proxy server adapter
│   │       ├── policy.mjs             # PolicyEngine (strict global floor) + canonical SHA-256 hash helper
│   │       ├── policy-store.mjs       # InMemory/PostgresPolicyStore (soft-revoke, guardrail lock)
│   │       ├── agents.mjs             # InMemory/PostgresAgentRegistry (CSPRNG + SHA-256 hash only)
│   │       ├── rate-limiter.mjs       # InMemoryRateLimiter + Lua RedisRateLimiter
│   │       ├── replay.mjs             # Redacted SessionRecorder + canary replay runner
│   │       ├── server.mjs             # HTTP gateway + admin/agent/tools/metrics API
│   │       ├── stores.mjs             # Fail-closed runtime factory for Postgres & Redis
│   │       └── types.d.ts             # Shared TypeScript contracts
│   └── dashboard/
│       ├── Dockerfile                 # Multi-stage Vite build served by serve, USER node (not yet built)
│       ├── index.html
│       ├── package.json               # React 19, Vite 6, TypeScript 5
│       ├── package-lock.json
│       ├── tsconfig.json
│       ├── vite.config.ts
│       └── src/
│           ├── App.tsx                # Admin-authenticated Inbox, Audit Log, Metrics, Sessions, Agents & MCP Tools tabs
│           ├── SessionTracesTab.tsx   # Paginated Session Traces explorer, filters, redacted detail & replay UI
│           ├── AgentsTab.tsx          # Agent registration, rotate/revoke/disable, one-time token banner & policy admin
│           ├── index.css              # Dark charcoal theme with restrained purple accent
│           ├── main.tsx
│           └── vite-env.d.ts
├── infra/postgres/
│   ├── 001_init.sql                   # Schema + append-only triggers (privileged owner role)
│   ├── 002_app_role.sh                # Least-privilege nexora_app runtime role provisioning
│   └── 003_agents_and_policies.sql    # Persistent agents & policy_rules tables + column grants
├── evals/
│   ├── attacks.json                   # 30 synthetic attack cases + 15 benign baseline cases
│   ├── run-eval.mjs                   # Attack block rate, false positives, latency percentiles
│   └── run-replay-check.mjs           # Deliberate regression catch-rate check
├── scripts/demo-email-attack.mjs      # Malicious email -> CRM delete blocked -> human rejection
└── tests/
    ├── gateway.test.mjs               # Core gateway tests (7)
    ├── security-hardening.test.mjs    # Phase 1 auth, spoof, PG/Redis contract, privacy tests (14)
    ├── mcp-integration.test.mjs       # Live stdio MCP SDK + review regression tests (13)
    ├── security-phase2.test.mjs       # Metrics auth, bypass block, size, route params, refresh (6)
    ├── strict-quarantine.test.mjs     # Strict fail-closed output/input quarantine tests (4)
    ├── rbac-and-interop.test.mjs      # Agent RBAC, live streamable HTTP MCP & stdio proxy tests (4)
    ├── session-traces-postgres.test.mjs # PG session trace contract, ownership race (403) & replay tests (7)
    └── agents-and-policies.test.mjs   # Multi-agent lifecycle, rotation, revocation, policy floor & PG contracts (4)
```

## Implementation & Verification Matrix

| Component | Status | Verified How |
| --- | --- | --- |
| Auth (`POST /mcp/call`, admin routes, reviewer binding) | **Implemented & verified** | Unit + in-process HTTP tests (`server.emit('request', ...)`) |
| Mandatory prod startup validation (`validateConfig`) | **Implemented & verified** | Unit tests covering missing/weak/placeholder secrets & persistence |
| Policy, guardrails, redaction (`excerpt`, errors, args, metadata) | **Implemented & verified** | Unit tests, `npm run demo`, `npm run eval` |
| Gateway-only execution tickets & response size/depth limits | **Implemented & verified** | Unit + live stdio tests (`security-phase2.test.mjs`) |
| Safe route param validation & raw-path traversal guard | **Implemented & verified** | Unit + HTTP handler tests (`security-phase2.test.mjs`) |
| Atomic tool-catalog refresh & `schemaHash` drift diff | **Implemented & verified** | Mocked-SDK + HTTP tests (`security-phase2.test.mjs`) |
| Upstream MCP client (`stdio`) + demo server (`notes`) | **Implemented & live-tested** | Real `@modelcontextprotocol/sdk` (`1.32.3`) stdio child process tests |
| MCP proxy handler (`createMcpToolCallHandler`) | **Implemented & live-tested** | Verified identity, spoofing rejection & live `notes.search` call |
| Gateway JSDoc TypeScript checks | **Passing (0 errors)** | `apps/gateway`: `npm run typecheck` |
| React Dashboard production build | **Passing (0 errors)** | `apps/dashboard`: `npm run build` (`tsc -b && vite build`) |
| Upstream MCP client (`streamable_http`) | **Implemented & live-tested (local)** | Local `StreamableHTTPServerTransport` demo server tests (`rbac-and-interop.test.mjs`) |
| `startMcpStdioProxy()` external client process | **Implemented & live-tested** | Two-hop live external MCP client ⇄ proxy ⇄ `demo-mcp-server.mjs` test |
| Agent-specific RBAC & cross-agent session ownership (`403`) | **Implemented & verified** | Unit + HTTP `POST /mcp/call` tests (`rbac-and-interop.test.mjs`, `session-traces-postgres.test.mjs`) |
| PostgreSQL (`audit_logs` & `session_traces` append-only triggers) | **Implemented & live-tested** | Contract tests + live Docker Postgres 16 `DO ... ROLLBACK` trigger checks + concurrent appends |
| Redis (`RedisRateLimiter` Lua script) | **Implemented & live-tested** | Contract tests + live Docker Redis 7 sliding-window `429` & recovery test |
| Dockerfiles & `docker-compose.yml` | **Built & live-tested locally** | Docker Compose stack (`postgres`, `redis`, `gateway`, `dashboard`) healthy locally |
| Least-privilege `nexora_app` PostgreSQL runtime role | **Active & live-tested** | `infra/postgres/002_app_role.sh` active in Docker Compose; `20/20` prohibited ops blocked; MCP/audit/approval/session/replay verified as `nexora_app` |
| Atomic first-write session ownership claim (`claimSessionOwner`) | **Implemented & verified** | Deterministic concurrent race test (mocked Read Committed PK lock) asserting `0` losing audit/trace/rate-limit/policy/upstream calls |
| Live multi-agent Docker credential test | **NOT tested live** | Local `.env`/Keychain configures 1 agent token; covered by automated multi-agent HTTP tests |

## Local Setup from a Clean Checkout

Requires **Node.js >= 20.0.0** and **npm**.

```bash
git clone <your-repo-url>
cd agent-gateway

# 1. Install gateway dependencies (needed for MCP SDK, pg, ioredis, and typecheck)
cd apps/gateway && npm ci && cd ../..

# 2. Install dashboard dependencies
cd apps/dashboard && npm ci && cd ../..

# 3. Copy environment template (never commit .env)
cp .env.example .env
```

## Environment Variables & Safe Credential Configuration

Never commit `.env` or real tokens. In `NODE_ENV=production`, startup fails closed if credentials are missing, shorter than 16 characters (plaintext), match known placeholders, or if `DATABASE_URL`/`REDIS_URL` are unset.

| Variable | Required in Prod | Default | Purpose |
| --- | --- | --- | --- |
| `NODE_ENV` | Recommended | `development` | Enables strict production validation when set to `production` |
| `PORT` / `HOST` | No | `8080` / `127.0.0.1` | HTTP bind port and host |
| `POSTGRES_DB` / `POSTGRES_USER` | Docker Compose | `nexora` | Owner DB & role name (**compat note:** existing v1.0.0 volumes using `aegis` should set `POSTGRES_DB=aegis` and `POSTGRES_USER=aegis`) |
| `POSTGRES_PASSWORD` | Docker Compose | `""` | Privileged owner/migration role password (URL-safe chars only) |
| `POSTGRES_APP_USER` | Docker Compose | `nexora_app` | Restricted runtime PostgreSQL role used by the gateway |
| `POSTGRES_APP_PASSWORD` | Docker Compose | `""` | Restricted runtime role password (URL-safe chars only; never hardcoded) |
| `DATABASE_URL` | **Yes** | `""` | PostgreSQL URL (`postgres://nexora_app:pass@host:5432/nexora`) |
| `PG_POOL_MAX` / `PG_SSL` | No | `20` / `disable` | Connection pool size and TLS mode (`require` recommended in prod) |
| `API_KEY_PEPPER` | **Yes** (`>= 16` chars) | `""` | Server-side HMAC-SHA256 pepper for `ngk_live_*` agent API keys |
| `METRICS_TOKEN` | Recommended | `""` | Bearer token protecting `GET /metrics` (loopback-only in prod if unset) |
| `REDIS_URL` | **Yes** | `""` | Redis URL (`redis://host:6379`) |
| `REQUIRE_PERSISTENCE` | No | `false` (`true` in prod) | Forces Postgres & Redis even outside production |
| `AUDIT_FILE_PATH` | No | `""` | Optional local JSONL audit file when Postgres is unused |
| `GATEWAY_ADMIN_TOKEN_HASHES` | **Yes** (preferred) | `""` | JSON map `{"alice":"<64-char-sha256-hex>"}` |
| `GATEWAY_ADMIN_TOKENS` | Alternative | `""` | JSON map `{"alice":"<min-16-char-secret>"}` |
| `GATEWAY_ADMIN_TOKEN` | Legacy fallback | `""` | Single admin token mapped to principal `admin` |
| `GATEWAY_AGENT_TOKEN_HASHES` | **Yes** (preferred) | `""` | JSON map `{"notes-agent":"<64-char-sha256-hex>"}` |
| `GATEWAY_AGENT_TOKENS` | Alternative | `""` | JSON map `{"notes-agent":"<min-16-char-secret>"}` |
| `ALLOW_INSECURE_DEV_AUTH` | **Forbidden in prod** | `false` | Local-dev-only opt-in to run without tokens |
| `APPROVAL_TTL_MS` | No | `300000` | Human approval expiration TTL (ms) |
| `ALLOWED_ORIGINS` | No | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated CORS allowlist (`*` forbidden in prod) |
| `UPSTREAM_MODE` | No | `mock` | `mock` or `mcp` |
| `MCP_UPSTREAM_SERVERS` | Yes if `mcp` | `[]` | JSON array of upstream servers (`id`, `transport`, `command`/`args` or `url`, `timeoutMs`, `envAllowlist`) |
| `MCP_REQUEST_TIMEOUT_MS` | No | `10000` | Default per-request MCP timeout (ms) |
| `MCP_MAX_RESPONSE_BYTES` | No | `262144` | Max UTF-8 bytes allowed in upstream tool / `listTools` responses |
| `MCP_MAX_TOOLS_PER_SERVER` | No | `200` | Max tools accepted per upstream server |
| `POLICY_PATH` | No | `apps/gateway/policy.example.json` | Path to JSON policy file |
| `VITE_GATEWAY_URL` | Dashboard build | `http://localhost:8080` | Gateway URL baked into the Vite dashboard bundle |

Generate SHA-256 token hashes without storing plaintext tokens:

```bash
node -e "import('./apps/gateway/src/auth.mjs').then(m => console.log(m.hashToken('replace-with-random-secret-value')))"
```

## Starting Services Locally

### Gateway connected to the demo MCP server (`notes`)

```bash
UPSTREAM_MODE=mcp \
MCP_UPSTREAM_SERVERS='[{"id":"notes","transport":"stdio","command":"node","args":["apps/gateway/src/demo-mcp-server.mjs"]}]' \
GATEWAY_ADMIN_TOKENS='{"alice":"<strong-admin-token-min-16-chars>"}' \
GATEWAY_AGENT_TOKENS='{"notes-agent":"<strong-agent-token-min-16-chars>"}' \
npm run dev:gateway
```

### Demo MCP server standalone (stdio)

```bash
npm run demo:mcp-server
```

*(Normally spawned automatically by the gateway via `MCP_UPSTREAM_SERVERS`.)*

### Dashboard (dev server or production build)

```bash
cd apps/dashboard
npm run dev     # http://localhost:5173
# Or build static assets:
npm run build   # outputs apps/dashboard/dist/
```

Enter your admin Bearer token in the dashboard header and click **Connect** to access **Metrics**, **Approval Inbox**, **Audit Log**, **Session Traces** (paginated search/filtering by session ID & agent ID, redacted event history with timestamp/latency/risk/redactions, and authenticated replay with regression reporting), **Agents** (agent registration with one-time token reveal, enable/disable, token rotation/revocation, and dynamic policy administration under the global security floor), and **MCP Tools** (`GET /api/tools` + `POST /api/tools/refresh`).

### Docker Compose (Verified Locally — Upgraded In-Place 2026-12-27)

```bash
cp .env.example .env
# Set strong POSTGRES_PASSWORD, POSTGRES_APP_PASSWORD, API_KEY_PEPPER,
# CREDENTIALS_ENCRYPTION_KEY, METRICS_TOKEN, GATEWAY_ADMIN_TOKEN_HASHES, GATEWAY_AGENT_TOKEN_HASHES
docker compose --env-file .env up -d --build
```

For existing pre-Phase-0 volumes using database/owner `aegis`: keep `POSTGRES_DB=aegis` and `POSTGRES_USER=aegis` in `.env`, take a verified `pg_dump` backup outside the repo first, run `docker compose --env-file .env run --rm --no-deps migrate`, re-apply `infra/postgres/002_app_role.sh` inside the Postgres container, then recreate `gateway` and `dashboard` with `docker compose --env-file .env up -d --no-deps gateway dashboard`. Never run `docker compose down -v`.

## Tests, Evaluations & Type Checks

```bash
npm test                                    # 59 tests (gateway, Phase 1, MCP, Phase 2, quarantine, RBAC, traces, agents/policies)
npm run demo                                # Malicious email -> CRM delete blocked -> rejected
npm run demo:full                           # Full 6-scenario demo (isolated + live stdio MCP; see DEMO_GUIDE.md)
npm run demo:reset                          # Safe demo cleanup helper (never resets live PostgreSQL volume)
npm run eval                                # 30-attack / 15-benign starter suite
npm run eval:replay                         # 3 deliberate regression checks (synthetic canaries)
cd apps/gateway && npm run typecheck        # tsc --noEmit (checkJs)
cd apps/dashboard && npm run build          # tsc -b && vite build
```

### Latest Verified Results (Node `v20.17.0`, `@modelcontextprotocol/sdk` `1.32.3`)

- **`apps/gateway` `npm run typecheck`:** PASS (`0` diagnostics)
- **`apps/dashboard` `npm run build`:** PASS (`dist/assets/index-Cwr14sW5.js 280.26 kB`, `577 ms`, 7 tabs including Overview, Audit Log, Session Traces, Agents, Policy Tester, MCP Tools, Settings)
- **`npm test`:** **59 / 59 passed** (`4778.9 ms`, includes multi-agent lifecycle, rotation/revocation, policy floor enforcement, system info & dry-run policy tester auth checks, live MCP stdio/HTTP tests, deterministic ownership race, and SQLi/NUL-byte/offset bounds checks)
- **`node scripts/secret-scan.mjs`:** PASS (`64` files scanned, `0` unallowlisted secrets)
- **`node scripts/benchmark-gateway.mjs` (in-process mock upstream, no DB/Redis):** `500` req @ `20` concurrency → `11,550.4 req/s`, `p50 1.163 ms / p95 2.06 ms / p99 9.809 ms`, `0` errors, `auditChainValid: true`
- **`npm run demo`:** PASS (strict quarantine + 2 redactions + approval rejected + valid audit chain + replay baseline passed)
- **`npm run eval` (v1 starter regression set, heuristic):** `30 / 30` starter synthetic cases flagged, `0 / 15` benign flagged *(NOT an unbiased accuracy metric)*
- **`npm run eval:replay`:** `3 / 3` deliberate policy/guardrail regressions caught; `0` false alarms on baseline
- **`evals/check-heldout-integrity.mjs --strict-rules`:** PASS (`attacks-v2-heldout.json` SHA-256 lock intact; see [evals/DATASETS.md](./evals/DATASETS.md) for external public datasets)
- **Phase 2.5 suite:** `npm test` **`82 / 82` passed**, `npm run test:live` **`20 / 20` passed** (real Postgres 16 `nexora_app` + Redis 7), `tsc` **`0` errors**, secret scan **`0 / 134` files**
