# NEXORA GUARD (MCP Security & Reliability Gateway)

An AI agent security and reliability gateway built around the Model Context Protocol (MCP). Every agent tool call authenticates to a verified principal and passes through a single deterministic pipeline enforcing rate limits, fail-closed permissions, human-in-the-loop approvals, prompt-injection guardrails, PII/secret redaction, tamper-evident append-only auditing, and replay-based regression tests.

See [ARCHITECTURE.md](./ARCHITECTURE.md) for system diagrams and Phase 1 security design decisions.

> **Readiness disclaimer:** Gateway unit/security/live-stdio tests (`40/40`), gateway typecheck (`0` diagnostics), dashboard production build (`0` errors), demo, attack eval (`30/30`), and replay check (`3/3`) all pass locally. **Live Docker, PostgreSQL, Redis, `streamable_http` MCP servers, external `startMcpStdioProxy()` clients, and real TCP loopback/browser E2E have NOT been executed yet. Do not treat this repository as production-ready until those integrations are tested.**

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
10. **Zero-Secret Session Recording & Replay (`replay.mjs`)** — Defensively redacts `args`, `recordedOutput`, and `metadata` before storage (plus `hash_only` mode). `replaySession()` verifies redaction coverage with synthetic category canaries.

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
│   │       ├── policy.mjs             # PolicyEngine + canonical SHA-256 hash helper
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
│           ├── App.tsx                # Admin-authenticated Inbox, Audit Log, Metrics & MCP Tools tabs
│           ├── index.css
│           ├── main.tsx
│           └── vite-env.d.ts
├── infra/postgres/001_init.sql        # Append-only audit_logs triggers, approvals, session_traces
├── evals/
│   ├── attacks.json                   # 30 synthetic attack cases + 15 benign baseline cases
│   ├── run-eval.mjs                   # Attack block rate, false positives, latency percentiles
│   └── run-replay-check.mjs           # Deliberate regression catch-rate check
├── scripts/demo-email-attack.mjs      # Malicious email -> CRM delete blocked -> human rejection
└── tests/
    ├── gateway.test.mjs               # Core gateway tests (7)
    ├── security-hardening.test.mjs    # Phase 1 auth, spoof, PG/Redis contract, privacy tests (14)
    ├── mcp-integration.test.mjs       # Live stdio MCP SDK + review regression tests (13)
    └── security-phase2.test.mjs       # Metrics auth, bypass block, size, route params, refresh (6)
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
| Upstream MCP client (`streamable_http`) | Implemented — **NOT live-tested** | Code & URL-cred validation only; no remote HTTP MCP server tested |
| `startMcpStdioProxy()` external client process | Implemented — **NOT live-tested** | Underlying handler tested live; full proxy stdio loop not run |
| PostgreSQL (`PostgresAuditStore`, `PostgresApprovalInbox`, triggers) | Implemented — **contract-tested only** | Mocked `pg` pool/client tests; no live PostgreSQL server tested |
| Redis (`RedisRateLimiter` Lua script) | Implemented — **contract-tested only** | Mocked `ioredis` client tests; no live Redis server tested |
| Dockerfiles & `docker-compose.yml` | Reviewed — **NOT built/run** | Docker is not installed in the verification environment |
| Live TCP loopback & browser dashboard E2E | **NOT tested** | Sandbox blocks local `connect EPERM 127.0.0.1` |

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
| `DATABASE_URL` | **Yes** | `""` | PostgreSQL URL (`postgres://user:pass@host:5432/db`) |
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

Enter your admin Bearer token in the dashboard header to access **Metrics**, **Approval Inbox**, **Audit Log**, and **MCP Tools** (`GET /api/tools` + `POST /api/tools/refresh`).

### Docker Compose (Not Yet Tested in This Environment)

```bash
cp .env.example .env
# Set strong POSTGRES_PASSWORD, GATEWAY_ADMIN_TOKEN_HASHES, GATEWAY_AGENT_TOKEN_HASHES
docker compose up --build
```

## Tests, Evaluations & Type Checks

```bash
npm test                                    # 40 tests (gateway, Phase 1, live stdio MCP, Phase 2)
npm run demo                                # Malicious email -> CRM delete blocked -> rejected
npm run eval                                # 30-attack / 15-benign starter suite
npm run eval:replay                         # 3 deliberate regression checks (synthetic canaries)
cd apps/gateway && npm run typecheck        # tsc --noEmit (checkJs)
cd apps/dashboard && npm run build          # tsc -b && vite build
```

### Latest Verified Results (Node `v20.17.0`, `@modelcontextprotocol/sdk` `1.32.3`)

- **`apps/gateway` `npm run typecheck`:** PASS (`0` diagnostics)
- **`apps/dashboard` `npm run build`:** PASS (`dist/assets/index-Cmifcy61.js 232.14 kB`, `721 ms`)
- **`npm test`:** **40 / 40 passed** (`765.5 ms`)
- **`npm run demo`:** PASS (quarantine + 2 redactions + approval rejected + audit chain valid + replay baseline passed)
- **`npm run eval`:** **30 / 30 (100%)** attacks blocked/flagged, **0 / 15 (0%)** benign wrongly blocked; in-process latency `p50 0.103 ms / p95 0.832 ms / p99 8.553 ms`
- **`npm run eval:replay`:** **3 / 3 (100%)** deliberate regressions caught; `0` false alarms on baseline
