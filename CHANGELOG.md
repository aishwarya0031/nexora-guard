# Changelog

All notable changes to **NEXORA GUARD** are documented in this file.

## [Unreleased] — First-Run Fixes & Schema Guards (`fix/first-run-and-schema-guards`)

### Fixed
- **Onboarding persistent one-time key (`apps/web/app/(app)/app/onboarding/page.tsx`):** Moved the `createdToken` banner outside the step conditionals so it stays visible across steps 1–4 with a **Copy** button, injects the key into the step-4 `curl` snippet (falling back to `$AGENT_TOKEN` when absent), never stores it in `localStorage`/`sessionStorage`/URL, and clears state on unmount.
- **`/register` slug regex (`apps/web/app/(auth)/register/page.tsx`):** Escaped the hyphen (`pattern="[a-z0-9][a-z0-9\-]{0,62}"`) so modern browsers compile it cleanly under the UnicodeSets (`v`) flag with zero console errors.
- **Tenant-keyed `InMemoryAgentRegistry` (`apps/gateway/src/agents.mjs`):** Keyed in-memory records by `${tenantId ?? '_default'}:${agentId}` across `has`, `get`, `create`, `update`, `setStatus`, `rotateToken`, `revokeToken`, and `list` so multiple tenants can independently register and manage `'quickstart-agent'`.
- **Audit checkpoint persistence observability (`apps/gateway/src/audit.mjs`, `http/metrics.mjs`, `http/routes/admin.mjs`):** Removed silent `.catch(() => {})` in `verifyAuditChainStreaming()`; failures now log via pino (`audit_checkpoint_persist_failed`) and increment `ng_audit_checkpoint_persist_failures_total` without breaking integrity verification.

### Added
- **Automated RLS schema guard (`tests/integration/schema-rls-guard.live.test.mjs`):** Fails if any `public` table with a `tenant_id` column lacks `ENABLE + FORCE ROW LEVEL SECURITY` outside the explicit documented pre-auth allowlist (`account_tokens`, `user_sessions`). Wired into `npm run test:live` and `.github/workflows/ci.yml`.
- **Legacy checkpoint table hardening (`infra/migrations/011_revoke_legacy_audit_verification_state.js`, `infra/postgres/002_app_role.sh`):** Revoked `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE` on legacy singleton `audit_verification_state` from `nexora_app` (table retained read-only for one release for rollback compatibility; `002_app_role.sh` grants `SELECT` only). Verified `42501` rejection in `schema-rls-guard.live.test.mjs`.
- **Regression tests:** `apps/web/e2e/first-run.spec.ts` (`/register` pattern + zero console errors; onboarding `ngk_live_` banner on step 2 + Copy + step-4 `curl` snippet), `InMemoryAgentRegistry` cross-tenant isolation test (`tests/agents-and-policies.test.mjs`), and `verifyAuditChainStreaming` failure logging/metric test (`tests/phase2-reliability.test.mjs`).
- **Documentation (`ARCHITECTURE.md`, `SECURITY_REVIEW.md`):** Documented the pre-auth RLS allowlist (`account_tokens`, `user_sessions`), global `policy_versions` reload limitation, and compensating controls for global tables (`tenants`, `users`).

## [Unreleased] — Phase 4 Launch (`phase4/launch`)

### Added
- **Usage Metering & Env-Flagged Stripe Billing (`009_billing_and_usage.js`, `billing.mjs`, `routes/billing.mjs`):** Monthly Redis + Postgres (`FORCE RLS`) tool-call metering (`nexora:usage:<tenantId>:<YYYY-MM>`), optional `BILLING_ENFORCED=true` quota enforcement (`429 quota_exceeded`), Checkout/Portal/webhook routes behind `STRIPE_ENABLED=false`, pure HMAC-SHA256 `Stripe-Signature` verification over raw request body with replay tolerance, and `stripe_webhook_events` idempotency. Zero card data stored. **Not verified in live Stripe mode.**
- **Multi-Stage Non-Root Gateway, Dedicated Worker & Compose Profiles:** Converted `apps/gateway/Dockerfile` to multi-stage (`USER node`, `/readyz` healthcheck); added `apps/gateway/src/worker.mjs` (health endpoint on `127.0.0.1:8081/healthz`); added `infra/caddy/Caddyfile` (TLS + HSTS + round-robin `gateway-a`/`gateway-b`); added `dev` (`mailpit`) and `prod-like` (`caddy`, `gateway-a`, `gateway-b`, `worker`) profiles to `docker-compose.yml`.
- **Cloud Terraform Hardening (`infra/cloud/terraform/`):** Added worker log group, optional AWS RDS Proxy (`enable_rds_proxy`), S3 Object Lock audit checkpoint bucket (`GOVERNANCE`/`COMPLIANCE` + KMS + public-access block), Secrets Manager placeholders (`api-key-pepper`, `credentials-encryption-key`, `audit-signing-private-key`, `stripe-webhook-secret`), optional ECS autoscaling target, and CloudWatch alarms (5xx rate, p95 latency, DB connection saturation). Template only — **not provisioned**.
- **Security CI & Launch Docs:** Added `.github/workflows/codeql.yml`, Trivy container scan + CycloneDX SBOM artifact + profile Compose validation in `.github/workflows/ci.yml`, `SECURITY.md`, `docs/THREAT_MODEL.md`, `docs/SELF_HOSTING.md`, `docs/MCP_INTEGRATION.md`, `docs/SDK_GUIDE.md`, and `scripts/loadtest-k6.js` (`k6` not installed locally — no fabricated metrics).

## [Phase 3.5 Validation & Hardening] — Merged in PR #10 (`fa07f6b`)

### Fixed
- **Multi-Tenant Isolation:** Fixed `server.mjs` audit wrapper preserving `{ tenantId }`, tenant-scoped `GET /api/metrics?since=...`, default-deny for non-default tenants + RLS `listEnabledEngineRules()`, and migration `008_list_tenants_for_user.js`.
- **Console Security & UX:** Cross-tab `ng_csrf` cookie verified against DB SHA-256 hash, tenant-switch session race fix, neutral admin audit badges, full policy template preservation, confirmation dialogs for agent disable/revoke, and Settings webhook delivery field mapping + polling refresh. Axe `0` violations across `22/22` routes.

## [Phase 3 Web] — Merged in PR #9 (`6194c41`)

### Added
- **Brand SVG Kit (`brand/`, `apps/web/public/`):** Logo mark, dark/light lockups, mono mark, favicon, OG image (`1200×630`), and `brand/README.md`.
- **Next.js 15 Marketing Site & Cookie-Auth Console (`apps/web`):**
  - Public marketing routes: `/`, `/how-it-works`, `/security` (honest BIPIA `0/75` recall + `0/150` FPR), `/pricing` (placeholder tiers), `/docs`, `/contact` with GSAP/Framer Motion animations and `prefers-reduced-motion` support.
  - Auth routes: `/login` (supports `401`, `423`, and `403 challengeRequired`), `/register`, `/verify-email`, `/forgot-password`, `/reset-password`, `/accept-invite` using `HttpOnly` `ng_session` cookies + `X-CSRF-Token` (no admin Bearer tokens in browser JS).
  - Authenticated `/app` console shell (server-side `getServerSession()` gate, sidebar with live Approvals badge, tenant switcher, time range selector, `Cmd/Ctrl+K` palette, SSE `useEventStream()` status) and 10 pages: Overview (Recharts breakdown + risk heatmap + live feed), Activity, Approvals (required note + `J`/`K` navigation), Agents (one-time API key reveal), Policies + dry-run Simulator, Sessions + Replay, Tools + Pinning, Audit & Integrity (Ed25519 checkpoints + JSON export), Settings (members, invitations, webhooks + delivery retry, active sessions), and Onboarding wizard.
  - Self-hosted `@fontsource` fonts (`Space Grotesk`, `Inter`, `JetBrains Mono`) for offline Docker builds and zero external font requests.
  - `apps/web/Dockerfile` (multi-stage standalone, non-root `USER nextjs`, healthcheck), `web` service in `docker-compose.yml`, CI `web` job (typecheck, lint, build, prod audit, Playwright/axe smoke tests), and `apps/web/e2e/` specs.
- **Security:** Upgraded `next` and `eslint-config-next` to **`15.5.31`** and pinned `postcss@8.5.35` override (`npm audit --omit=dev --audit-level=high` → `0 vulnerabilities`).

## [Phase 2.5c Auth Polish] — Merged in PR #8 (`9cdc53f`)

### Security
- **Login enumeration protection (`auth.mjs`, `login-throttle.mjs`):** Unknown/inactive emails execute dummy async `scrypt2` verification and share the exact same hashed-email throttle keys as real accounts, returning identical `401`, `423`, and `403` (`challengeRequired`) responses with equalized median timing.
- **Global per-account ceiling across IPs (`LOGIN_ACCOUNT_CEILING`, default `20`/hr):** Distributed failed logins trigger an email sign-in confirmation challenge (or optional `captchaVerifier` hook) instead of hard-locking the victim's account.
- **Atomic Redis Lua throttle (`login-throttle.mjs`):** Replaced `GET`-then-`SET` with atomic Lua `INCR` + first-write `EXPIRE` and `SET ... NX` notification/challenge flags (verified live with 50 parallel failures counting exactly `50`).

## [Phase 2.5b Hardening] — Merged in PR #6 (`417b4fe`)

### Added
- **External Unseen Eval (`microsoft/BIPIA`, MIT):** Added `evals/download-bipia.mjs`, `evals/run-eval-external.mjs`, and [docs/EVALS.md](./docs/EVALS.md). Measured **`0/75` recall (`0.0%`)** and **`0/150` FPR (`0.0%`)** on commit `a004b69ec0dd446e0afd461d98cb5e96e120a5d0`. Removed wording implying regex heuristics protect against indirect prompt injection in general.
- **Pluggable Content Scanners (`apps/gateway/src/scanners/`):** Default regex scanner + optional external HTTP classifier adapter with timeout and configurable `failMode: 'closed' | 'open'`, plus `createCompositeScanner()`.
- **Async Scrypt & Hash Upgrade (`tenancy.mjs`):** Added `hashPasswordAsync()` / `verifyPasswordAsync()` (`scrypt2:16384:8:1:...`), backward-compatible verification of legacy `scrypt:` hashes with transparent upgrade on successful login, and event-loop responsiveness test.
- **Per-`(account, IP)` Progressive Backoff (`login-throttle.mjs`):** Prevents attackers from locking out victims from other IPs (failure 1–2: immediate retry; 3: `2s` + owner security email; 4: `8s`; 5+: `15m` lock).
- **`TRUST_PROXY` Config & Docs:** Added `TRUST_PROXY` env var (default `false`), documented reverse-proxy warning in `DEPLOYMENT_GUIDE.md`, and verified `X-Forwarded-For` handling in tests.

## [Phase 2.5 Readiness] — Merged in PR #5 (`b501b7b`)

### Added
- **Honest Eval Split & CI Lock:** Split `evals/attacks-v2.json` 50/50 (stratified) into `evals/attacks-v2-tune.json` (`152`/`150`) and `evals/attacks-v2-heldout.json` (`148`/`150`) with SHA-256 lock (`evals/heldout-lock.json`), CI guard (`evals/check-heldout-integrity.mjs --strict-rules`), `evals/DATASETS.md`, and opt-in `evals/download-public-datasets.mjs` (gitignored `evals/external/`). Updated docs to remove claims treating tuned `100%` scores as unbiased accuracy.
- **Account Flows (`account-flows.mjs`, `email.mjs`, `007_account_flows.js`):** Single-use hashed (`SHA-256`) email verification, non-enumerating password reset (revokes all sessions), role-capped member invitations (fixed server-side role), password policy (`>=12` chars, 2+ classes, weak list), login lockout (`423` after 5 failures), session list/revoke/revoke-all, and pluggable email driver (`console` never logs tokens, `resend` HTTP, `smtp` adapter interface).
- **Live SSE Event Stream (`events.mjs`, `http/routes/events.mjs`):** `GET /v1/events` tenant-scoped via cookie session, fed by Redis pub/sub (`ng:events:<tenantId>`), allowlisted fields only (no raw args), `Last-Event-ID` ring-buffer replay, and per-tenant connection cap (`429`).
- **Web Client Support:** OpenAPI 3.1.0 generated from Zod v4 schemas (`z.toJSONSchema()`) at `GET /openapi.json`, `http://localhost:3000` default CORS origin with credentials, [docs/AUTH_AND_CSRF.md](./docs/AUTH_AND_CSRF.md), and [docs/MIGRATING.md](./docs/MIGRATING.md) for legacy `aegis` DB/role rename.

## [Phase 2 Backend Reliability] — Merged in PR #4 (`da6f5a1`)

### Added
- **Continuous Webhook Delivery Worker (`webhooks.mjs`, `server.mjs`):** Added `PostgresWebhookStore.processDue()` with atomic `FOR UPDATE OF d SKIP LOCKED` row claiming & leases, equal-jitter exponential backoff (`50%`–`100%`), deterministic `Idempotency-Key` / `X-Nexora-Delivery-Id` headers with `ON CONFLICT (id) DO NOTHING`, explicit `AbortController` timeout + graceful `stop()`, sanitized delivery error messages, automatic enqueue on approval creation (`onApprovalEvent`) and resolution, `POST /api/webhooks/deliveries/:id/retry`, and `WebhookDeliveryWorker`.
- **Ed25519 Audit Checkpoint Signing (`audit-checkpoints.mjs`, `http/routes/phase2.mjs`):** Implemented pure `node:crypto` Ed25519 checkpoint signing and verification with key-rotation keyring (`AUDIT_SIGNING_KEY_ID`, `AUDIT_SIGNING_PRIVATE_KEY_PEM`, `AUDIT_VERIFY_PUBLIC_KEYS_JSON`), `PostgresAuditCheckpointStore` / `InMemoryAuditCheckpointStore`, indexed `PostgresAuditStore.getHashAtSeq()`, continuous `AuditCheckpointWorker`, `GET/POST /api/audit/checkpoints`, `GET /api/audit/checkpoints/public-keys`, `POST /api/audit/checkpoints/verify`, and embedded `latestCheckpoint` in `GET /api/audit/verify`.
- **Python SDK Live Verification (`packages/sdk-python`):** Lowered `requires-python` to `>=3.9`, hardened `_safe_json()` and timeout/network `NexoraError` mapping in `client.py`, and added `packages/sdk-python/tests/test_sdk.py` (`6/6` passing in a dedicated venv with `httpx`, incl. live Docker `401`/unreachable and live Fastify + stdio `notes` MCP `200`/`202` roundtrip).
- **Tests:** Added `tests/phase2-reliability.test.mjs` (`7/7` passing; `npm test` now `77/77`) and `tests/integration/phase2-reliability-live.test.mjs` (`2/2` passing against disposable PostgreSQL 16 as `nexora_app`).

## [Phase 2 — MCP-Native Product] — Merged in PR #3 (`ba48294`)

### Security
- **Resolved `GHSA-mrhx-c7xc-m3w5` (CVSS 7.5 High):** Upgraded `zod` to **`4.6.7`** (supported by `@modelcontextprotocol/sdk@1.32.3` and `zod-to-json-schema@3.25.2`). `npm audit --omit=dev --audit-level=high` reports `0` vulnerabilities across both `apps/gateway` and `apps/dashboard`. Removed `|| true` from CI dependency audit gate.
- **SSRF Protection (`ssrf.mjs`):** DNS-resolving outbound URL validation blocking loopback, RFC1918, CGNAT, link-local/cloud metadata (`169.254.169.254`, `fd00:ec2::254`), IPv4-mapped IPv6, multicast/reserved IPs, non-http/https schemes, and embedded credentials.
- **Encrypted Credentials (`secrets.mjs`):** `AES-256-GCM` envelope encryption with 12-byte CSPRNG IV and tenant+resource AAD binding (`CREDENTIALS_ENCRYPTION_KEY`); fails closed if key is missing.
- **Tool Pinning / Rug-Pull Defense (`tool-pins.mjs`):** Pins `sha256(name + description + inputSchema)`; blocks drifted tools (`TOOL_PIN_CHANGED`) until admin approval.

### Added
- **Remote MCP Streamable HTTP Endpoint (`POST /mcp`)** + `POST /v1/tool-calls` REST alias using `@modelcontextprotocol/sdk`.
- **Reversible Migration `006_phase2_mcp_native.js`** (`credentials_*` on `upstream_servers`, `tool_pins`, `webhook_endpoints`, `webhook_deliveries`, `FORCE RLS`) and updated `infra/postgres/002_app_role.sh`.
- **Signed Approval Webhooks (`webhooks.mjs`):** HMAC-SHA256 signatures, argument-free payloads, exponential backoff retries, and dead-letter status.
- **Upstream Circuit Breaker (`UpstreamCircuitBreaker`):** Exponential-backoff open/half-open/closed breaker in `mcp-client.mjs`.
- **Policy Templates & Visual Simulator:** `GET /v1/policies/templates`, `POST /v1/policies/simulate`, and `PolicySimulatorTab.tsx` in the dashboard.
- **SDKs & Quickstart:** Zero-dependency JS SDK (`packages/sdk-js`), Python `httpx` SDK (`packages/sdk-python`), and `docs/QUICKSTART.md`.
- **Expanded 300+300 Eval Suite:** `evals/build-corpus-v2.mjs`, `evals/attacks-v2.json`, and `evals/run-eval-v2.mjs` (`npm run eval:v2`), plus `INJ_MULTILINGUAL_OVERRIDE` and refined `INJ_IGNORE_INSTRUCTIONS`.

## [Phase 1 — Multi-Tenant SaaS Core] — Merged in PR #2 (`9795c33`)

### Added
- **Reversible Migration `005_multi_tenant_core.js`:** Creates `tenants`, `workspaces`, `users`, `memberships`, `user_sessions`, `upstream_servers`, `upstream_tools`, `audit_chain_heads`, and `audit_checkpoints`. Backfills existing v1.0.0/Phase 0 records cleanly into the `default` tenant (`00000000-0000-0000-0000-000000000001`). Verified `up` → idempotent `up` → `down 1` → `up` on real PostgreSQL 16.
- **PostgreSQL `FORCE ROW LEVEL SECURITY`:** Enabled and forced on all 12 tenant-scoped tables with transaction-local `withTenant()` (`set_config('app.tenant_id', $1, true)`) and tightly scoped `SECURITY DEFINER` API-key lookup functions so `nexora_app` (`NOBYPASSRLS`) cannot scan `agents`.
- **Organizations, Workspaces, Users, Memberships & Sessions (`tenancy.mjs`, `routes/auth.mjs`, `routes/tenants.mjs`):** `scrypt` password hashing, `HttpOnly` + `SameSite=Lax` (+ `Secure` in prod) `ng_session` cookies, constant-time `X-CSRF-Token` validation, last-owner protection, tenant switching, and `viewer`/`reviewer`/`admin`/`owner` RBAC matrix across routes.
- **Tenant-Scoped MCP Server & Tool Registry:** `/api/upstreams` and `/api/upstreams/:serverId/tools` backed by `upstream_servers` and `upstream_tools`.
- **Per-Tenant Audit Hash Chains:** Replaced global `pg_advisory_xact_lock(741852963)` with per-tenant `audit_chain_heads` row locks (`SELECT ... FOR UPDATE`).
- **Redis Server-Clock Limiter:** Lua script now uses `redis.call('TIME')` when `nowMs` is omitted and namespaces non-default tenant keys (`t:<tenantId>:`).
- **Tests:** Added `tests/phase1-multitenancy.test.mjs` and `tests/integration/phase1-rls-live.test.mjs`; updated CI to execute both live suites against `postgres:16-alpine` + `redis:7-alpine`.

## [Phase 0 — Foundations] — Merged in PR #1 (`7a8fe38`)

### Added
- **Numbered Idempotent Migrations (`infra/migrations/`):** `node-pg-migrate` migrations `001_initial_schema` through `004_audit_verify_and_policy_versions`, executed by a dedicated `migrate` job in `docker-compose.yml` using the owner role (never as `nexora_app`).
- **Fastify HTTP Layer (`apps/gateway/src/http/`):** Replaced the hand-written `http` router with Fastify, `zod` validation, `pino` JSON logs (secret redaction), `X-Request-Id` propagation, compact JSON, 1 MiB body limit, CORS allowlist, security headers, central typed error mapping, tolerant empty JSON parsing, and encapsulated pre-body admin authentication.
- **Observability:** Added `GET /healthz`, `GET /readyz`, and Prometheus `GET /metrics` (`prom-client`, `ng_*` series, protected by `METRICS_TOKEN` or loopback-only in production).
- **Indexed `ngk_live_*` Agent Auth:** HMAC-SHA256 keys peppered via `API_KEY_PEPPER`, unique indexed `key_prefix` lookup, 30s LRU cache, Redis pub/sub `ng:auth:invalidate` cross-replica invalidation, async throttled `last_used_at`, and cached `hasAnyAgents()` removing `registry.list()` from the hot path.
- **O(1) `session_events` Table:** Normalized append-only child table with atomic `event_count` increment on `session_traces` and idempotent backfill from legacy JSONB `events`.
- **Streaming Audit Verification:** Keyset-paginated `iterateAuditEntries()` + `verifyAuditChainStreaming()` with persisted `audit_verification_state`.
- **Multi-Replica Policy Sync:** `policy_versions` table + `PolicySyncCoordinator` (Redis pub/sub `ng:policy:changed` + 30s poll fallback).
- **Live Infrastructure Integration Tests & Benchmarks:** `tests/integration/live-infra.test.mjs`, `tests/phase0-http.test.mjs`, `autocannon` `--live` mode in `scripts/benchmark-gateway.mjs`, CI `postgres:16-alpine` + `redis:7-alpine` services, and `docs/PERFORMANCE.md`.

### Changed
- **Brand Rename (`aegis` → `nexora`):** Renamed packages (`nexora-guard`, `@nexora/gateway`, `@nexora/dashboard`), default Postgres DB/user (`nexora`), Redis rate-limit prefix (`nexora:rl:`), Compose/CI/Terraform defaults, and docs. Added compatibility note for existing v1.0.0 `aegis` volumes.
- **Node 20 Compatibility:** Pinned `light-my-request` override to `6.6.0` (CJS `cookie@1.x`) so Fastify `app.inject()` works cleanly on Node `20.17.0`.

### Fixed
- Guarded raw percent-encoded traversal and malformed encodings before `light-my-request` URL normalization in `createGatewayServer()`.

## [1.0.0] — 2026-12-27

### Added
- **Multi-Agent Management & Policy Administration:** Persistent `agents` and `policy_rules` PostgreSQL tables (`003_agents_and_policies.sql`), CSPRNG credential generation (`nxg_` + 256-bit base64url) with SHA-256-only storage, one-time token reveal, immediate disable/rotate/revoke lifecycle, env-agent shadowing, dynamic policy administration under non-overridable global `deny`/`require_approval` floors, locked output guardrails, and audited admin mutations.
- **Complete Administrator Dashboard:** 7 responsive dark-charcoal/purple tabs — **Overview** (live health, metrics, audit integrity, recent events), **Approval Inbox**, **Audit Log** (filters, row cap, Verify Chain, redacted inspection), **Session Traces** (search, agent filter, pagination, redacted detail, replay), **Agents** (registry, credential lifecycle, policy admin, dry-run Policy Tester), **MCP Tools**, and **Settings** (read-only non-secret runtime info).
- **Atomic Session Ownership & Trace Integrity:** `claimSessionOwner()` PK-conflict transaction eliminating first-write cross-agent races before rate limit/policy/upstream/audit; `trg_session_traces_no_delete` and `trg_session_traces_append_only` triggers.
- **Least-Privilege PostgreSQL Access:** `infra/postgres/002_app_role.sh` provisioning `nexora_app` (`NOSUPERUSER`, no `DELETE`/`TRUNCATE`/`CREATE`/DDL, column-scoped `UPDATE`).
- **Cloud Deployment & CI/CD:** `infra/cloud/docker-compose.prod.yml`, AWS ECS Fargate task definition template, AWS Terraform reference IaC, GitHub Actions CI (`ci.yml`) and manual deploy gate (`deploy.yml`), `scripts/secret-scan.mjs`, and `scripts/benchmark-gateway.mjs`.
- **Full Documentation Suite:** `PROJECT_COMPLETION.md`, `SECURITY_REVIEW.md`, `DEPLOYMENT_GUIDE.md`, `OPERATIONS_RUNBOOK.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, updated `README.md` and `ARCHITECTURE.md`.

### Security
- Rejected raw `%00`/`\0` query strings with HTTP `400` and clamped pagination offsets to `[0, 1_000_000]`.
- Added HTTP `headersTimeout` (`15s`), `requestTimeout` (`30s`), and `keepAliveTimeout` (`5s`).
- Switched dashboard token entry to submit-only **Connect / Refresh** + **Clear** (zero partial token prefixes sent while typing) and stopped `401` polling loops.
- Strict fail-closed output quarantine (`403 blocked_guardrail`, zero preview/output/excerpt leakage).
