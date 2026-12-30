# NEXORA GUARD — Project Completion Tracker

**Repository:** https://github.com/aishwarya0031/nexora-guard
**Last Updated:** 2026-12-30
**Release Target:** `main` @ `a8fd7bd` (PR #18 & PR #19 merged; `fix/first-run-and-schema-guards` ready for PR; external cloud provisioning, OIDC/SSO, and independent pentest remain pending)

## Milestone Checklist

| Milestone | Status | Evidence |
| --- | --- | --- |
| A — Multi-Agent Management & Policy Administration | **DONE** | Committed `940c67d`; `agents.mjs`, `policy-store.mjs`, `003_agents_and_policies.sql`, `AgentsTab.tsx`; live Docker & 59/59 tests verified |
| B — Complete Security Gateway Review | **DONE** | See [SECURITY_REVIEW.md](./SECURITY_REVIEW.md); strict quarantine, floor precedence, atomic ownership, least-privilege DB role |
| C — Administrator Dashboard Completion | **DONE** | Committed `60d09c2` (merged `824d263`); 7 tabs: Overview, Approval Inbox, Audit Log, Session Traces, Agents, MCP Tools, Settings; dry-run Policy Tester |
| D — Reliability & Performance Benchmarking | **DONE** | Slowloris HTTP timeouts (`headersTimeout=15s`, `requestTimeout=30s`), `scripts/benchmark-gateway.mjs` (in-process 11,550 req/s / p50 1.163 ms / p95 2.06 ms / 0 errors) |
| E — Local Docker & Fresh-Install Verification | **DONE** | Existing persistent stack healthy; disposable empty `postgres:16-alpine` boot verified `001_init.sql` → `002_app_role.sh` → `003_agents_and_policies.sql` cleanly |
| F — Cloud Deployment Artifacts | **DONE (templates)** | `infra/cloud/docker-compose.prod.yml`, `aws-ecs-task-definition.template.json`, `infra/cloud/terraform/*` (cloud apply BLOCKED: no AWS account/authorization) |
| G — CI/CD & Secret Scanning | **DONE** | `.github/workflows/ci.yml`, `.github/workflows/deploy.yml`, `scripts/secret-scan.mjs` (0 unallowlisted secrets across 64 files) |
| H — Documentation Suite | **DONE** | `README.md`, `ARCHITECTURE.md`, `SECURITY_REVIEW.md`, `DEPLOYMENT_GUIDE.md`, `OPERATIONS_RUNBOOK.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `PROJECT_COMPLETION.md` |
| I — Regression & Security Evaluation | **DONE** | 59/59 tests, 0 typecheck diagnostics, dashboard build PASS, demo PASS, eval 30/30 (0/15 FP), replay 3/3 |
| J — Final Polish & GitHub Release | **DONE** | Merged into `main`, pushed to GitHub (`origin/main`), and tagged `v1.0.0` |
| K — Professional 8–10 Min Product Demo | **DONE** | `DEMO_GUIDE.md`, `scripts/demo-full-product.mjs` (isolated + `--live`), `scripts/demo-reset.mjs`; verified on live Docker |
| Phase 0 — Foundations (PR #1) | **DONE (merged `7a8fe38`)** | Fastify HTTP, `node-pg-migrate` (`001`–`004`), `ngk_live_*` HMAC keys, O(1) `session_events`, streaming audit verify, Redis policy sync, Prometheus `/metrics`, `docs/PERFORMANCE.md` |
| Phase 1 — Multi-Tenant SaaS Core (PR #2) | **DONE (merged `9795c33`)** | Reversible `005_multi_tenant_core.js`, `FORCE RLS` on 12 tables, `withTenant()`, `tenants`/`workspaces`/`users`/`memberships`/`user_sessions`, cookie+CSRF auth, RBAC matrix, tenant MCP registry, per-tenant `audit_chain_heads`, Redis `TIME` Lua; `64/64` unit + `15/15` live PG16/Redis7 tests |
| Phase 2 — MCP-Native Product (PR #3) | **DONE (merged `ba48294`)** | **Resolved Zod `GHSA-mrhx-c7xc-m3w5` (`zod@4.6.7`, `0` vulns, blocking CI audit)**; remote `/mcp` Streamable HTTP, `/v1/tool-calls`, `AES-256-GCM` secrets, DNS SSRF guard, `tool_pins` rug-pull defense, HMAC webhooks+DLQ, circuit breaker, policy templates/simulator + UI tab, JS/Python SDKs, `006_phase2_mcp_native.js`, 300+300 eval suite; `70/70` unit + `16/16` live PG16/Redis7 tests |
| Live Docker Stack Upgrade (`v1.0.0` → `ba48294`) | **DONE (verified live)** | Upgraded `agent-gateway_pgdata` (`aegis` DB) in-place with zero data loss: backup `~/.local/share/nexora-guard-backups/aegis-pre-phase2-20261227.dump` (SHA-256 `52bc3c6b4ac68b1ffcaf4a418fa3f98b1a01ea940056d85c5a9aacd46a42371f`), rehearsal clone passed, live migrations `001`–`006` applied + idempotent (`No migrations to run!`), `002_app_role.sh` re-applied, all rows preserved (`agents=3`, `approvals=4`, `audit_logs=108`, `policy_rules=1`, `session_traces=7`, `session_events=23`), 15 tables `FORCE RLS`, `nexora_app` 4/4 destructive SQL blocked (`42501`), audit chain `valid: true`, `/healthz` + `/readyz` + `/api/health` 200, `/metrics` 401 unauth / 200 auth (31 samples), `/mcp` 401 unauth, Redis `PONG` |
| Phase 2 Backend Reliability (PR #4) | **DONE (merged `da6f5a1`)** | Continuous `WebhookDeliveryWorker`, Ed25519 audit checkpoints, Python SDK live-verified (`6/6`). Deployed live to `agent-gateway-gateway-1` (`sha256:e5505eeb58253bfca5960488e42e4962dfec64746484b33f662748c347fa5a70`, built from `0e34607`) |
| Phase 2.5 — Readiness (PR #5) | **DONE (merged `b501b7b`)** | In-distribution TUNE/HELD-OUT split + SHA-256 CI lock, account flows (`007_account_flows.js`), tenant-scoped live SSE `GET /v1/events`, OpenAPI 3.1, `docs/AUTH_AND_CSRF.md`, `docs/MIGRATING.md` |
| Phase 2.5b — Hardening (PR #6) | **DONE (merged `417b4fe`)** | External unseen BIPIA eval (**`0/75` recall, `0/150` FPR**), pluggable scanners, async `scrypt2`, per-`(account, IP)` backoff, `TRUST_PROXY` |
| Phase 2.5c — Auth Polish (PR #8) | **DONE (merged `9cdc53f`)** | Dummy `scrypt2` timing equalization + hashed-email throttle keys (identical `401`/`423`/`403`), global per-account ceiling (`LOGIN_ACCOUNT_CEILING=20`/hr) triggering email/CAPTCHA challenge, atomic Redis Lua `INCR+EXPIRE` throttle (`50` parallel failures = exact `50` live on Redis 7) |
| Phase 3 — Brand & Next.js Web (PR #9) | **DONE (merged `6194c41`)** | `brand/` SVG kit, `apps/web` (`next@15.5.31`, `@fontsource`, `0` prod audit vulns, `apps/web/Dockerfile` verified `uid=1001(nextjs)` & healthy) |
| Phase 3.5 — Validation & UX Hardening (PR #10) | **DONE (merged `fa07f6b`)** | Tenant-scoped metrics, default-deny for non-default tenants, `008_list_tenants_for_user.js`, cross-tab `ng_csrf` cookie, webhook delivery UI polling, axe `0` violations across `22/22` routes; `94/94` unit + `21/21` live PG16/Redis7 tests |
| PR #19 — Tenant Audit Verification State | **DONE (merged `a8fd7bd`)** | Migration `010_tenant_audit_verification_state.js` (`FORCE RLS`, monotonic conflict guard), `audit.mjs` per-tenant checkpoint read/write, regression tests in `phase1-rls-live.test.mjs` |
| First-Run Fixes & Schema Guards (`fix/first-run-and-schema-guards`) | **IN PROGRESS (PR ready)** | Persistent onboarding `ngk_live_` banner + Copy + step-4 curl + unmount clear, `/register` `\-` slug pattern, tenant-keyed `InMemoryAgentRegistry`, logged/metered checkpoint persist failures (`ng_audit_checkpoint_persist_failures_total`), `schema-rls-guard.live.test.mjs` in `test:live` & CI, reversible Migration `011_revoke_legacy_audit_verification_state.js` + `002_app_role.sh` read-only grant, `ARCHITECTURE.md` & `SECURITY_REVIEW.md` docs. Verified: `npm test` `101/101`, `test:live` `24/24` × 3 runs (`18.1s`, `11.6s`, `9.0s`), gateway `typecheck` PASS, web `typecheck`/`lint`/`build` PASS (`15/15`), Playwright E2E `13/13` (disposable mock gateway for auth specs), secret scan `230` files / `0` secrets. **Known limitation:** `policy_versions` remains a global counter causing all replicas to reload on any tenant's policy change; `tenants`/`users` are global tables guarded by parameterized queries, `tenancy.mjs`/`account-flows.mjs`, `SECURITY DEFINER` `list_tenants_for_user`, and column-scoped `UPDATE` grants. **Not verified:** GitHub Actions CI on this branch; authenticated onboarding E2E against live PG16+Redis7 (ran against local mock gateway). |
| Phase 4 — Launch Hardening (`phase4/launch`) | **IN PROGRESS (PR ready)** | Usage metering (`009_billing_and_usage.js`), env-flagged Stripe webhook HMAC + idempotency (not verified live), multi-stage gateway Dockerfile + `worker.mjs`, Caddy TLS+HSTS + `dev`/`prod-like` Compose profiles, Terraform RDS Proxy/S3 Object Lock/alarms, CodeQL + Trivy/SBOM CI, `SECURITY.md`, `docs/THREAT_MODEL.md`, `docs/SELF_HOSTING.md`, `docs/MCP_INTEGRATION.md`, `docs/SDK_GUIDE.md`, `scripts/loadtest-k6.js` (`k6` not installed locally) |

## Git Branches & Key Commits

| Branch / Commit | Description |
| --- | --- |
| `main` @ `940c67d` | Multi-agent management and policy administration |
| `feature/dashboard-completion` @ `60d09c2` | Overview, Audit Log, Settings tabs, dry-run Policy Tester, benchmarks, secret scan |
| `main` @ `824d263` | Merge `feature/dashboard-completion` |
| `feature/cloud-and-cicd` @ `3c52c46` | Production compose overlay, AWS ECS/Terraform templates, GitHub Actions CI/CD |

## Verification Metrics (Honest Scope)

- **Automated tests (`npm test`):** `59 / 59` passed (Node `v20.17.0`, `@modelcontextprotocol/sdk` `1.32.3`).
- **Gateway typecheck:** `0` diagnostics (`tsc --noEmit`).
- **Dashboard build:** PASS (`dist/assets/index-Cwr14sW5.js 280.26 kB`, `577 ms`).
- **Attack evaluation (`npm run eval`, starter heuristic regression set):** `30 / 30` starter synthetic cases flagged, `0 / 15` benign flagged *(NOT unbiased real-world accuracy — guardrails are heuristic regex/obfuscation detectors)*.
- **Replay check (`npm run eval:replay`):** `3 / 3` deliberate regressions caught.
- **Phase 2.5 (`phase2.5/readiness`) verified:** `npm test` **`82 / 82` passed** (`9.3s`), `npm run test:live` **`20 / 20` passed** (`13.4s` against real disposable Postgres 16 `nexora_app` + Redis 7), gateway `tsc` **`0` errors**, `evals/check-heldout-integrity.mjs --strict-rules` **PASS**, secret scan **`0 / 134` files**.
- **In-process benchmark (`scripts/benchmark-gateway.mjs`, mock upstream, no DB/Redis):** `500` requests @ `20` concurrency → `11,550.4 req/s`, `p50 1.163 ms / p95 2.06 ms / p99 9.809 ms`, `0` errors, `auditChainValid: true`.
- **Live Docker PostgreSQL 16 + Redis 7 + stdio MCP (`notes`):**
  - All 6 backends active (`postgres` for audit/approvals/sessions/agents/policy, `redis` for rate limiting).
  - `nexora_app` least-privilege role: `20/20` prohibited SQL ops blocked on core tables + `5/5` blocked on `agents`/`policy_rules`.
  - Live two-agent cross-session hijack (`live-qa-agent` vs `notes-agent`): HTTP `403`.
  - Token rotation, disablement, revocation, and policy floor (`409` on `shell:exec` & `notes:delete_note`): verified live.
  - Zero secret/hash leakage across `/api/agents`, `/api/audit`, and `/api/sessions`.
  - Fresh empty disposable `postgres:16-alpine` boot: all 5 tables + `nexora_app` grants created cleanly.

- **Live Docker Stack Upgrade Verification (2026-12-27, `main` @ `ba48294`, existing volume `agent-gateway_pgdata`, DB `aegis`):**
  - **Backup (outside repo, `chmod 600`):** `~/.local/share/nexora-guard-backups/aegis-pre-phase2-20261227.dump` (`31K`, `pg_restore --list`: `37` TOC entries, SHA-256 `52bc3c6b4ac68b1ffcaf4a418fa3f98b1a01ea940056d85c5a9aacd46a42371f`); prior `.env` saved to `.env.pre-phase2.bak` (`chmod 600`).
  - **Migrations (`node-pg-migrate`, owner role `aegis`):** `001_initial_schema`, `002_session_events`, `003_agent_api_keys`, `004_audit_verify_and_policy_versions`, `005_multi_tenant_core`, `006_phase2_mcp_native` applied cleanly; second run reported `No migrations to run!`.
  - **Before → after row counts:** `agents 3→3`, `approvals 4→4`, `audit_logs 108→108`, `policy_rules 1→1`, `session_traces 7→7`, `session_events 23` (backfilled from JSONB), `tenants 1`, `workspaces 1`, `upstream_servers 0`, `tool_pins 0`, `webhook_endpoints 0`, `webhook_deliveries 0`.
  - **Security checks as `nexora_app` (`rolsuper=f, rolbypassrls=f, rolcreatedb=f, rolcreaterole=f`):** `15` tables with `ENABLE + FORCE ROW LEVEL SECURITY`; `audit_logs` query without `app.tenant_id` returned `0` rows; `DELETE`/`TRUNCATE`/`DROP` on `audit_logs` and `DELETE` on `session_events` all blocked (`42501`); `verifyAuditChainStreaming()` returned `{"valid":true,"count":108,"headHash":"52dcad3b4d9aaace52fcb3f66aaf57b36805f990561259acc5a8dca77b049b50","lastVerifiedSeq":108}`.
  - **Live endpoints:** `/healthz` `200`, `/readyz` `200` (`postgres: ok`, `redis: ok`), `/api/health` `200` (`7` backends incl. `tenantStore`, `notes` stdio MCP connected with `2` tools), `/metrics` `401` unauth / `200` auth (`31` `ng_*` samples), `/mcp` `401` unauth, dashboard `<title>` `NEXORA GUARD — Security & Reliability Gateway`, Redis `PING` `PONG`.
  - **Rollback procedure (if ever needed):** Stop `gateway`/`dashboard`, restore `aegis-pre-phase2-20261227.dump` into a fresh database (never overwrite `pgdata` without preserving the current dump first), restore `.env.pre-phase2.bak`, and start the `v1.0.0` images.

## External Blockers (Not Claimed Complete)

- **AWS / Cloud Infrastructure Provisioning:** BLOCKED — requires target cloud account credentials, DNS, TLS certificates, and explicit budget authorization. All templates are committed under `infra/cloud/`.
- **Independent Third-Party Penetration Test:** NOT performed — required before high-compliance production rollout.
- **Enterprise OIDC / SSO & Billing:** Post-Phase-2 roadmap items (Phases 3–4).
- **Verified Remote Admin Click-Through:** Live authenticated browser/admin click-through with the Keychain-stored token on the running Docker stack was not executed (Python SDK authenticated roundtrip ran against an isolated Fastify + stdio MCP gateway; Docker gateway `401`/unreachable paths verified directly against `127.0.0.1:8080`).
- **Docker Rebuild Pending for PR #4 (`da6f5a1`):** Running `agent-gateway-gateway-1` image is still on `ba48294` (`audit-checkpoints.mjs` and `WebhookDeliveryWorker` absent; `/api/audit/checkpoints` returns `404`). Rebuild when ready to activate the new workers.
