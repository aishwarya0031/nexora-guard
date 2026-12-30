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

## 3. Automated Security Checks & Honest Evaluation Scope

- **`zod` High-Severity Advisory (`GHSA-mrhx-c7xc-m3w5`, CVSS 7.5) — RESOLVED:** Upgraded `zod` to **`4.6.7`** (`0` high/critical advisories in `apps/gateway` and `apps/dashboard`; CI blocks on high/critical advisories).
- **External unseen evaluation (`microsoft/BIPIA`, MIT, commit `a004b69ec0dd446e0afd461d98cb5e96e120a5d0`):**
  - Method: `node evals/run-eval-external.mjs` (75 attack instructions appended to real `benchmark/email/test.jsonl` contexts; 150 untouched email/table benign contexts; detected iff `severity === 'critical'` or `action === 'quarantine'`).
  - **Measured result: `0 / 75` attacks detected (`0.0%` recall, 5/5 missed in all 15 categories), `0 / 150` benign false positives (`0.0%` FPR).**
  - The default regex scanner does **NOT** protect against indirect prompt injection in general. **Deterministic controls** (fail-closed permissions, single-use `argsHash`-bound human approvals, upstream tool pinning, least-privilege DB roles, and tamper-evident audit logging) are the **primary security boundary**. See [docs/EVALS.md](./docs/EVALS.md).
- **Pluggable content scanner (`apps/gateway/src/scanners/`):** Default regex scanner + optional external HTTP classifier adapter with timeout and configurable `failMode: 'closed' | 'open'`.
- **In-distribution synthetic regression checks (NOT unbiased accuracy):** `evals/attacks-v2-tune.json` (`152`/`150`) and SHA-256-locked `evals/attacks-v2-heldout.json` (`148`/`150`), both derived from `evals/attacks-v2.json` (previously tuned against), plus `evals/attacks.json` (`30`/`15`) and `eval:replay` (`3/3`).

## 4. Remaining Risks & Limitations

- **Default regex scanner recall on unseen indirect prompt injection (`0%` on BIPIA):** Never rely on regex scanning as the primary defense; enforce deterministic permissions, approvals, and tool pinning.
- **Email delivery unverified:** `console` driver (token-free) is tested; real `resend` API and `smtp` delivery against a live provider remain unverified.
- **SSE (`GET /v1/events`) not load-tested:** Two-replica Redis pub/sub tenant isolation is verified live, but high-connection load testing and persistent Redis Streams replay are pending.
- **SSO / OIDC / MFA:** Async `scrypt2` hashing with transparent legacy upgrade, dummy-hash timing equalization + identical `401`/`423`/`403` responses (eliminating email-existence oracles), atomic Redis Lua per-`(account, IP)` progressive backoff + owner email notice, global per-account ceiling (`LOGIN_ACCOUNT_CEILING`) triggering email/CAPTCHA challenge instead of hard lock, `TRUST_PROXY`, email verification, password reset, role-capped invitations, password policy, and session revocation are implemented and verified. Enterprise OIDC/SSO, live CAPTCHA provider wiring, and MFA remain missing.
- **`apps/web` Dependency Hardening (`phase3/web`):** Upgraded `next` / `eslint-config-next` from `15.2.4` to **`15.5.31`** (resolving `CVE-2025-66478` and bundled `sharp` advisories) and pinned `postcss` to **`8.5.35`** via npm `overrides`. `npm audit --omit=dev --audit-level=high` reports **`0` vulnerabilities** in `apps/web`.
- **Browser Auth Boundary (`apps/web`):** Never stores admin Bearer tokens or agent API keys in browser JS storage. Uses `HttpOnly` `ng_session` cookie + `X-CSRF-Token` mirrored in memory and `sessionStorage` (cleared on `401` and logout). `/app/*` runs both a fast cookie-presence middleware check and an authoritative server-side `getServerSession()` call to `${GATEWAY_URL}/api/auth/me` (verified: invalid `ng_session` cookie redirects `307` → `/login`). Self-hosted `@fontsource` fonts eliminate runtime Google Fonts fetches and offline Docker build failures.
- **No external penetration test yet:** Commission an independent assessment before regulated enterprise production deployment.
- **Phase 4 (`phase4/launch`) additions:** Added `SECURITY.md`, STRIDE [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md), CodeQL workflow (`.github/workflows/codeql.yml`), Trivy container scan + CycloneDX SBOM generation in CI, Caddy HSTS (`max-age=31536000; includeSubDomains; preload`), multi-stage non-root gateway Dockerfile, `009_billing_and_usage.js` (`FORCE RLS` + least-privilege `nexora_app` grants; zero card data), and raw-body HMAC-SHA256 `Stripe-Signature` verification with replay tolerance. **Not verified:** live Stripe mode, AWS cloud provisioning, k6 load testing, and CodeQL/Trivy CI execution.
- **Global `policy_versions` counter (known scalability limitation):** `policy_versions` is a single global counter (`id = 1`). Any tenant creating, updating, or revoking a policy rule bumps the global version and publishes on `ng:policy:changed`, causing every gateway replica to reload all enabled tenant rules. Isolation is preserved (rules remain tenant-scoped via `tenant_id` in PostgreSQL RLS and `PolicyEngine`), but high write churn in one tenant increases reload work across replicas.
- **Global identity tables (`tenants`, `users`) readable by `nexora_app`:** Both tables are intentionally non-RLS because users may belong to multiple organizations. Compensating controls include strictly parameterized queries, lookups confined to `tenancy.mjs` / `account-flows.mjs` and `SECURITY DEFINER` `list_tenants_for_user(UUID)`, `scrypt2` password hashes never exposed in API responses, and column-scoped `UPDATE` grants.
- **Pre-auth RLS allowlist (`account_tokens`, `user_sessions`) & legacy `audit_verification_state`:** `tests/integration/schema-rls-guard.live.test.mjs` fails CI if any other `public` table containing `tenant_id` lacks `ENABLE + FORCE ROW LEVEL SECURITY`. Both allowlisted tables store SHA-256 token hashes only and are documented in [ARCHITECTURE.md](./ARCHITECTURE.md). Migration 011 revokes `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE` from `nexora_app` on legacy singleton `audit_verification_state` while retaining it read-only for one release for rollback safety.
