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

- **`zod` High-Severity Advisory (`GHSA-mrhx-c7xc-m3w5`, CVSS 7.5) — RESOLVED:** Upgraded `zod` from `3.25.76` to **`4.6.7`**. `npm audit --omit=dev --audit-level=high` reports **`0` vulnerabilities** in both `apps/gateway` and `apps/dashboard`; CI blocks PRs on high/critical advisories.
- **Heuristic prompt-injection evaluation (`evals/`):** Guardrails in `apps/gateway/src/guardrails.mjs` are **regex and obfuscation heuristics**, NOT semantic security guarantees.
  - `evals/attacks-v2.json` was previously used to tune detectors, so **its `100%` score must NOT be quoted as unbiased real-world accuracy**.
  - Starting in Phase 2.5 (`phase2.5/readiness`), the corpus is split 50/50 into `evals/attacks-v2-tune.json` (`152` attacks / `150` benign) and `evals/attacks-v2-heldout.json` (`148` attacks / `150` benign), locked by SHA-256 in `evals/heldout-lock.json` and enforced in CI by `node evals/check-heldout-integrity.mjs --strict-rules`.
  - Because both splits derive from the previously tuned `attacks-v2.json`, treat them strictly as **regression checks**. Unseen accuracy requires external public datasets (see [evals/DATASETS.md](./evals/DATASETS.md) and `evals/download-public-datasets.mjs`).
- **`npm run eval` (v1 starter) & `npm run eval:replay`:** Deterministic regression checks only (30 starter synthetic attacks, 15 benign, 3 deliberate policy regressions).

## 4. Remaining Risks & Limitations

- **Heuristic prompt-injection defense:** Regex and obfuscation detectors are a fast first layer, not a complete semantic defense against novel paraphrased or multi-turn attacks. Strict least-privilege policy and human approval remain the primary boundary.
- **Email SMTP adapter:** `console` (redacted, zero token logging) and `resend` (HTTP API) are implemented; `smtp` requires an injectable transport adapter until a dedicated SMTP library/relay is added.
- **SSO / OIDC / MFA:** Cookie auth (`ng_session` + `X-CSRF-Token`), email verification, password reset, role-capped invitations, login rate limiting, lockout (`423`), password policy, and session revocation are implemented; enterprise OIDC/SSO and MFA remain pending.
- **Single-node SSE ring buffer:** Live `GET /v1/events` fans out across replicas via Redis pub/sub (`ng:events:<tenantId>`), while `Last-Event-ID` replay uses a bounded per-process ring buffer (`100` events/tenant) rather than a persistent Redis Stream.
- **No external penetration test yet:** Commission an independent assessment before regulated enterprise production deployment.
