# Changelog

All notable changes to **NEXORA GUARD** are documented in this file.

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
