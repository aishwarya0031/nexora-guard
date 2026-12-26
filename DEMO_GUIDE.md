# NEXORA GUARD — 8–10 Minute Product Demo Guide

A repeatable, interview- and customer-ready demonstration of **NEXORA GUARD `v1.0.0`** proving real MCP tool enforcement, multi-agent RBAC, cross-agent isolation, strict prompt-injection quarantine, single-use human approvals, append-only auditing, and replay regression detection.

> **Safety guarantee:** No real company data, real credentials, or destructive actions are used. Neither the isolated demo nor `--live` mode resets PostgreSQL volumes or deletes audit logs/session traces.

---

## Architecture Talking Point (30 seconds)

```mermaid
flowchart LR
  R["research-agent"] --> G["NEXORA GUARD Gateway"]
  F["finance-agent"] --> G
  G -->|"RBAC + Floor + Ownership + Quarantine"| M["MCP Tools (stdio / HTTP)"]
  G --> PG[("PostgreSQL 16 (nexora_app, append-only)")]
  G --> RD[("Redis 7 (rate limits)")]
  A["Admin Dashboard"] --> G
```

Every AI agent tool call authenticates to a verified principal (SHA-256 hash only) and passes through one fail-closed pipeline before reaching any MCP tool, while untrusted tool outputs are scanned and quarantined before returning to the model.

---

## Pre-Demo Checklist (1 minute)

```bash
cd /Users/apple/.gemini/antigravity/scratch/agent-gateway
docker compose ps                     # Verify postgres, redis, gateway, dashboard are healthy
curl -s http://127.0.0.1:8080/api/health
```

Open `http://localhost:5173` in your browser. Retrieve your local admin token privately (never display it on screen) and click **Connect**.

---

## Timed 8–10 Minute Demo Sequence

### 0:00–1:00 — Problem & Product Overview (Dashboard `Overview` Tab)
- Explain the problem: companies want agents using real tools (CRM, email, notes, finance), but prompt injection, accidental deletes, secret leakage, and silent prompt regressions block production deployment.
- On the **Overview** tab, point out:
  - Live gateway health & 6 connected PostgreSQL/Redis backends.
  - Registered vs. active agents, allowed vs. blocked calls, pending approvals.
  - Live SHA-256 **Audit Chain Integrity** (`Chain Valid`).

### 1:00–3:30 — Run All 6 Security Scenarios Live (`npm run demo:full`)
Run the isolated full-product demo (spawns a real `@modelcontextprotocol/sdk` stdio `notes` server; modifies zero database records):

```bash
npm run demo:full
```

Walk through each printed `[PASS]` scenario:
1. **Setup:** Registers `research-agent` (notes) and `finance-agent` (finance) with independent 256-bit CSPRNG credentials (SHA-256 hashed only). Shows global floor blocking `shell:exec` override (`HTTP 409`).
2. **Scenario A (Authorized call):** `research-agent` calls live stdio MCP `notes:search("onboarding")` → **`200 allowed`**; `finance-agent` calls `finance:get_balance` → **`200 allowed`** with PII redacted.
3. **Scenario B (Unauthorized call):** `research-agent` → `finance:get_balance` (`403` default-deny); `finance-agent` → `notes:search` (`403` agent RBAC); `finance-agent` → `shell:exec` (`403` global hard-deny).
4. **Scenario C (Cross-agent isolation):** `finance-agent` attempts to write to `research-agent`'s session → **`403`** (`SessionOwnershipError`); `research-agent` spoofs `body.agentId: "finance-agent"` → **`403`**.
5. **Scenario D (Prompt injection quarantine):** `research-agent` calls live stdio MCP `notes:search("canary")` (synthetic secret + hidden HTML comment injection) → **`403 blocked_guardrail`**, `quarantined: true`, **zero output/preview/secret leaked to the agent**.
6. **Scenario E (Human approval):** Simulated `notes:delete_note` pauses (`202 pending_approval`). Demonstrates **reject** (blocked on retry), **approve once** (`200 approved_and_executed`, harmless stub `deleted: false`), and **single-use replay protection** (`403` on second retry).
7. **Scenario F (Audit & replay):** Verifies SHA-256 audit hash chain (`valid: true`), replays baseline session (`passed: true`), and replays against a deliberately weakened delete policy (**`security_downgrade` regression caught**).

### 3:30–5:30 — Optional Live Docker Run (`--live`)
To generate real persisted records in PostgreSQL & Redis for the dashboard walkthrough:

```bash
node scripts/demo-full-product.mjs --live
```

- Uses unique run-scoped IDs (`demo-research-<runId>`, `demo-finance-<runId>`, `demo-live-res-<runId>`).
- Automatically disables and revokes the temporary demo agents at the end (preserving audit/session history for inspection).
- Never prints any admin or agent token.

### 5:30–8:00 — Administrator Dashboard Walkthrough (`http://localhost:5173`)
1. **Agents tab:** Show the registered agents (hashed credentials only, status, version), demonstrate the dry-run **Policy Tester** (`notes-agent` + `shell:exec` → `deny` without executing anything), and point out the read-only **Base Global Policy Floor**.
2. **Approval Inbox:** Show resolved/pending human approvals and risk badges.
3. **Session Traces:** Search for the `demo-live-res-*` session ID printed above → inspect events (timestamp, decision, risk level, latency, redactions, collapsed redacted-only args) → click **Replay Session** to show `Replay Passed`.
4. **Audit Log:** Filter by `blocked_guardrail` or `agent_token_rotated`, expand one entry to show redacted metadata & hashes, and click **Verify Chain** (`Hash Chain Valid`).
5. **MCP Tools & Settings:** Show connected stdio MCP server `notes` (`v1`, `2` tools, schema hashes) and non-secret runtime settings (`nexora_app`, Redis, limits).

### 8:00–9:00 — Engineering Proof & Metrics
Share actual measured results only:
- **Tests:** `59/59` passing (`npm test`), `0` TypeScript diagnostics, dashboard build passing.
- **Evaluations:** `30/30` (100%) attack cases blocked/flagged, `0/15` (0%) benign false positives (`npm run eval`), `3/3` deliberate regressions caught (`npm run eval:replay`).
- **In-process benchmark** (mock upstream, no DB/Redis): `11,550 req/s`, `p50 1.163 ms / p95 2.06 ms / p99 9.809 ms`.
- **Database hardening:** `nexora_app` least-privilege role (`25/25` prohibited SQL ops blocked).

---

## Cleanup (Safe)

- Isolated demo (`npm run demo:full`) leaves zero persistent state behind.
- After `--live` runs, if a run was interrupted mid-way, safely disable/revoke only `demo-research-*` / `demo-finance-*` agents (audit logs and traces remain intact):

```bash
npm run demo:reset -- --live-revoke
```

## Troubleshooting

| Issue | Solution |
| --- | --- |
| `Gateway failed` / connection refused in `--live` | Verify `docker compose ps` shows `gateway` healthy on `127.0.0.1:8080`. |
| Missing admin token in `--live` (Linux/CI) | Export `NEXORA_ADMIN_TOKEN` privately in your shell (never commit it). |
| Dashboard shows `Enter an admin Bearer token` | Paste the admin token and click **Connect** (auth submits only on Connect/Enter). |
| `409 Conflict` on policy rule creation | Expected when trying to weaken global `deny`/`require_approval` floor rules. |
