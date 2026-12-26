# NEXORA GUARD — Operations Runbook

## 1. Health & Integrity Checks

```bash
# Container status
docker compose ps

# Gateway health + backend status (no secrets returned)
curl -s http://127.0.0.1:8080/api/health

# Audit hash-chain integrity (admin Bearer token required)
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" http://127.0.0.1:8080/api/audit/verify
```

Expected: `{"valid": true, "count": <N>, "headHash": "<sha256>"}`.

## 2. Logs & Monitoring

```bash
docker compose logs --tail=100 -f gateway
docker compose logs --tail=100 -f postgres redis
```

Key signals to monitor / alert on:
- Gateway `5xx` responses or container healthcheck failures.
- Spikes in `blocked_guardrail` (possible indirect prompt-injection campaign).
- Spikes in `rate_limited` (`429`) or `401`/`403` responses (credential probing or hijacking).
- Any `valid: false` result from `/api/audit/verify` (treat as a **critical P0 security incident**).
- Pending approvals accumulating near `APPROVAL_TTL_MS`.

## 3. Backups & Restore Verification

```bash
# Logical backup (uses privileged owner role; store encrypted off-host)
docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > nexora-backup-$(date +%Y%m%d).dump
```

Verify backups regularly by restoring into a **disposable** PostgreSQL container (never overwrite production volumes) and checking `SELECT count(*) FROM audit_logs;` and `/api/audit/verify`.

## 4. Credential Rotation

- **Agent token (DB-managed):** In Dashboard **Agents → Rotate Token** (or `POST /api/agents/:agentId/rotate-token`). Old credential stops working immediately (`401`). Update the agent runtime with the one-time token shown.
- **Emergency agent revocation:** **Agents → Disable** and **Revoke** (`token_hash = NULL`).
- **Admin token hash:** Generate a new SHA-256 hash with `auth.mjs`'s `hashToken()`, update `GATEWAY_ADMIN_TOKEN_HASHES` in `.env` or Secrets Manager, and restart `gateway` (`docker compose up -d gateway`).
- **PostgreSQL `nexora_app` password:** Update `POSTGRES_APP_PASSWORD` in `.env`/Secrets Manager, re-run `infra/postgres/002_app_role.sh`, and recreate `gateway`.

## 5. Graceful Restart & Shutdown

```bash
docker compose restart gateway
```

The gateway closes idle HTTP connections, drains active requests (10s forced exit safeguard), shuts down upstream MCP stdio/HTTP connections, and closes PostgreSQL/Redis pools cleanly.

## 6. Incident Response Checklist

1. **Contain:** Disable the suspected agent (`POST /api/agents/:id/status` → `disabled`) and revoke its token.
2. **Preserve evidence:** Export relevant `GET /api/sessions/:id` and `GET /api/audit?sessionId=...` records and verify `/api/audit/verify` (`valid: true`). Do **not** alter or delete database rows.
3. **Inspect blast radius:** Review `Approval Inbox` for any approved mutating actions and `Session Traces` for unexpected tool calls or guardrail flags.
4. **Harden policy:** Tighten agent-specific rules or add a global `deny` floor rule via `POST /api/policies/rules`.
5. **Rotate & recover:** Issue fresh credentials, re-run `npm run eval` and replay affected sessions, then document root cause and lessons learned.

## 7. Common Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Gateway fails startup in production | Missing admin/agent tokens, `DATABASE_URL`, `REDIS_URL`, or weak placeholder token | Check `docker compose logs gateway`; supply strong hashes and URLs |
| `401` on all admin endpoints | Wrong/stale admin Bearer token or extra whitespace | Click **Clear**, re-enter token, click **Connect** |
| `409` when creating policy rule | Rule attempts to weaken a global `deny`/`require_approval` floor | Global floors are non-overridable; scope to a narrower non-restricted tool |
| `429` rate limited | Per-agent/tool sliding window exceeded | Wait `retryAfterMs` or adjust policy rule `rateLimit` carefully |
| MCP server not found in Docker | Local path used instead of container path | Inside Docker, use `src/demo-mcp-server.mjs` (not `apps/gateway/src/...`) |
