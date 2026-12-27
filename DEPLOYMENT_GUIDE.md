# NEXORA GUARD — Deployment Guide

## 1. Prerequisites

- **Local Node.js mode:** Node.js `>= 20.0.0`, npm.
- **Local Docker Compose mode:** Docker Engine + Docker Compose v2+.
- **Cloud mode (AWS reference):** AWS account, Terraform `>= 1.6`, ECR, ECS Fargate, RDS PostgreSQL 16, ElastiCache Redis 7, ALB with ACM TLS certificate, and AWS Secrets Manager.

## 2. Local Docker Compose Deployment

### Step 1 — Configure `.env` (never commit `.env`)

```bash
cp .env.example .env
chmod 600 .env
```

Generate strong, URL-safe random passwords for `POSTGRES_PASSWORD` (privileged owner role `nexora`) and `POSTGRES_APP_PASSWORD` (restricted runtime role `nexora_app`), plus `API_KEY_PEPPER` (at least 16 chars, required in production for HMAC-SHA256 `ngk_live_*` API keys), optional `METRICS_TOKEN`, and SHA-256 token hashes for `GATEWAY_ADMIN_TOKEN_HASHES` (and legacy `GATEWAY_AGENT_TOKEN_HASHES` if used):

> **Compatibility note (`aegis` → `nexora`):** Fresh deployments default to PostgreSQL database/user `nexora` and Redis rate-limit prefix `nexora:rl:`. Existing v1.0.0 deployments whose persistent `pgdata` volume uses database/user `aegis` must set `POSTGRES_DB=aegis` and `POSTGRES_USER=aegis` in `.env` until migrated.

Automatic startup sequence in `docker-compose.yml`:
1. `postgres` initializes fresh volumes with `001_init.sql`, `002_app_role.sh`, and `003_agents_and_policies.sql`.
2. `migrate` (separate one-shot job using the privileged owner role) runs `node-pg-migrate up` on `infra/migrations/` (`001`–`004`), safely idempotent on both fresh and existing databases.
3. `gateway` starts only after `postgres` is healthy, `migrate` exits `0`, and `redis` is healthy, connecting as `nexora_app` and passing `/readyz`.

```bash
node -e "import('./apps/gateway/src/auth.mjs').then(m => console.log(m.hashToken('replace-with-random-secret-min-16-chars')))"
```

Set `MCP_UPSTREAM_SERVERS` using the **container** path (`src/demo-mcp-server.mjs`):

```env
UPSTREAM_MODE=mcp
MCP_UPSTREAM_SERVERS=[{"id":"notes","transport":"stdio","command":"node","args":["src/demo-mcp-server.mjs"]}]
```

### Step 2 — Validate and Start

```bash
docker compose --env-file .env config --quiet
docker compose up -d --build
```

Automatic startup sequence on a fresh PostgreSQL volume:
1. `infra/postgres/001_init.sql` — creates `audit_logs`, `approvals`, `session_traces` and append-only triggers.
2. `infra/postgres/002_app_role.sh` — creates restricted `nexora_app` role and revokes `PUBLIC` access.
3. `infra/postgres/003_agents_and_policies.sql` — creates `agents` and `policy_rules` with column-scoped least-privilege grants.

### Step 3 — Verify

```bash
curl -s http://127.0.0.1:8080/api/health
```

### Reverse Proxy & `TRUST_PROXY`

When deploying behind a reverse proxy (ALB, Caddy, nginx, Cloudflare):
- Set **`TRUST_PROXY=true`** so Fastify reads the real client IP from `X-Forwarded-For` for authentication rate limiting and per-`(account, IP)` progressive backoff.
- **Security warning:** Leave `TRUST_PROXY=false` (the default) when the gateway is reachable directly without a proxy that strips/overwrites client-supplied `X-Forwarded-For` headers—otherwise attackers can spoof IPs to bypass rate limits.

Expected: `status: "ok"` with all 6 backends (`postgres` for audit, approvals, sessions, agents, policy; `redis` for rate limiting).
Open the dashboard at `http://localhost:5173`, enter your admin Bearer token, and click **Connect**.

### Applying Migrations to an Existing Persistent Volume (No Data Reset)

```bash
docker compose exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < infra/postgres/001_init.sql
docker compose exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < infra/postgres/003_agents_and_policies.sql
```

*(Run `002_app_role.sh` with `POSTGRES_APP_PASSWORD` set whenever creating or tightening the `nexora_app` role.)*

## 3. Production VM / Single-Node Hardened Overlay

```bash
docker compose -f docker-compose.yml -f infra/cloud/docker-compose.prod.yml up -d --build
```

This overlay drops all Linux capabilities, enables `no-new-privileges:true`, sets `read_only: true` root filesystems with small `tmpfs` mounts, enforces CPU/memory limits, rotates JSON logs, stops publishing Postgres/Redis host ports, and binds gateway/dashboard to `127.0.0.1` behind your HTTPS reverse proxy (Caddy/nginx).

## 4. AWS Reference Cloud Deployment (Template Only — Not Provisioned)

1. Review [infra/cloud/terraform/main.tf](./infra/cloud/terraform/main.tf), [variables.tf](./infra/cloud/terraform/variables.tf), and [outputs.tf](./infra/cloud/terraform/outputs.tf) for your VPC, subnet IDs, sizing, and cost.
2. Run `terraform init && terraform plan` (never commit `terraform.tfstate` or secret `.tfvars`).
3. Populate AWS Secrets Manager entries (`admin-token-hashes`, `agent-token-hashes`, `app-database-url`, `redis-url`, `mcp-upstreams`).
4. Run database migrations (`001_init.sql`, `003_agents_and_policies.sql`, `002_app_role.sh`) from a private migration task using the RDS master secret.
5. Push immutable Docker images to ECR and register [infra/cloud/aws-ecs-task-definition.template.json](./infra/cloud/aws-ecs-task-definition.template.json) behind an ALB terminating TLS 1.2+/1.3 (ACM certificate).
6. Serve `apps/dashboard/dist/` from S3 + CloudFront (with `VITE_GATEWAY_URL=https://guard-api.yourdomain.com`) and set `ALLOWED_ORIGINS` strictly to that HTTPS origin.
7. Enable CloudWatch alarms on `5xx`, unhealthy ECS tasks, RDS storage/CPU, and Redis memory/evictions.

## 5. Rollback & Disaster Recovery

- **Application rollback:** Redeploy the previous immutable ECR image digest (schema migrations are additive and backward-compatible).
- **Database restore:** Restore RDS automated snapshot / PITR to a new instance, verify `GET /api/audit/verify` returns `valid: true`, and switch `DATABASE_URL` in Secrets Manager.
- **Emergency lockdown:** Disable compromised agents immediately via **Agents → Disable** or `POST /api/agents/:agentId/status` (`{"status":"disabled"}`).
