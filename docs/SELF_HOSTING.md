# Self-Hosting NEXORA GUARD

## Option 1 — Docker Compose (`prod-like` profile with TLS via Caddy)

Includes PostgreSQL 16, Redis 7, one-shot `migrate` job (`001`–`009`), 2 stateless `gateway` replicas (`gateway-a`, `gateway-b` with `TRUST_PROXY=true`), a dedicated `worker` service (webhooks + Ed25519 audit checkpoints), the Next.js console (`web`), and **Caddy** (automatic TLS + HSTS + load balancing).

```bash
cp .env.example .env
chmod 600 .env
# Populate POSTGRES_PASSWORD, POSTGRES_APP_PASSWORD, API_KEY_PEPPER,
# CREDENTIALS_ENCRYPTION_KEY, and NEXORA_DOMAIN (use 'localhost' for local TLS).
docker compose --profile prod-like up -d --build
```

Verify health:
```bash
curl -k https://localhost/healthz
curl -k https://localhost/readyz
```

> **Local dev with email sink:** Add `--profile dev` to start **Mailpit** (`http://127.0.0.1:8025`, SMTP `127.0.0.1:1025`).

## Option 2 — Simpler Managed Cloud (Render or Fly.io)

If you prefer not to manage AWS VPC/RDS/ECS manually:

1. **Managed PostgreSQL 16** — create a database with a privileged owner role (for `node-pg-migrate`) and a restricted `nexora_app` role (run `infra/postgres/002_app_role.sh`).
2. **Managed Redis 7** — enable TLS and persistence (`appendonly yes`).
3. **One-shot Migration Job** — run `npm --prefix apps/gateway run migrate` using `MIGRATE_DATABASE_URL` before deploying new gateway builds.
4. **Gateway Service** — deploy `apps/gateway/Dockerfile` (`PORT=8080`, healthcheck `/readyz`, `TRUST_PROXY=true`, `NODE_ENV=production`, `ALLOW_SELF_SIGNUP=false`, secrets injected via platform environment store). Set `WEBHOOK_WORKER_ENABLED=false` and `AUDIT_CHECKPOINT_WORKER_ENABLED=false` if running more than 1 replica.
5. **Worker Service** — deploy the same image with start command `node src/worker.mjs` (`1` replica, healthcheck `http://127.0.0.1:8081/healthz`).
6. **Web Console** — deploy `apps/web/Dockerfile` with `GATEWAY_URL` pointing to your gateway's HTTPS URL, and add the exact web origin to `ALLOWED_ORIGINS`.

> **Honesty note:** Neither AWS Terraform (`infra/cloud/terraform/`) nor Render/Fly.io deployment has been executed against a live cloud account in this repository. Only local Docker Compose (`postgres:16-alpine` + `redis:7-alpine` + `gateway` + `web`/`dashboard`) has been verified live.

## Billing & Stripe Notes

Usage metering works out of the box once migration `009` is applied. Monthly quota enforcement is disabled by default (`BILLING_ENFORCED=false`). Stripe Checkout, Customer Portal, and `/webhooks/stripe` are disabled by default (`STRIPE_ENABLED=false`) and have **not** been verified in live Stripe mode. Never commit Stripe keys or webhook secrets.
