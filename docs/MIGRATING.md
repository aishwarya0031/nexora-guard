# Migrating Legacy `aegis` PostgreSQL Deployments to `nexora`

NEXORA GUARD renamed its package, Redis prefix (`nexora:rl:`), Compose defaults, and documentation from `aegis` to `nexora`. Existing `v1.0.0` deployments whose persistent PostgreSQL volume uses database/owner role **`aegis`** continue to work with zero changes by setting:

```env
POSTGRES_DB=aegis
POSTGRES_USER=aegis
```

## Optional: Renaming the Database & Owner Role to `nexora`

Perform this only during a maintenance window with a verified backup outside the repository:

1. **Back up the legacy database:**
   ```bash
   docker exec agent-gateway-postgres-1 pg_dump -U aegis -d aegis -Fc > ~/nexora-backups/aegis-pre-rename.dump
   chmod 600 ~/nexora-backups/aegis-pre-rename.dump
   ```
2. **Create the `nexora` owner role and database** (inside a fresh or existing Postgres 16 instance):
   ```sql
   CREATE ROLE nexora WITH LOGIN SUPERUSER PASSWORD '<strong-url-safe-password>';
   CREATE DATABASE nexora OWNER nexora;
   ```
3. **Restore the dump into `nexora`:**
   ```bash
   pg_restore --no-owner --role=nexora -U nexora -d nexora ~/nexora-backups/aegis-pre-rename.dump
   ```
4. **Run migrations and re-apply `nexora_app` least-privilege grants:**
   ```bash
   MIGRATE_DATABASE_URL="postgres://nexora:<owner-pw>@127.0.0.1:5432/nexora" npm --prefix apps/gateway run migrate
   POSTGRES_USER=nexora POSTGRES_DB=nexora POSTGRES_APP_PASSWORD="<app-pw>" sh infra/postgres/002_app_role.sh
   ```
5. **Update `.env`** (`POSTGRES_DB=nexora`, `POSTGRES_USER=nexora`, `POSTGRES_PASSWORD=<owner-pw>`) and restart the gateway. Verify `/readyz`, row counts, and `GET /api/audit/verify` before retiring the legacy `aegis` database.

> Never run `docker compose down -v` until the new `nexora` database is verified intact.
