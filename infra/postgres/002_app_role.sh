#!/bin/sh
set -eu

# Provision/update the least-privilege PostgreSQL runtime role used by NEXORA GUARD.
# Safe to run both from /docker-entrypoint-initdb.d/ on fresh initialization and
# manually against an existing database without resetting pgdata.
#
# Required environment variables (supplied via Docker Compose / shell, never hardcoded):
#   POSTGRES_USER         - privileged DB owner / migration role
#   POSTGRES_DB           - target database name
#   POSTGRES_APP_PASSWORD - password for the restricted runtime role (URL-safe recommended)
# Optional:
#   POSTGRES_APP_USER     - restricted runtime role name (default: nexora_app)

APP_USER="${POSTGRES_APP_USER:-nexora_app}"
APP_PASSWORD="${POSTGRES_APP_PASSWORD:-}"
DB_NAME="${POSTGRES_DB:-aegis}"
OWNER_USER="${POSTGRES_USER:-aegis}"

if [ -z "$APP_PASSWORD" ]; then
  echo "ERROR: POSTGRES_APP_PASSWORD must be set to configure the least-privilege role." >&2
  exit 1
fi

case "$APP_USER" in
  ''|*[!a-zA-Z0-9_]*|[0-9]*)
    echo "ERROR: Invalid POSTGRES_APP_USER identifier." >&2
    exit 1
    ;;
esac

if [ "$APP_USER" = "$OWNER_USER" ]; then
  echo "ERROR: POSTGRES_APP_USER must be distinct from the privileged POSTGRES_USER owner role." >&2
  exit 1
fi

# Escape single quotes for SQL string literal without echoing the secret or placing it in argv.
# Also reject newlines/NUL bytes implicitly via tr/check.
case "$APP_PASSWORD" in
  *'
'*)
    echo "ERROR: POSTGRES_APP_PASSWORD must not contain newlines." >&2
    exit 1
    ;;
esac
ESCAPED_PW=$(printf '%s' "$APP_PASSWORD" | sed "s/'/''/g")

psql -v ON_ERROR_STOP=1 -U "$OWNER_USER" -d "$DB_NAME" >/dev/null <<SQL
SET log_statement = 'none';
SET standard_conforming_strings = on;
SET client_min_messages = warning;

DO \$\$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${APP_USER}') THEN
    EXECUTE format(
      'CREATE ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD %L',
      '${APP_USER}',
      '${ESCAPED_PW}'
    );
  ELSE
    EXECUTE format(
      'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD %L',
      '${APP_USER}',
      '${ESCAPED_PW}'
    );
  END IF;
END
\$\$;

-- Tighten PUBLIC access on database, schema, tables, and future tables.
REVOKE ALL ON DATABASE "${DB_NAME}" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON TABLE audit_logs, approvals, session_traces FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON FUNCTIONS FROM PUBLIC;

-- Explicitly strip any excess privileges before granting the exact runtime minimum.
REVOKE ALL ON TABLE audit_logs, approvals, session_traces FROM "${APP_USER}";
REVOKE ALL ON SCHEMA public FROM "${APP_USER}";
REVOKE ALL ON DATABASE "${DB_NAME}" FROM "${APP_USER}";

-- Least-privilege grants matching gateway runtime queries only:
GRANT CONNECT ON DATABASE "${DB_NAME}" TO "${APP_USER}";
GRANT USAGE ON SCHEMA public TO "${APP_USER}";

-- audit_logs: append-only (no UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES).
GRANT SELECT, INSERT ON TABLE audit_logs TO "${APP_USER}";

-- approvals: create + state transitions only (immutable identity/args/hash columns).
GRANT SELECT, INSERT ON TABLE approvals TO "${APP_USER}";
GRANT UPDATE (status, resolved_at, resolved_by, resolution_note) ON TABLE approvals TO "${APP_USER}";

-- session_traces: claim ownership + append events only (immutable owner/metadata columns).
GRANT SELECT, INSERT ON TABLE session_traces TO "${APP_USER}";
GRANT UPDATE (events) ON TABLE session_traces TO "${APP_USER}";

-- agents & policy_rules (if migration 003 has already run):
DO \$\$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'agents') THEN
    REVOKE ALL ON TABLE agents FROM PUBLIC;
    REVOKE ALL ON TABLE agents FROM "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE agents TO "${APP_USER}";
    GRANT UPDATE (display_name, description, status, token_hash, token_version, token_rotated_at, updated_at)
      ON TABLE agents TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'policy_rules') THEN
    REVOKE ALL ON TABLE policy_rules FROM PUBLIC;
    REVOKE ALL ON TABLE policy_rules FROM "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE policy_rules TO "${APP_USER}";
    GRANT UPDATE (action, risk_level, reason, rate_limit_max, rate_limit_window_seconds, enabled, priority, updated_by, updated_at)
      ON TABLE policy_rules TO "${APP_USER}";
  END IF;
END
\$\$;
SQL

unset APP_PASSWORD ESCAPED_PW
echo "Configured least-privilege PostgreSQL role '${APP_USER}' on database '${DB_NAME}'."
