#!/bin/sh
set -eu

# Provision/update the least-privilege PostgreSQL runtime role used by NEXORA GUARD.
# Safe to run both from /docker-entrypoint-initdb.d/ on fresh initialization and
# manually against an existing database without resetting pgdata.
#
# Required environment variables (supplied via Docker Compose / shell, never hardcoded):
#   POSTGRES_USER         - privileged DB owner / migration role (default: nexora)
#   POSTGRES_DB           - target database name (default: nexora)
#   POSTGRES_APP_PASSWORD - password for the restricted runtime role (URL-safe recommended)
# Optional:
#   POSTGRES_APP_USER     - restricted runtime role name (default: nexora_app)

APP_USER="${POSTGRES_APP_USER:-nexora_app}"
APP_PASSWORD="${POSTGRES_APP_PASSWORD:-}"
DB_NAME="${POSTGRES_DB:-nexora}"
OWNER_USER="${POSTGRES_USER:-nexora}"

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

REVOKE ALL ON DATABASE "${DB_NAME}" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON FUNCTIONS FROM PUBLIC;

REVOKE ALL ON SCHEMA public FROM "${APP_USER}";
REVOKE ALL ON DATABASE "${DB_NAME}" FROM "${APP_USER}";
GRANT CONNECT ON DATABASE "${DB_NAME}" TO "${APP_USER}";
GRANT USAGE ON SCHEMA public TO "${APP_USER}";

DO \$\$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'audit_logs') THEN
    REVOKE ALL ON TABLE audit_logs FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE audit_logs TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'approvals') THEN
    REVOKE ALL ON TABLE approvals FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE approvals TO "${APP_USER}";
    GRANT UPDATE (status, resolved_at, resolved_by, resolution_note) ON TABLE approvals TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'session_traces') THEN
    REVOKE ALL ON TABLE session_traces FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE session_traces TO "${APP_USER}";
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'session_traces' AND column_name = 'event_count') THEN
      GRANT UPDATE (events, event_count) ON TABLE session_traces TO "${APP_USER}";
    ELSE
      GRANT UPDATE (events) ON TABLE session_traces TO "${APP_USER}";
    END IF;
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'session_events') THEN
    REVOKE ALL ON TABLE session_events FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE session_events TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'agents') THEN
    REVOKE ALL ON TABLE agents FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE agents TO "${APP_USER}";
    GRANT UPDATE (display_name, description, status, token_hash, token_version, token_rotated_at, updated_at)
      ON TABLE agents TO "${APP_USER}";
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'agents' AND column_name = 'key_prefix') THEN
      GRANT UPDATE (key_prefix, key_hash, scopes, expires_at, last_used_at, revoked_at)
        ON TABLE agents TO "${APP_USER}";
    END IF;
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'policy_rules') THEN
    REVOKE ALL ON TABLE policy_rules FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE policy_rules TO "${APP_USER}";
    GRANT UPDATE (action, risk_level, reason, rate_limit_max, rate_limit_window_seconds, enabled, priority, updated_by, updated_at)
      ON TABLE policy_rules TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'audit_verification_state') THEN
    -- Legacy singleton kept read-only for one-release rollback compatibility (Migration 011).
    REVOKE ALL ON TABLE audit_verification_state FROM PUBLIC, "${APP_USER}";
    GRANT SELECT ON TABLE audit_verification_state TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'tenant_audit_verification_state') THEN
    REVOKE ALL ON TABLE tenant_audit_verification_state FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT, UPDATE ON TABLE tenant_audit_verification_state TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'policy_versions') THEN
    REVOKE ALL ON TABLE policy_versions FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT, UPDATE ON TABLE policy_versions TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'tenants') THEN
    REVOKE ALL ON TABLE tenants FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE tenants TO "${APP_USER}";
    GRANT UPDATE (name, plan, status, settings, updated_at) ON TABLE tenants TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'workspaces') THEN
    REVOKE ALL ON TABLE workspaces FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE workspaces TO "${APP_USER}";
    GRANT UPDATE (name, description, updated_at) ON TABLE workspaces TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'users') THEN
    REVOKE ALL ON TABLE users FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE users TO "${APP_USER}";
    GRANT UPDATE (name, password_hash, status, updated_at) ON TABLE users TO "${APP_USER}";
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'users' AND column_name = 'email_verified_at') THEN
      GRANT UPDATE (email_verified_at, failed_login_attempts, locked_until, password_changed_at) ON TABLE users TO "${APP_USER}";
    END IF;
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'account_tokens') THEN
    REVOKE ALL ON TABLE account_tokens FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE account_tokens TO "${APP_USER}";
    GRANT UPDATE (consumed_at) ON TABLE account_tokens TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'memberships') THEN
    REVOKE ALL ON TABLE memberships FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT, DELETE ON TABLE memberships TO "${APP_USER}";
    GRANT UPDATE (role, updated_at) ON TABLE memberships TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'user_sessions') THEN
    REVOKE ALL ON TABLE user_sessions FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE user_sessions TO "${APP_USER}";
    GRANT UPDATE (tenant_id, revoked_at, last_seen_at) ON TABLE user_sessions TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'upstream_servers') THEN
    REVOKE ALL ON TABLE upstream_servers FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT, DELETE ON TABLE upstream_servers TO "${APP_USER}";
    GRANT UPDATE (workspace_id, transport, command, args, url, config, status, updated_at) ON TABLE upstream_servers TO "${APP_USER}";
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'upstream_servers' AND column_name = 'credentials_encrypted') THEN
      GRANT UPDATE (credentials_encrypted, credentials_iv, credentials_tag, credentials_key_id) ON TABLE upstream_servers TO "${APP_USER}";
    END IF;
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'tool_pins') THEN
    REVOKE ALL ON TABLE tool_pins FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT, UPDATE ON TABLE tool_pins TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'webhook_endpoints') THEN
    REVOKE ALL ON TABLE webhook_endpoints FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT, DELETE ON TABLE webhook_endpoints TO "${APP_USER}";
    GRANT UPDATE (name, url, secret_encrypted, secret_iv, secret_tag, secret_key_id, events, enabled, updated_at) ON TABLE webhook_endpoints TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'webhook_deliveries') THEN
    REVOKE ALL ON TABLE webhook_deliveries FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT, UPDATE ON TABLE webhook_deliveries TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'upstream_tools') THEN
    REVOKE ALL ON TABLE upstream_tools FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT, DELETE ON TABLE upstream_tools TO "${APP_USER}";
    GRANT UPDATE (description, input_schema, schema_hash, status, updated_at) ON TABLE upstream_tools TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'audit_chain_heads') THEN
    REVOKE ALL ON TABLE audit_chain_heads FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT, UPDATE ON TABLE audit_chain_heads TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'audit_checkpoints') THEN
    REVOKE ALL ON TABLE audit_checkpoints FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE audit_checkpoints TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'tenant_usage_monthly') THEN
    REVOKE ALL ON TABLE tenant_usage_monthly FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT, UPDATE ON TABLE tenant_usage_monthly TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'tenant_billing') THEN
    REVOKE ALL ON TABLE tenant_billing FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT, UPDATE ON TABLE tenant_billing TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'stripe_webhook_events') THEN
    REVOKE ALL ON TABLE stripe_webhook_events FROM PUBLIC, "${APP_USER}";
    GRANT SELECT, INSERT ON TABLE stripe_webhook_events TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'lookup_agent_by_key_prefix') THEN
    REVOKE ALL ON FUNCTION lookup_agent_by_key_prefix(TEXT) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION lookup_agent_by_key_prefix(TEXT) TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'lookup_agent_by_legacy_token_hash') THEN
    REVOKE ALL ON FUNCTION lookup_agent_by_legacy_token_hash(TEXT) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION lookup_agent_by_legacy_token_hash(TEXT) TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'has_any_registered_agents') THEN
    REVOKE ALL ON FUNCTION has_any_registered_agents() FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION has_any_registered_agents() TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'list_tenants_for_user') THEN
    REVOKE ALL ON FUNCTION list_tenants_for_user(UUID) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION list_tenants_for_user(UUID) TO "${APP_USER}";
  END IF;
  IF EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'is_agent_registered_in_tenant') THEN
    REVOKE ALL ON FUNCTION is_agent_registered_in_tenant(UUID, TEXT) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION is_agent_registered_in_tenant(UUID, TEXT) TO "${APP_USER}";
  END IF;
END
\$\$;
SQL

unset APP_PASSWORD ESCAPED_PW
echo "Configured least-privilege PostgreSQL role '${APP_USER}' on database '${DB_NAME}'."
