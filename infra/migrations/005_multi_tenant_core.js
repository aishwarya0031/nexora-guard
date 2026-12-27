/**
 * Migration 005: Multi-Tenant SaaS Core with PostgreSQL Row-Level Security (RLS).
 *
 * - Creates tenants, workspaces, users, memberships, user_sessions,
 *   upstream_servers, upstream_tools, audit_chain_heads, audit_checkpoints.
 * - Seeds a deterministic 'default' tenant (00000000-0000-0000-0000-000000000001)
 *   and 'default' workspace (00000000-0000-0000-0000-000000000011).
 * - Adds tenant_id (NOT NULL DEFAULT default tenant) to agents, policy_rules,
 *   approvals, audit_logs, session_traces, and session_events without deleting
 *   or altering any existing v1.0.0/Phase 0 records or hash chains.
 * - Replaces single-column PKs on agents and session_traces with composite
 *   (tenant_id, *) PKs so tenants are completely isolated.
 * - Replaces global UNIQUE(seq) on audit_logs with UNIQUE(tenant_id, seq) and
 *   seeds audit_chain_heads from the existing default-tenant chain head.
 * - Enables and FORCES PostgreSQL Row-Level Security on all tenant-scoped tables.
 * - Exposes tightly scoped SECURITY DEFINER lookup functions so nexora_app can
 *   resolve an API key prefix or session hash before app.tenant_id is known
 *   without ever bypassing RLS for table scans.
 * - Reversible via exports.down() when no non-default colliding IDs exist.
 *
 * @param {import('node-pg-migrate').MigrationBuilder} pgm
 */

const DEFAULT_TENANT_ID = '00000000-0000-0000-0000-000000000001';
const DEFAULT_WORKSPACE_ID = '00000000-0000-0000-0000-000000000011';

export async function up(pgm) {
  pgm.sql(`
    -- 1. Core SaaS hierarchy & identity tables
    CREATE TABLE IF NOT EXISTS tenants (
      id         UUID PRIMARY KEY,
      slug       TEXT NOT NULL UNIQUE,
      name       TEXT NOT NULL,
      plan       TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'team', 'enterprise')),
      status     TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
      settings   JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      CONSTRAINT tenants_slug_format CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$')
    );

    INSERT INTO tenants (id, slug, name, plan, status)
    VALUES ('${DEFAULT_TENANT_ID}', 'default', 'Default Organization', 'free', 'active')
    ON CONFLICT (id) DO NOTHING;

    CREATE TABLE IF NOT EXISTS workspaces (
      id          UUID PRIMARY KEY,
      tenant_id   UUID NOT NULL REFERENCES tenants(id),
      slug        TEXT NOT NULL,
      name        TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (tenant_id, slug),
      CONSTRAINT workspaces_slug_format CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$')
    );

    INSERT INTO workspaces (id, tenant_id, slug, name, description)
    VALUES (
      '${DEFAULT_WORKSPACE_ID}',
      '${DEFAULT_TENANT_ID}',
      'default',
      'Default Workspace',
      'Default workspace holding pre-multi-tenant records'
    )
    ON CONFLICT (id) DO NOTHING;

    CREATE TABLE IF NOT EXISTS users (
      id            UUID PRIMARY KEY,
      email         TEXT NOT NULL UNIQUE,
      name          TEXT NOT NULL,
      password_hash TEXT,
      status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
      created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      CONSTRAINT users_email_lowercase CHECK (email = lower(email) AND position('@' in email) > 1)
    );

    CREATE TABLE IF NOT EXISTS memberships (
      tenant_id  UUID NOT NULL REFERENCES tenants(id),
      user_id    UUID NOT NULL REFERENCES users(id),
      role       TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'reviewer', 'viewer')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (tenant_id, user_id)
    );

    CREATE INDEX IF NOT EXISTS idx_memberships_user ON memberships (user_id);

    CREATE TABLE IF NOT EXISTS user_sessions (
      id              UUID PRIMARY KEY,
      user_id         UUID NOT NULL REFERENCES users(id),
      tenant_id       UUID NOT NULL REFERENCES tenants(id),
      token_hash      CHAR(64) NOT NULL UNIQUE,
      csrf_token_hash CHAR(64) NOT NULL,
      expires_at      TIMESTAMPTZ NOT NULL,
      revoked_at      TIMESTAMPTZ,
      created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions (user_id);
    CREATE INDEX IF NOT EXISTS idx_user_sessions_active ON user_sessions (expires_at) WHERE revoked_at IS NULL;

    -- 2. Tenant-aware MCP server & tool registries
    CREATE TABLE IF NOT EXISTS upstream_servers (
      tenant_id    UUID NOT NULL REFERENCES tenants(id),
      id           TEXT NOT NULL,
      workspace_id UUID REFERENCES workspaces(id),
      transport    TEXT NOT NULL CHECK (transport IN ('stdio', 'streamable_http')),
      command      TEXT,
      args         JSONB NOT NULL DEFAULT '[]'::jsonb,
      url          TEXT,
      config       JSONB NOT NULL DEFAULT '{}'::jsonb,
      status       TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'error')),
      created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (tenant_id, id),
      CONSTRAINT upstream_servers_id_format CHECK (id ~ '^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$')
    );

    CREATE TABLE IF NOT EXISTS upstream_tools (
      tenant_id     UUID NOT NULL REFERENCES tenants(id),
      server_id     TEXT NOT NULL,
      tool_name     TEXT NOT NULL,
      description   TEXT NOT NULL DEFAULT '',
      input_schema  JSONB NOT NULL DEFAULT '{}'::jsonb,
      schema_hash   CHAR(64) NOT NULL,
      status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'needs_review', 'disabled')),
      discovered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (tenant_id, server_id, tool_name),
      FOREIGN KEY (tenant_id, server_id) REFERENCES upstream_servers(tenant_id, id) ON DELETE CASCADE
    );

    -- 3. Per-tenant audit chain heads & signed checkpoint ledger
    CREATE TABLE IF NOT EXISTS audit_chain_heads (
      tenant_id  UUID PRIMARY KEY REFERENCES tenants(id),
      seq        BIGINT NOT NULL DEFAULT 0,
      head_hash  CHAR(64) NOT NULL DEFAULT repeat('0', 64),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS audit_checkpoints (
      id            UUID PRIMARY KEY,
      tenant_id     UUID NOT NULL REFERENCES tenants(id),
      seq           BIGINT NOT NULL,
      head_hash     CHAR(64) NOT NULL,
      signature     TEXT,
      signer_key_id TEXT,
      created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_audit_checkpoints_tenant_seq ON audit_checkpoints (tenant_id, seq DESC);

    DROP TRIGGER IF EXISTS trg_audit_checkpoints_no_update ON audit_checkpoints;
    CREATE TRIGGER trg_audit_checkpoints_no_update
      BEFORE UPDATE ON audit_checkpoints
      FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

    DROP TRIGGER IF EXISTS trg_audit_checkpoints_no_delete ON audit_checkpoints;
    CREATE TRIGGER trg_audit_checkpoints_no_delete
      BEFORE DELETE ON audit_checkpoints
      FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

    -- 4. Add tenant_id (+ optional workspace_id) to existing operational tables
    ALTER TABLE agents
      ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '${DEFAULT_TENANT_ID}' REFERENCES tenants(id),
      ADD COLUMN IF NOT EXISTS workspace_id UUID REFERENCES workspaces(id);

    ALTER TABLE policy_rules
      ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '${DEFAULT_TENANT_ID}' REFERENCES tenants(id),
      ADD COLUMN IF NOT EXISTS workspace_id UUID REFERENCES workspaces(id);

    ALTER TABLE approvals
      ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '${DEFAULT_TENANT_ID}' REFERENCES tenants(id),
      ADD COLUMN IF NOT EXISTS workspace_id UUID REFERENCES workspaces(id);

    ALTER TABLE audit_logs
      ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '${DEFAULT_TENANT_ID}' REFERENCES tenants(id),
      ADD COLUMN IF NOT EXISTS workspace_id UUID REFERENCES workspaces(id);

    ALTER TABLE session_traces
      ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '${DEFAULT_TENANT_ID}' REFERENCES tenants(id),
      ADD COLUMN IF NOT EXISTS workspace_id UUID REFERENCES workspaces(id);

    ALTER TABLE session_events
      ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT '${DEFAULT_TENANT_ID}' REFERENCES tenants(id);

    -- Ensure existing session_events match their parent session_traces.tenant_id
    UPDATE session_events se
    SET tenant_id = st.tenant_id
    FROM session_traces st
    WHERE se.session_id = st.session_id
      AND se.tenant_id IS DISTINCT FROM st.tenant_id;

    -- 5. Make agent_id, session_id, and audit seq unique PER TENANT (composite keys)
    DO $$
    DECLARE
      pk_cols text[];
    BEGIN
      -- agents PK -> (tenant_id, agent_id)
      SELECT array_agg(a.attname ORDER BY k.ord)
        INTO pk_cols
        FROM pg_constraint c
        JOIN unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord) ON TRUE
        JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
       WHERE c.conrelid = 'agents'::regclass AND c.contype = 'p';
      IF pk_cols IS DISTINCT FROM ARRAY['tenant_id', 'agent_id'] THEN
        ALTER TABLE agents DROP CONSTRAINT IF EXISTS agents_pkey;
        ALTER TABLE agents ADD CONSTRAINT agents_pkey PRIMARY KEY (tenant_id, agent_id);
      END IF;

      -- session_traces PK -> (tenant_id, session_id)
      SELECT array_agg(a.attname ORDER BY k.ord)
        INTO pk_cols
        FROM pg_constraint c
        JOIN unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord) ON TRUE
        JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
       WHERE c.conrelid = 'session_traces'::regclass AND c.contype = 'p';
      IF pk_cols IS DISTINCT FROM ARRAY['tenant_id', 'session_id'] THEN
        ALTER TABLE session_events DROP CONSTRAINT IF EXISTS session_events_session_id_fkey;
        ALTER TABLE session_traces DROP CONSTRAINT IF EXISTS session_traces_pkey;
        ALTER TABLE session_traces ADD CONSTRAINT session_traces_pkey PRIMARY KEY (tenant_id, session_id);
      END IF;

      -- session_events PK -> (tenant_id, session_id, idx)
      SELECT array_agg(a.attname ORDER BY k.ord)
        INTO pk_cols
        FROM pg_constraint c
        JOIN unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord) ON TRUE
        JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
       WHERE c.conrelid = 'session_events'::regclass AND c.contype = 'p';
      IF pk_cols IS DISTINCT FROM ARRAY['tenant_id', 'session_id', 'idx'] THEN
        ALTER TABLE session_events DROP CONSTRAINT IF EXISTS session_events_pkey;
        ALTER TABLE session_events ADD CONSTRAINT session_events_pkey PRIMARY KEY (tenant_id, session_id, idx);
      END IF;
    END
    $$;

    -- Replace global UNIQUE(seq) on audit_logs with UNIQUE(tenant_id, seq)
    ALTER TABLE audit_logs DROP CONSTRAINT IF EXISTS audit_logs_seq_key;
    CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_logs_tenant_seq ON audit_logs (tenant_id, seq);
    CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_session ON audit_logs (tenant_id, session_id, seq DESC);
    CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_decision ON audit_logs (tenant_id, decision, seq DESC);
    CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status ON approvals (tenant_id, status, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_policy_rules_tenant_priority ON policy_rules (tenant_id, enabled, priority ASC);
    CREATE INDEX IF NOT EXISTS idx_session_traces_tenant_recorded ON session_traces (tenant_id, recorded_at DESC);
    CREATE INDEX IF NOT EXISTS idx_session_traces_tenant_agent ON session_traces (tenant_id, agent_id, recorded_at DESC);
    CREATE INDEX IF NOT EXISTS idx_agents_tenant_status ON agents (tenant_id, status, updated_at DESC);

    -- Keep existing audit hash chain head seeded per tenant
    INSERT INTO audit_chain_heads (tenant_id, seq, head_hash)
    SELECT
      '${DEFAULT_TENANT_ID}',
      COALESCE(al.seq, 0),
      COALESCE(al.entry_hash, repeat('0', 64))
    FROM (SELECT 1) AS dummy
    LEFT JOIN LATERAL (
      SELECT seq, entry_hash
      FROM audit_logs
      WHERE tenant_id = '${DEFAULT_TENANT_ID}'
      ORDER BY seq DESC
      LIMIT 1
    ) al ON TRUE
    ON CONFLICT (tenant_id) DO NOTHING;

    -- Ensure append-only session_traces trigger also forbids tenant_id mutation
    CREATE OR REPLACE FUNCTION enforce_session_trace_integrity()
    RETURNS TRIGGER AS $$
    DECLARE
      old_len integer;
      new_len integer;
      i integer;
    BEGIN
      IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'session_traces is append-only: DELETE operations are forbidden';
      END IF;
      IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
         OR NEW.session_id IS DISTINCT FROM OLD.session_id
         OR NEW.agent_id IS DISTINCT FROM OLD.agent_id
         OR NEW.recorded_at IS DISTINCT FROM OLD.recorded_at
         OR NEW.label IS DISTINCT FROM OLD.label THEN
        RAISE EXCEPTION 'session_traces metadata is immutable';
      END IF;
      IF NEW.event_count > OLD.event_count AND NEW.events IS NOT DISTINCT FROM OLD.events THEN
        RETURN NEW;
      END IF;
      IF jsonb_typeof(OLD.events) IS DISTINCT FROM 'array' OR jsonb_typeof(NEW.events) IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION 'session_traces events must be a JSON array';
      END IF;
      old_len := jsonb_array_length(OLD.events);
      new_len := jsonb_array_length(NEW.events);
      IF new_len <= old_len THEN
        RAISE EXCEPTION 'session_traces is append-only: events cannot be truncated, replaced, or emptied';
      END IF;
      FOR i IN 0..(old_len - 1) LOOP
        IF (NEW.events -> i) IS DISTINCT FROM (OLD.events -> i) THEN
          RAISE EXCEPTION 'session_traces is append-only: existing event at index % cannot be modified', i;
        END IF;
      END LOOP;
      RETURN NEW;
    END;
    $$ LANGUAGE plpgsql;

    -- 6. SECURITY DEFINER bootstrap lookup helpers (never expose full tables)
    CREATE OR REPLACE FUNCTION lookup_agent_by_key_prefix(p_prefix TEXT)
    RETURNS TABLE (
      tenant_id UUID,
      agent_id TEXT,
      display_name TEXT,
      description TEXT,
      status TEXT,
      key_prefix TEXT,
      key_hash CHAR(64),
      token_hash CHAR(64),
      scopes TEXT[],
      expires_at TIMESTAMPTZ,
      revoked_at TIMESTAMPTZ,
      token_version INTEGER
    )
    SECURITY DEFINER
    SET search_path = public
    LANGUAGE sql STABLE AS $$
      SELECT
        a.tenant_id, a.agent_id, a.display_name, a.description, a.status,
        a.key_prefix, a.key_hash, a.token_hash, a.scopes, a.expires_at,
        a.revoked_at, a.token_version
      FROM agents a
      WHERE a.key_prefix = p_prefix
      LIMIT 1;
    $$;

    CREATE OR REPLACE FUNCTION lookup_agent_by_legacy_token_hash(p_hash TEXT)
    RETURNS TABLE (
      tenant_id UUID,
      agent_id TEXT,
      status TEXT,
      token_hash CHAR(64),
      scopes TEXT[],
      expires_at TIMESTAMPTZ,
      revoked_at TIMESTAMPTZ,
      token_version INTEGER
    )
    SECURITY DEFINER
    SET search_path = public
    LANGUAGE sql STABLE AS $$
      SELECT
        a.tenant_id, a.agent_id, a.status, a.token_hash,
        a.scopes, a.expires_at, a.revoked_at, a.token_version
      FROM agents a
      WHERE a.token_hash = p_hash
      LIMIT 1;
    $$;

    CREATE OR REPLACE FUNCTION has_any_registered_agents()
    RETURNS BOOLEAN
    SECURITY DEFINER
    SET search_path = public
    LANGUAGE sql STABLE AS $$
      SELECT EXISTS (SELECT 1 FROM agents LIMIT 1);
    $$;

    CREATE OR REPLACE FUNCTION is_agent_registered_in_tenant(p_tenant_id UUID, p_agent_id TEXT)
    RETURNS BOOLEAN
    SECURITY DEFINER
    SET search_path = public
    LANGUAGE sql STABLE AS $$
      SELECT EXISTS (
        SELECT 1 FROM agents WHERE tenant_id = p_tenant_id AND agent_id = p_agent_id
      );
    $$;

    -- 7. Enable & FORCE Row-Level Security on every tenant-scoped table
    DO $$
    DECLARE
      t text;
      tenant_tables text[] := ARRAY[
        'workspaces',
        'memberships',
        'agents',
        'policy_rules',
        'approvals',
        'audit_logs',
        'audit_chain_heads',
        'audit_checkpoints',
        'session_traces',
        'session_events',
        'upstream_servers',
        'upstream_tools'
      ];
    BEGIN
      FOREACH t IN ARRAY tenant_tables LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
        EXECUTE format(
          $pol$
            CREATE POLICY tenant_isolation ON %I
              USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
              WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          $pol$,
          t
        );
      END LOOP;
    END
    $$;

    -- 8. Least-privilege grants for nexora_app (if role already exists)
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexora_app') THEN
        REVOKE ALL ON TABLE
          tenants, workspaces, users, memberships, user_sessions,
          upstream_servers, upstream_tools, audit_chain_heads, audit_checkpoints
        FROM PUBLIC, nexora_app;

        GRANT SELECT, INSERT ON TABLE tenants TO nexora_app;
        GRANT UPDATE (name, plan, status, settings, updated_at) ON TABLE tenants TO nexora_app;

        GRANT SELECT, INSERT ON TABLE workspaces TO nexora_app;
        GRANT UPDATE (name, description, updated_at) ON TABLE workspaces TO nexora_app;

        GRANT SELECT, INSERT ON TABLE users TO nexora_app;
        GRANT UPDATE (name, password_hash, status, updated_at) ON TABLE users TO nexora_app;

        GRANT SELECT, INSERT, DELETE ON TABLE memberships TO nexora_app;
        GRANT UPDATE (role, updated_at) ON TABLE memberships TO nexora_app;

        GRANT SELECT, INSERT ON TABLE user_sessions TO nexora_app;
        GRANT UPDATE (tenant_id, revoked_at, last_seen_at) ON TABLE user_sessions TO nexora_app;

        GRANT SELECT, INSERT, DELETE ON TABLE upstream_servers TO nexora_app;
        GRANT UPDATE (workspace_id, transport, command, args, url, config, status, updated_at)
          ON TABLE upstream_servers TO nexora_app;

        GRANT SELECT, INSERT, DELETE ON TABLE upstream_tools TO nexora_app;
        GRANT UPDATE (description, input_schema, schema_hash, status, updated_at)
          ON TABLE upstream_tools TO nexora_app;

        GRANT SELECT, INSERT, UPDATE ON TABLE audit_chain_heads TO nexora_app;
        GRANT SELECT, INSERT ON TABLE audit_checkpoints TO nexora_app;

        GRANT UPDATE (workspace_id) ON TABLE agents, policy_rules, approvals, audit_logs, session_traces TO nexora_app;

        REVOKE ALL ON FUNCTION lookup_agent_by_key_prefix(TEXT) FROM PUBLIC;
        REVOKE ALL ON FUNCTION lookup_agent_by_legacy_token_hash(TEXT) FROM PUBLIC;
        REVOKE ALL ON FUNCTION has_any_registered_agents() FROM PUBLIC;
        REVOKE ALL ON FUNCTION is_agent_registered_in_tenant(UUID, TEXT) FROM PUBLIC;

        GRANT EXECUTE ON FUNCTION lookup_agent_by_key_prefix(TEXT) TO nexora_app;
        GRANT EXECUTE ON FUNCTION lookup_agent_by_legacy_token_hash(TEXT) TO nexora_app;
        GRANT EXECUTE ON FUNCTION has_any_registered_agents() TO nexora_app;
        GRANT EXECUTE ON FUNCTION is_agent_registered_in_tenant(UUID, TEXT) TO nexora_app;
      END IF;
    END
    $$;
  `);
}

export async function down(pgm) {
  pgm.sql(`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM agents GROUP BY agent_id HAVING COUNT(*) > 1) THEN
        RAISE EXCEPTION 'Cannot rollback migration 005: duplicate agent_id values exist across tenants';
      END IF;
      IF EXISTS (SELECT 1 FROM session_traces GROUP BY session_id HAVING COUNT(*) > 1) THEN
        RAISE EXCEPTION 'Cannot rollback migration 005: duplicate session_id values exist across tenants';
      END IF;
      IF EXISTS (SELECT 1 FROM audit_logs GROUP BY seq HAVING COUNT(*) > 1) THEN
        RAISE EXCEPTION 'Cannot rollback migration 005: duplicate audit_logs.seq values exist across tenants';
      END IF;
    END
    $$;

    DO $$
    DECLARE
      t text;
      tenant_tables text[] := ARRAY[
        'workspaces', 'memberships', 'agents', 'policy_rules', 'approvals',
        'audit_logs', 'audit_chain_heads', 'audit_checkpoints',
        'session_traces', 'session_events', 'upstream_servers', 'upstream_tools'
      ];
    BEGIN
      FOREACH t IN ARRAY tenant_tables LOOP
        IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = t) THEN
          EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
          EXECUTE format('ALTER TABLE %I NO FORCE ROW LEVEL SECURITY', t);
          EXECUTE format('ALTER TABLE %I DISABLE ROW LEVEL SECURITY', t);
        END IF;
      END LOOP;
    END
    $$;

    DROP FUNCTION IF EXISTS lookup_agent_by_key_prefix(TEXT);
    DROP FUNCTION IF EXISTS lookup_agent_by_legacy_token_hash(TEXT);
    DROP FUNCTION IF EXISTS has_any_registered_agents();
    DROP FUNCTION IF EXISTS is_agent_registered_in_tenant(UUID, TEXT);

    DROP INDEX IF EXISTS idx_audit_logs_tenant_seq;
    DROP INDEX IF EXISTS idx_audit_logs_tenant_session;
    DROP INDEX IF EXISTS idx_audit_logs_tenant_decision;
    DROP INDEX IF EXISTS idx_approvals_tenant_status;
    DROP INDEX IF EXISTS idx_policy_rules_tenant_priority;
    DROP INDEX IF EXISTS idx_session_traces_tenant_recorded;
    DROP INDEX IF EXISTS idx_session_traces_tenant_agent;
    DROP INDEX IF EXISTS idx_agents_tenant_status;

    ALTER TABLE audit_logs ADD CONSTRAINT audit_logs_seq_key UNIQUE (seq);

    ALTER TABLE session_events DROP CONSTRAINT IF EXISTS session_events_pkey;
    ALTER TABLE session_events ADD CONSTRAINT session_events_pkey PRIMARY KEY (session_id, idx);

    ALTER TABLE session_traces DROP CONSTRAINT IF EXISTS session_traces_pkey;
    ALTER TABLE session_traces ADD CONSTRAINT session_traces_pkey PRIMARY KEY (session_id);

    ALTER TABLE agents DROP CONSTRAINT IF EXISTS agents_pkey;
    ALTER TABLE agents ADD CONSTRAINT agents_pkey PRIMARY KEY (agent_id);

    ALTER TABLE session_events DROP COLUMN IF EXISTS tenant_id;
    ALTER TABLE session_traces DROP COLUMN IF EXISTS workspace_id, DROP COLUMN IF EXISTS tenant_id;
    ALTER TABLE audit_logs DROP COLUMN IF EXISTS workspace_id, DROP COLUMN IF EXISTS tenant_id;
    ALTER TABLE approvals DROP COLUMN IF EXISTS workspace_id, DROP COLUMN IF EXISTS tenant_id;
    ALTER TABLE policy_rules DROP COLUMN IF EXISTS workspace_id, DROP COLUMN IF EXISTS tenant_id;
    ALTER TABLE agents DROP COLUMN IF EXISTS workspace_id, DROP COLUMN IF EXISTS tenant_id;

    DROP TABLE IF EXISTS audit_checkpoints;
    DROP TABLE IF EXISTS audit_chain_heads;
    DROP TABLE IF EXISTS upstream_tools;
    DROP TABLE IF EXISTS upstream_servers;
    DROP TABLE IF EXISTS user_sessions;
    DROP TABLE IF EXISTS memberships;
    DROP TABLE IF EXISTS users;
    DROP TABLE IF EXISTS workspaces;
    DROP TABLE IF EXISTS tenants;
  `);
}
