/**
 * Migration 006: Phase 2 MCP-Native Product
 *
 * - Adds AES-256-GCM encrypted credential columns to upstream_servers.
 * - Creates tool_pins (rug-pull detection & admin pin approval) with FORCE RLS.
 * - Creates webhook_endpoints & webhook_deliveries (HMAC-signed approval webhooks
 *   with retry backoff and dead-letter status) with FORCE RLS.
 * - Fully reversible via exports.down().
 *
 * @param {import('node-pg-migrate').MigrationBuilder} pgm
 */
export async function up(pgm) {
  pgm.sql(`
    -- 1. Encrypted upstream credentials (AES-256-GCM envelope with tenant+server AAD)
    ALTER TABLE upstream_servers
      ADD COLUMN IF NOT EXISTS credentials_encrypted BYTEA,
      ADD COLUMN IF NOT EXISTS credentials_iv        BYTEA,
      ADD COLUMN IF NOT EXISTS credentials_tag       BYTEA,
      ADD COLUMN IF NOT EXISTS credentials_key_id    TEXT;

    -- 2. Tool description/schema pinning (MCP rug-pull defense)
    CREATE TABLE IF NOT EXISTS tool_pins (
      tenant_id            UUID NOT NULL REFERENCES tenants(id),
      server_id            TEXT NOT NULL,
      tool_name            TEXT NOT NULL,
      schema_hash          CHAR(64) NOT NULL,
      pending_schema_hash  CHAR(64),
      description          TEXT NOT NULL DEFAULT '',
      pending_description  TEXT,
      input_schema         JSONB NOT NULL DEFAULT '{}'::jsonb,
      pending_input_schema JSONB,
      status               TEXT NOT NULL DEFAULT 'pinned' CHECK (status IN ('pinned', 'needs_review', 'blocked')),
      approved_by          TEXT,
      approved_at          TIMESTAMPTZ,
      created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (tenant_id, server_id, tool_name)
    );

    CREATE INDEX IF NOT EXISTS idx_tool_pins_tenant_status ON tool_pins (tenant_id, status, updated_at DESC);

    -- 3. Approval notification webhooks & delivery/dead-letter ledger
    CREATE TABLE IF NOT EXISTS webhook_endpoints (
      id               UUID PRIMARY KEY,
      tenant_id        UUID NOT NULL REFERENCES tenants(id),
      name             TEXT NOT NULL,
      url              TEXT NOT NULL,
      secret_encrypted BYTEA NOT NULL,
      secret_iv        BYTEA NOT NULL,
      secret_tag       BYTEA NOT NULL,
      secret_key_id    TEXT NOT NULL DEFAULT 'v1',
      events           TEXT[] NOT NULL DEFAULT ARRAY['approval.pending']::TEXT[],
      enabled          BOOLEAN NOT NULL DEFAULT TRUE,
      created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_webhook_endpoints_tenant ON webhook_endpoints (tenant_id, enabled);

    CREATE TABLE IF NOT EXISTS webhook_deliveries (
      id               UUID PRIMARY KEY,
      tenant_id        UUID NOT NULL REFERENCES tenants(id),
      endpoint_id      UUID NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
      event_type       TEXT NOT NULL,
      payload          JSONB NOT NULL,
      status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'retrying', 'delivered', 'dead_letter')),
      attempts         INTEGER NOT NULL DEFAULT 0,
      max_attempts     INTEGER NOT NULL DEFAULT 5,
      last_status_code INTEGER,
      last_error       TEXT,
      next_retry_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      delivered_at     TIMESTAMPTZ,
      created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due
      ON webhook_deliveries (tenant_id, status, next_retry_at)
      WHERE status IN ('pending', 'retrying');

    -- 4. FORCE Row-Level Security on new tenant tables
    DO $$
    DECLARE
      t text;
      tbls text[] := ARRAY['tool_pins', 'webhook_endpoints', 'webhook_deliveries'];
    BEGIN
      FOREACH t IN ARRAY tbls LOOP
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

    -- 5. Least-privilege grants for nexora_app
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexora_app') THEN
        GRANT UPDATE (credentials_encrypted, credentials_iv, credentials_tag, credentials_key_id)
          ON TABLE upstream_servers TO nexora_app;

        REVOKE ALL ON TABLE tool_pins, webhook_endpoints, webhook_deliveries FROM PUBLIC, nexora_app;
        GRANT SELECT, INSERT, UPDATE ON TABLE tool_pins TO nexora_app;
        GRANT SELECT, INSERT, DELETE ON TABLE webhook_endpoints TO nexora_app;
        GRANT UPDATE (name, url, secret_encrypted, secret_iv, secret_tag, secret_key_id, events, enabled, updated_at)
          ON TABLE webhook_endpoints TO nexora_app;
        GRANT SELECT, INSERT, UPDATE ON TABLE webhook_deliveries TO nexora_app;
      END IF;
    END
    $$;
  `);
}

export async function down(pgm) {
  pgm.sql(`
    DROP TABLE IF EXISTS webhook_deliveries;
    DROP TABLE IF EXISTS webhook_endpoints;
    DROP TABLE IF EXISTS tool_pins;
    ALTER TABLE upstream_servers
      DROP COLUMN IF EXISTS credentials_key_id,
      DROP COLUMN IF EXISTS credentials_tag,
      DROP COLUMN IF EXISTS credentials_iv,
      DROP COLUMN IF EXISTS credentials_encrypted;
  `);
}
