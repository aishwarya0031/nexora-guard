/**
 * Migration 003: Indexed prefix + peppered HMAC-SHA256 API keys on agents.
 * Keeps legacy `token_hash` for backward compatibility with v1.0.0 keys.
 * @param {import('node-pg-migrate').MigrationBuilder} pgm
 */
export async function up(pgm) {
  pgm.sql(`
    ALTER TABLE agents
      ADD COLUMN IF NOT EXISTS key_prefix   TEXT,
      ADD COLUMN IF NOT EXISTS key_hash     CHAR(64),
      ADD COLUMN IF NOT EXISTS scopes       TEXT[] NOT NULL DEFAULT ARRAY['mcp:call']::TEXT[],
      ADD COLUMN IF NOT EXISTS expires_at   TIMESTAMPTZ,
      ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ,
      ADD COLUMN IF NOT EXISTS revoked_at   TIMESTAMPTZ;

    CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_key_prefix_unique
      ON agents (key_prefix)
      WHERE key_prefix IS NOT NULL;

    CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_key_hash_unique
      ON agents (key_hash)
      WHERE key_hash IS NOT NULL;

    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexora_app') THEN
        GRANT UPDATE (key_prefix, key_hash, scopes, expires_at, last_used_at, revoked_at)
          ON TABLE agents TO nexora_app;
      END IF;
    END
    $$;
  `);
}

export async function down() {
  // Intentionally no-op: preserve credential columns.
}
