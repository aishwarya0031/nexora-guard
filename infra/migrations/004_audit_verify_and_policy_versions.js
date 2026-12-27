/**
 * Migration 004: audit_verification_state and policy_versions for streaming
 * audit verification and multi-replica policy synchronization.
 * @param {import('node-pg-migrate').MigrationBuilder} pgm
 */
export async function up(pgm) {
  pgm.sql(`
    CREATE TABLE IF NOT EXISTS audit_verification_state (
      id                      INT PRIMARY KEY CHECK (id = 1),
      last_verified_seq       BIGINT NOT NULL DEFAULT 0,
      last_verified_head_hash CHAR(64) NOT NULL DEFAULT repeat('0', 64),
      last_verified_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    INSERT INTO audit_verification_state (id, last_verified_seq, last_verified_head_hash)
    VALUES (1, 0, repeat('0', 64))
    ON CONFLICT (id) DO NOTHING;

    CREATE TABLE IF NOT EXISTS policy_versions (
      id         INT PRIMARY KEY CHECK (id = 1),
      version    BIGINT NOT NULL DEFAULT 1,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_by TEXT NOT NULL DEFAULT 'system'
    );

    INSERT INTO policy_versions (id, version, updated_by)
    VALUES (1, 1, 'system')
    ON CONFLICT (id) DO NOTHING;

    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexora_app') THEN
        REVOKE ALL ON TABLE audit_verification_state, policy_versions FROM PUBLIC, nexora_app;
        GRANT SELECT, INSERT, UPDATE ON TABLE audit_verification_state TO nexora_app;
        GRANT SELECT, INSERT, UPDATE ON TABLE policy_versions TO nexora_app;
      END IF;
    END
    $$;
  `);
}

export async function down() {
  // Intentionally no-op.
}
