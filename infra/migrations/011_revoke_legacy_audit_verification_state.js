/**
 * Reversible Migration 011 — Revoke write privileges on legacy singleton `audit_verification_state`.
 *
 * Rationale:
 * - Migration 010 replaced the global singleton `audit_verification_state` (`id = 1`) with
 *   per-tenant `tenant_audit_verification_state` protected by FORCE ROW LEVEL SECURITY.
 * - The legacy table is retained for one release for rollback compatibility, but `nexora_app`
 *   no longer needs `INSERT` or `UPDATE` privileges on it.
 *
 * @param {import('node-pg-migrate').MigrationBuilder} pgm
 */
export async function up(pgm) {
  pgm.sql(`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexora_app')
         AND EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'audit_verification_state') THEN
        REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE audit_verification_state FROM nexora_app;
      END IF;
    END
    $$;
  `);
}

export async function down(pgm) {
  pgm.sql(`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexora_app')
         AND EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'audit_verification_state') THEN
        GRANT SELECT, INSERT, UPDATE ON TABLE audit_verification_state TO nexora_app;
      END IF;
    END
    $$;
  `);
}
