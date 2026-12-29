/**
 * Reversible Migration 010 — Per-tenant audit verification state with FORCE RLS.
 *
 * Root cause fixed:
 * - Migration 004 created `audit_verification_state` as a singleton (`id = 1`) before
 *   multi-tenancy was introduced in Migration 005. Calling `verifyAuditChainStreaming()`
 *   for any tenant overwrote the global row with that tenant's sequence and head hash.
 *
 * Security & rollback notes:
 * - `tenant_audit_verification_state` is scoped by `tenant_id` and enforces
 *   `ENABLE + FORCE ROW LEVEL SECURITY` using `app.tenant_id`.
 * - Least-privilege role `nexora_app` receives only `SELECT, INSERT, UPDATE`
 *   (no `DELETE`, no `TRUNCATE`).
 * - Legacy singleton `audit_verification_state` is preserved untouched for rollback
 *   compatibility. Backfill copies `id = 1` into the default tenant only when the
 *   stored sequence is 0 or matches an existing default-tenant `audit_logs` row.
 *
 * @param {import('node-pg-migrate').MigrationBuilder} pgm
 */
export async function up(pgm) {
  pgm.sql(`
    CREATE TABLE IF NOT EXISTS tenant_audit_verification_state (
      tenant_id               UUID PRIMARY KEY REFERENCES tenants(id),
      last_verified_seq       BIGINT NOT NULL DEFAULT 0 CHECK (last_verified_seq >= 0),
      last_verified_head_hash CHAR(64) NOT NULL DEFAULT repeat('0', 64),
      last_verified_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'audit_verification_state')
         AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001'::uuid) THEN
        INSERT INTO tenant_audit_verification_state (tenant_id, last_verified_seq, last_verified_head_hash, last_verified_at)
        SELECT '00000000-0000-0000-0000-000000000001'::uuid, avs.last_verified_seq, avs.last_verified_head_hash, avs.last_verified_at
        FROM audit_verification_state avs
        WHERE avs.id = 1
          AND (
            avs.last_verified_seq = 0
            OR EXISTS (
              SELECT 1
              FROM audit_logs al
              WHERE al.tenant_id = '00000000-0000-0000-0000-000000000001'::uuid
                AND al.seq = avs.last_verified_seq
                AND al.entry_hash = avs.last_verified_head_hash
            )
          )
        ON CONFLICT (tenant_id) DO NOTHING;
      END IF;
    END
    $$;

    ALTER TABLE tenant_audit_verification_state ENABLE ROW LEVEL SECURITY;
    ALTER TABLE tenant_audit_verification_state FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS tenant_isolation ON tenant_audit_verification_state;
    CREATE POLICY tenant_isolation ON tenant_audit_verification_state
      USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
      WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexora_app') THEN
        REVOKE ALL ON TABLE tenant_audit_verification_state FROM PUBLIC, nexora_app;
        GRANT SELECT, INSERT, UPDATE ON TABLE tenant_audit_verification_state TO nexora_app;
      END IF;
    END
    $$;
  `);
}

export async function down(pgm) {
  pgm.sql(`
    DROP TABLE IF EXISTS tenant_audit_verification_state;
  `);
}
