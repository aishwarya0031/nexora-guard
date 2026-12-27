/**
 * Reversible Migration 008 — SECURITY DEFINER helper for listing a user's memberships under FORCE RLS.
 *
 * Security review notes:
 * - Owned by the privileged migration runner role (same role that owns `tenants` and `memberships`).
 * - `SET search_path = pg_catalog, public` prevents schema/operator shadowing attacks.
 * - Read-only (`STABLE`), parameterized strictly on `p_user_id UUID` — never scans other users' rows.
 * - `EXECUTE` revoked from `PUBLIC` and granted solely to the least-privilege `nexora_app` role.
 * - Does NOT relax `FORCE ROW LEVEL SECURITY` on `memberships` or any tenant table.
 */
export async function up(pgm) {
  pgm.sql(`
    CREATE OR REPLACE FUNCTION list_tenants_for_user(p_user_id UUID)
    RETURNS TABLE (
      id UUID,
      slug TEXT,
      name TEXT,
      plan TEXT,
      status TEXT,
      settings JSONB,
      created_at TIMESTAMPTZ,
      updated_at TIMESTAMPTZ,
      role TEXT
    )
    SECURITY DEFINER
    SET search_path = pg_catalog, public
    LANGUAGE sql STABLE AS $$
      SELECT
        t.id, t.slug, t.name, t.plan, t.status, t.settings, t.created_at, t.updated_at, m.role
      FROM public.tenants t
      JOIN public.memberships m ON m.tenant_id = t.id
      WHERE m.user_id = p_user_id
      ORDER BY t.created_at ASC;
    $$;

    REVOKE ALL ON FUNCTION list_tenants_for_user(UUID) FROM PUBLIC;
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexora_app') THEN
        GRANT EXECUTE ON FUNCTION list_tenants_for_user(UUID) TO nexora_app;
      END IF;
    END
    $$;
  `);
}

export async function down(pgm) {
  pgm.sql(`
    DROP FUNCTION IF EXISTS list_tenants_for_user(UUID);
  `);
}
