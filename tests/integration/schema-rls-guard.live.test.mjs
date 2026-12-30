import test from 'node:test';
import assert from 'node:assert/strict';
import pg from '../../apps/gateway/node_modules/pg/lib/index.js';

const ENABLED = process.env.LIVE_INFRA_TEST === '1';
const DB_URL = process.env.TEST_DATABASE_URL || '';

/**
 * Explicit allowlist of public tables with a `tenant_id` column that intentionally
 * omit FORCE ROW LEVEL SECURITY because they are queried during pre-auth flows
 * before `app.tenant_id` is known. See ARCHITECTURE.md for compensating controls.
 */
const RLS_ALLOWLIST = new Map([
  [
    'account_tokens',
    'Pre-auth email verification / password reset / invite token lookup; stores SHA-256 token hashes only with atomic single-use consume.',
  ],
  [
    'user_sessions',
    'Pre-auth HttpOnly cookie session resolution before app.tenant_id is known; stores SHA-256 session & CSRF token hashes only.',
  ],
]);

test('SCHEMA GUARD: every public table with tenant_id enforces FORCE RLS (except documented pre-auth allowlist)', { skip: !ENABLED }, async () => {
  assert.ok(DB_URL, 'TEST_DATABASE_URL is required when LIVE_INFRA_TEST=1');
  const pool = new pg.Pool({ connectionString: DB_URL, max: 4, application_name: 'nexora-schema-rls-guard' });
  try {
    const res = await pool.query(`
      SELECT DISTINCT
        c.relname AS table_name,
        c.relrowsecurity AS rls_enabled,
        c.relforcerowsecurity AS rls_forced
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      JOIN information_schema.columns col
        ON col.table_schema = n.nspname
       AND col.table_name = c.relname
       AND col.column_name = 'tenant_id'
      WHERE n.nspname = 'public'
        AND c.relkind = 'r'
      ORDER BY c.relname
    `);

    assert.ok(res.rows.length > 0, 'Expected at least one public table with a tenant_id column');

    const violations = [];
    for (const row of res.rows) {
      if (row.rls_enabled && row.rls_forced) continue;
      if (RLS_ALLOWLIST.has(row.table_name)) continue;
      violations.push({
        table: row.table_name,
        rlsEnabled: Boolean(row.rls_enabled),
        rlsForced: Boolean(row.rls_forced),
      });
    }

    assert.deepEqual(
      violations,
      [],
      `Tables with tenant_id missing ENABLE + FORCE ROW LEVEL SECURITY: ${JSON.stringify(violations)}`
    );

    // Ensure allowlist entries still exist and have not already migrated to FORCE RLS (no stale allowlist entries).
    const byName = new Map(res.rows.map((r) => [r.table_name, r]));
    for (const [tableName, rationale] of RLS_ALLOWLIST.entries()) {
      assert.ok(rationale && rationale.length > 10, `Allowlist entry '${tableName}' must explain why`);
      const found = byName.get(tableName);
      assert.ok(found, `Allowlisted table '${tableName}' no longer exists with a tenant_id column`);
      assert.equal(
        found.rls_enabled && found.rls_forced,
        false,
        `Allowlisted table '${tableName}' now enforces FORCE RLS; remove it from RLS_ALLOWLIST`
      );
    }

    // Legacy singleton audit_verification_state is retained read-only for one release (Migration 011).
    await assert.rejects(
      () =>
        pool.query(
          "INSERT INTO audit_verification_state (id, last_verified_seq, last_verified_head_hash) VALUES (1, 0, repeat('0', 64))"
        ),
      (err) => err?.code === '42501',
      'Expected nexora_app INSERT on legacy audit_verification_state to be rejected (42501)'
    );
    await assert.rejects(
      () => pool.query('UPDATE audit_verification_state SET last_verified_seq = 999 WHERE id = 1'),
      (err) => err?.code === '42501',
      'Expected nexora_app UPDATE on legacy audit_verification_state to be rejected (42501)'
    );
    const legacyRead = await pool.query('SELECT id, last_verified_seq FROM audit_verification_state WHERE id = 1');
    assert.ok(legacyRead.rows.length <= 1);
  } finally {
    await pool.end().catch(() => {});
  }
});
