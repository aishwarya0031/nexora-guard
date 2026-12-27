/**
 * Reversible Migration 007 — Account flows, lockout, and single-use hashed tokens.
 * - Adds `email_verified_at`, `failed_login_attempts`, `locked_until`, `password_changed_at` to `users`.
 * - Creates `account_tokens` storing SHA-256 hashes ONLY (never plaintext tokens).
 * - Grants minimal privileges to `nexora_app`.
 */
export async function up(pgm) {
  pgm.sql(`
    ALTER TABLE users
      ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ,
      ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER NOT NULL DEFAULT 0,
      ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ,
      ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMPTZ;

    CREATE TABLE IF NOT EXISTS account_tokens (
      id          UUID PRIMARY KEY,
      purpose     TEXT NOT NULL CHECK (purpose IN ('email_verify', 'password_reset', 'member_invite')),
      user_id     UUID REFERENCES users(id) ON DELETE CASCADE,
      tenant_id   UUID REFERENCES tenants(id) ON DELETE CASCADE,
      email       TEXT NOT NULL,
      role        TEXT CHECK (role IS NULL OR role IN ('owner', 'admin', 'reviewer', 'viewer')),
      invited_by  TEXT,
      token_hash  CHAR(64) NOT NULL UNIQUE,
      expires_at  TIMESTAMPTZ NOT NULL,
      consumed_at TIMESTAMPTZ,
      created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      CONSTRAINT account_tokens_hash_hex CHECK (token_hash ~ '^[a-f0-9]{64}$')
    );

    CREATE INDEX IF NOT EXISTS idx_account_tokens_email_purpose
      ON account_tokens (LOWER(email), purpose, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_account_tokens_expiry
      ON account_tokens (expires_at) WHERE consumed_at IS NULL;

    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexora_app') THEN
        GRANT UPDATE (email_verified_at, failed_login_attempts, locked_until, password_changed_at)
          ON TABLE users TO nexora_app;
        REVOKE ALL ON TABLE account_tokens FROM PUBLIC, nexora_app;
        GRANT SELECT, INSERT ON TABLE account_tokens TO nexora_app;
        GRANT UPDATE (consumed_at) ON TABLE account_tokens TO nexora_app;
      END IF;
    END
    $$;
  `);
}

export async function down(pgm) {
  pgm.sql(`
    DROP TABLE IF EXISTS account_tokens;
    ALTER TABLE users
      DROP COLUMN IF EXISTS password_changed_at,
      DROP COLUMN IF EXISTS locked_until,
      DROP COLUMN IF EXISTS failed_login_attempts,
      DROP COLUMN IF EXISTS email_verified_at;
  `);
}
