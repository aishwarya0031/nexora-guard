/**
 * Migration 001: Baseline NEXORA GUARD schema (idempotent).
 * Preserves existing v1.0.0 tables, indexes, and append-only triggers untouched.
 * @param {import('node-pg-migrate').MigrationBuilder} pgm
 */
export async function up(pgm) {
  pgm.sql(`
    CREATE TABLE IF NOT EXISTS audit_logs (
      id              TEXT PRIMARY KEY,
      seq             BIGINT NOT NULL UNIQUE,
      timestamp       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      session_id      TEXT NOT NULL,
      agent_id        TEXT NOT NULL,
      server_id       TEXT NOT NULL,
      tool_name       TEXT NOT NULL,
      args_hash       CHAR(64) NOT NULL,
      args_redacted   JSONB NOT NULL DEFAULT '{}'::jsonb,
      decision        TEXT NOT NULL,
      risk_level      TEXT NOT NULL,
      reason          TEXT NOT NULL,
      latency_ms      DOUBLE PRECISION NOT NULL,
      approval_id     TEXT,
      guardrail_flags JSONB NOT NULL DEFAULT '[]'::jsonb,
      redactions      JSONB NOT NULL DEFAULT '{}'::jsonb,
      result_summary  TEXT,
      metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
      prev_hash       CHAR(64) NOT NULL,
      entry_hash      CHAR(64) NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_audit_logs_session ON audit_logs (session_id, seq DESC);
    CREATE INDEX IF NOT EXISTS idx_audit_logs_decision ON audit_logs (decision, seq DESC);
    CREATE INDEX IF NOT EXISTS idx_audit_logs_agent ON audit_logs (agent_id, timestamp DESC);

    CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
    RETURNS TRIGGER AS $$
    BEGIN
      RAISE EXCEPTION 'audit_logs is append-only: % operations are forbidden', TG_OP;
    END;
    $$ LANGUAGE plpgsql;

    DROP TRIGGER IF EXISTS trg_audit_logs_no_update ON audit_logs;
    CREATE TRIGGER trg_audit_logs_no_update
      BEFORE UPDATE ON audit_logs
      FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

    DROP TRIGGER IF EXISTS trg_audit_logs_no_delete ON audit_logs;
    CREATE TRIGGER trg_audit_logs_no_delete
      BEFORE DELETE ON audit_logs
      FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

    CREATE TABLE IF NOT EXISTS approvals (
      id              TEXT PRIMARY KEY,
      status          TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'consumed')),
      created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at      TIMESTAMPTZ NOT NULL,
      resolved_at     TIMESTAMPTZ,
      resolved_by     TEXT,
      resolution_note TEXT,
      session_id      TEXT NOT NULL,
      agent_id        TEXT NOT NULL,
      server_id       TEXT NOT NULL,
      tool_name       TEXT NOT NULL,
      args_hash       CHAR(64) NOT NULL,
      args_redacted   JSONB NOT NULL DEFAULT '{}'::jsonb,
      risk_level      TEXT NOT NULL,
      reason          TEXT NOT NULL,
      guardrail_flags JSONB NOT NULL DEFAULT '[]'::jsonb
    );

    CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals (status, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_approvals_pending_expires ON approvals (expires_at) WHERE status = 'pending';

    CREATE TABLE IF NOT EXISTS session_traces (
      session_id      TEXT PRIMARY KEY,
      agent_id        TEXT NOT NULL,
      recorded_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      label           TEXT,
      events          JSONB NOT NULL DEFAULT '[]'::jsonb
    );

    CREATE INDEX IF NOT EXISTS idx_session_traces_agent_recorded ON session_traces (agent_id, recorded_at DESC);
    CREATE INDEX IF NOT EXISTS idx_session_traces_recorded_at ON session_traces (recorded_at DESC);

    CREATE TABLE IF NOT EXISTS agents (
      agent_id          TEXT PRIMARY KEY,
      display_name      TEXT NOT NULL,
      description       TEXT NOT NULL DEFAULT '',
      status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
      token_hash        CHAR(64),
      token_version     INTEGER NOT NULL DEFAULT 1,
      token_rotated_at  TIMESTAMPTZ,
      created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      CONSTRAINT agents_id_format CHECK (agent_id ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$'),
      CONSTRAINT agents_token_hash_hex CHECK (token_hash IS NULL OR token_hash ~ '^[a-f0-9]{64}$')
    );

    CREATE INDEX IF NOT EXISTS idx_agents_status ON agents (status, updated_at DESC);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_token_hash_unique
      ON agents (token_hash) WHERE token_hash IS NOT NULL;

    CREATE TABLE IF NOT EXISTS policy_rules (
      id                           TEXT PRIMARY KEY,
      agent_id                     TEXT,
      server_pattern               TEXT NOT NULL,
      tool_pattern                 TEXT NOT NULL,
      action                       TEXT NOT NULL CHECK (action IN ('allow', 'require_approval', 'deny')),
      risk_level                   TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
      reason                       TEXT NOT NULL DEFAULT '',
      rate_limit_max               INTEGER CHECK (rate_limit_max IS NULL OR (rate_limit_max >= 1 AND rate_limit_max <= 100000)),
      rate_limit_window_seconds    INTEGER CHECK (rate_limit_window_seconds IS NULL OR (rate_limit_window_seconds >= 1 AND rate_limit_window_seconds <= 86400)),
      redact_output                BOOLEAN NOT NULL DEFAULT TRUE,
      scan_output_for_injection    BOOLEAN NOT NULL DEFAULT TRUE,
      quarantine_on_high_injection BOOLEAN NOT NULL DEFAULT TRUE,
      enabled                      BOOLEAN NOT NULL DEFAULT TRUE,
      priority                     INTEGER NOT NULL DEFAULT 100,
      created_by                   TEXT NOT NULL,
      updated_by                   TEXT NOT NULL,
      created_at                   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at                   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      CONSTRAINT policy_rules_agent_format CHECK (
        agent_id IS NULL OR agent_id ~ '^[a-zA-Z0-9][a-zA-Z0-9._*-]{0,63}$'
      )
    );

    CREATE INDEX IF NOT EXISTS idx_policy_rules_agent ON policy_rules (agent_id, enabled, priority, created_at);
    CREATE INDEX IF NOT EXISTS idx_policy_rules_scope ON policy_rules (server_pattern, tool_pattern, enabled);
  `);
}

export async function down() {
  // Intentionally no-op: append-only audit and security tables must never be dropped automatically.
}
