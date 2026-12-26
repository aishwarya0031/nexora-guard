-- Aegis MCP Gateway - PostgreSQL Schema (Append-Only Audit Log + Approvals + Traces)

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

-- Enforce strict append-only semantics at the database engine level.
CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only: % operations are forbidden', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_no_update ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_update
  BEFORE UPDATE ON audit_logs
  FOR EACH ROW
  EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_logs_no_delete ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_delete
  BEFORE DELETE ON audit_logs
  FOR EACH ROW
  EXECUTE FUNCTION prevent_audit_log_mutation();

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
