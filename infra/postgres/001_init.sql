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

CREATE INDEX IF NOT EXISTS idx_session_traces_agent_recorded ON session_traces (agent_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_session_traces_recorded_at ON session_traces (recorded_at DESC);

-- Enforce strict append-only integrity on session_traces at the database engine level:
-- - DELETE is forbidden.
-- - session_id, agent_id, recorded_at, and label are immutable.
-- - UPDATE may only append new elements to the end of the events JSONB array;
--   existing events cannot be modified, reordered, truncated, or replaced.
CREATE OR REPLACE FUNCTION enforce_session_trace_integrity()
RETURNS TRIGGER AS $$
DECLARE
  old_len INT;
  new_len INT;
  i INT;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'session_traces is append-only: DELETE operations are forbidden';
  END IF;

  IF NEW.session_id IS DISTINCT FROM OLD.session_id THEN
    RAISE EXCEPTION 'session_traces is append-only: session_id cannot be modified';
  END IF;
  IF NEW.agent_id IS DISTINCT FROM OLD.agent_id THEN
    RAISE EXCEPTION 'session_traces is append-only: agent_id cannot be modified';
  END IF;
  IF NEW.recorded_at IS DISTINCT FROM OLD.recorded_at THEN
    RAISE EXCEPTION 'session_traces is append-only: recorded_at cannot be modified';
  END IF;
  IF NEW.label IS DISTINCT FROM OLD.label THEN
    RAISE EXCEPTION 'session_traces is append-only: label cannot be modified';
  END IF;

  IF jsonb_typeof(OLD.events) IS DISTINCT FROM 'array' OR jsonb_typeof(NEW.events) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'session_traces events must be a JSON array';
  END IF;

  old_len := jsonb_array_length(OLD.events);
  new_len := jsonb_array_length(NEW.events);

  IF new_len <= old_len THEN
    RAISE EXCEPTION 'session_traces is append-only: events cannot be truncated, replaced, or emptied';
  END IF;

  FOR i IN 0..(old_len - 1) LOOP
    IF (NEW.events -> i) IS DISTINCT FROM (OLD.events -> i) THEN
      RAISE EXCEPTION 'session_traces is append-only: existing event at index % cannot be modified', i;
    END IF;
  END LOOP;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_session_traces_no_delete ON session_traces;
CREATE TRIGGER trg_session_traces_no_delete
  BEFORE DELETE ON session_traces
  FOR EACH ROW
  EXECUTE FUNCTION enforce_session_trace_integrity();

DROP TRIGGER IF EXISTS trg_session_traces_append_only ON session_traces;
CREATE TRIGGER trg_session_traces_append_only
  BEFORE UPDATE ON session_traces
  FOR EACH ROW
  EXECUTE FUNCTION enforce_session_trace_integrity();

-- Least-privilege runtime role provisioning is handled by infra/postgres/002_app_role.sh
-- (mounted into /docker-entrypoint-initdb.d/002_app_role.sh in docker-compose.yml).
-- The gateway connects as `nexora_app` (SELECT/INSERT on audit_logs; SELECT/INSERT and
-- column-scoped UPDATE on approvals and session_traces; no DELETE, TRUNCATE, CREATE, or DDL).
-- Schema migrations remain restricted to the privileged owner role (`aegis`).
