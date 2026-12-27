-- NEXORA GUARD — Additive Schema: Persistent Agent Registry & Dynamic Policy Rules
-- Safe to run on both fresh databases and existing live databases without resetting pgdata.
-- Must be executed by the privileged owner/migration role (`nexora`).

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
  ON agents (token_hash)
  WHERE token_hash IS NOT NULL;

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

-- Apply least-privilege grants immediately if `nexora_app` already exists (idempotent).
-- No DELETE or TRUNCATE privileges are granted; revocation uses status/enabled updates.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexora_app') THEN
    REVOKE ALL ON TABLE agents, policy_rules FROM PUBLIC;
    REVOKE ALL ON TABLE agents, policy_rules FROM nexora_app;

    GRANT SELECT, INSERT ON TABLE agents TO nexora_app;
    GRANT UPDATE (display_name, description, status, token_hash, token_version, token_rotated_at, updated_at)
      ON TABLE agents TO nexora_app;

    GRANT SELECT, INSERT ON TABLE policy_rules TO nexora_app;
    GRANT UPDATE (action, risk_level, reason, rate_limit_max, rate_limit_window_seconds, enabled, priority, updated_by, updated_at)
      ON TABLE policy_rules TO nexora_app;
  END IF;
END
$$;
