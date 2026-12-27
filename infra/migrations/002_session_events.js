/**
 * Migration 002: Normalized O(1) session_events table + event_count counter.
 * Backfills existing session_traces.events JSONB idempotently and updates the
 * session_traces integrity trigger so event_count can strictly increase without
 * mutating historical metadata or the legacy JSONB events column.
 * @param {import('node-pg-migrate').MigrationBuilder} pgm
 */
export async function up(pgm) {
  pgm.sql(`
    CREATE TABLE IF NOT EXISTS session_events (
      session_id TEXT NOT NULL,
      idx        INT NOT NULL,
      ts         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      agent_id   TEXT NOT NULL,
      payload    JSONB NOT NULL,
      PRIMARY KEY (session_id, idx)
    );

    CREATE INDEX IF NOT EXISTS idx_session_events_session_ts ON session_events (session_id, ts DESC);

    CREATE OR REPLACE FUNCTION prevent_session_event_mutation()
    RETURNS TRIGGER AS $$
    BEGIN
      RAISE EXCEPTION 'session_events is append-only: % operations are forbidden', TG_OP;
    END;
    $$ LANGUAGE plpgsql;

    DROP TRIGGER IF EXISTS trg_session_events_no_update ON session_events;
    CREATE TRIGGER trg_session_events_no_update
      BEFORE UPDATE ON session_events
      FOR EACH ROW EXECUTE FUNCTION prevent_session_event_mutation();

    DROP TRIGGER IF EXISTS trg_session_events_no_delete ON session_events;
    CREATE TRIGGER trg_session_events_no_delete
      BEFORE DELETE ON session_events
      FOR EACH ROW EXECUTE FUNCTION prevent_session_event_mutation();

    ALTER TABLE session_traces
      ADD COLUMN IF NOT EXISTS event_count INT NOT NULL DEFAULT 0;

    -- Backfill existing JSONB events into session_events idempotently.
    INSERT INTO session_events (session_id, idx, ts, agent_id, payload)
    SELECT
      st.session_id,
      COALESCE((elem.val->>'index')::int, (elem.ord - 1)::int) AS idx,
      CASE
        WHEN NULLIF(elem.val->>'timestamp', '') IS NOT NULL THEN (elem.val->>'timestamp')::timestamptz
        ELSE st.recorded_at
      END AS ts,
      st.agent_id,
      elem.val AS payload
    FROM session_traces st
    CROSS JOIN LATERAL jsonb_array_elements(st.events) WITH ORDINALITY AS elem(val, ord)
    ON CONFLICT (session_id, idx) DO NOTHING;

    -- Update session_traces trigger: keep metadata immutable, allow monotonic event_count increment
    -- (for O(1) session_events inserts) AND preserve legacy JSONB append-only checks.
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
      IF NEW.event_count < OLD.event_count THEN
        RAISE EXCEPTION 'session_traces is append-only: event_count cannot decrease';
      END IF;

      -- Fast path: O(1) counter bump without touching legacy JSONB column.
      IF NEW.events IS NOT DISTINCT FROM OLD.events THEN
        IF NEW.event_count > OLD.event_count THEN
          RETURN NEW;
        END IF;
        RAISE EXCEPTION 'session_traces is append-only: update must increment event_count or append events';
      END IF;

      -- Legacy JSONB append path remains strictly append-only.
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
      FOR EACH ROW EXECUTE FUNCTION enforce_session_trace_integrity();

    DROP TRIGGER IF EXISTS trg_session_traces_append_only ON session_traces;
    CREATE TRIGGER trg_session_traces_append_only
      BEFORE UPDATE ON session_traces
      FOR EACH ROW EXECUTE FUNCTION enforce_session_trace_integrity();

    -- Synchronize event_count with the actual number of session_events rows.
    UPDATE session_traces st
    SET event_count = sub.cnt
    FROM (
      SELECT session_id, COUNT(*)::int AS cnt
      FROM session_events
      GROUP BY session_id
    ) sub
    WHERE st.session_id = sub.session_id AND st.event_count < sub.cnt;

    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexora_app') THEN
        REVOKE ALL ON TABLE session_events FROM PUBLIC, nexora_app;
        GRANT SELECT, INSERT ON TABLE session_events TO nexora_app;
        GRANT UPDATE (event_count) ON TABLE session_traces TO nexora_app;
      END IF;
    END
    $$;
  `);
}

export async function down() {
  // Intentionally no-op: preserve session_events data.
}
