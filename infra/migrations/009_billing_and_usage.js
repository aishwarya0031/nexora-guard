/**
 * Reversible Migration 009 — Monthly usage metering, billing metadata, and Stripe webhook idempotency.
 *
 * Security notes:
 * - Never stores payment card numbers, CVV, or bank details (Stripe Checkout handles PCI scope).
 * - `tenant_usage_monthly` and `tenant_billing` enforce FORCE ROW LEVEL SECURITY.
 * - `stripe_webhook_events` stores only `event_id`, `event_type`, and `processed_at` for replay-safe idempotency.
 */
export async function up(pgm) {
  pgm.sql(`
    CREATE TABLE IF NOT EXISTS tenant_usage_monthly (
      tenant_id     UUID NOT NULL REFERENCES tenants(id),
      period        CHAR(7) NOT NULL CHECK (period ~ '^\\d{4}-(0[1-9]|1[0-2])$'),
      tool_calls    BIGINT NOT NULL DEFAULT 0 CHECK (tool_calls >= 0),
      blocked_calls BIGINT NOT NULL DEFAULT 0 CHECK (blocked_calls >= 0),
      updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (tenant_id, period)
    );

    CREATE TABLE IF NOT EXISTS tenant_billing (
      tenant_id              UUID PRIMARY KEY REFERENCES tenants(id),
      stripe_customer_id     TEXT,
      stripe_subscription_id TEXT,
      plan                   TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'team', 'enterprise')),
      status                 TEXT NOT NULL DEFAULT 'inactive' CHECK (status IN ('inactive', 'active', 'past_due', 'canceled', 'trialing')),
      current_period_end     TIMESTAMPTZ,
      updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE UNIQUE INDEX IF NOT EXISTS idx_tenant_billing_stripe_customer
      ON tenant_billing (stripe_customer_id) WHERE stripe_customer_id IS NOT NULL;

    CREATE TABLE IF NOT EXISTS stripe_webhook_events (
      event_id     TEXT PRIMARY KEY,
      event_type   TEXT NOT NULL,
      processed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    DO $$
    DECLARE
      t text;
      tbls text[] := ARRAY['tenant_usage_monthly', 'tenant_billing'];
    BEGIN
      FOREACH t IN ARRAY tbls LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
        EXECUTE format(
          $pol$
            CREATE POLICY tenant_isolation ON %I
              USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
              WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          $pol$,
          t
        );
      END LOOP;
    END
    $$;

    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nexora_app') THEN
        REVOKE ALL ON TABLE tenant_usage_monthly, tenant_billing, stripe_webhook_events FROM PUBLIC, nexora_app;
        GRANT SELECT, INSERT, UPDATE ON TABLE tenant_usage_monthly TO nexora_app;
        GRANT SELECT, INSERT, UPDATE ON TABLE tenant_billing TO nexora_app;
        GRANT SELECT, INSERT ON TABLE stripe_webhook_events TO nexora_app;
      END IF;
    END
    $$;
  `);
}

export async function down(pgm) {
  pgm.sql(`
    DROP TABLE IF EXISTS stripe_webhook_events;
    DROP TABLE IF EXISTS tenant_billing;
    DROP TABLE IF EXISTS tenant_usage_monthly;
  `);
}
