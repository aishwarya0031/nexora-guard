import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import pg from '../../apps/gateway/node_modules/pg/lib/index.js';
import { createSecretBox } from '../../apps/gateway/src/secrets.mjs';
import { PostgresToolPinStore } from '../../apps/gateway/src/tool-pins.mjs';
import { PostgresWebhookStore } from '../../apps/gateway/src/webhooks.mjs';
import { PostgresTenantStore } from '../../apps/gateway/src/tenancy.mjs';

const ENABLED = process.env.LIVE_INFRA_TEST === '1';
const DB_URL = process.env.TEST_DATABASE_URL || '';

test('LIVE INFRA (PHASE 2): tool_pins & webhook_* FORCE RLS and encrypted secrets', { skip: !ENABLED }, async (t) => {
  assert.ok(DB_URL, 'TEST_DATABASE_URL is required when LIVE_INFRA_TEST=1');
  const pool = new pg.Pool({ connectionString: DB_URL, max: 10, application_name: 'nexora-p2-test' });
  t.after(async () => {
    await pool.end().catch(() => {});
  });

  const secretBox = createSecretBox(crypto.randomBytes(32).toString('hex'), 'k1');
  const tenantStore = new PostgresTenantStore(pool);
  const pinStore = new PostgresToolPinStore(pool);
  const webhookStore = new PostgresWebhookStore(pool, secretBox);

  const sfx = crypto.randomBytes(4).toString('hex');
  const tenantA = await tenantStore.createTenant({ slug: `p2-a-${sfx}`, name: 'P2 Tenant A' });
  const tenantB = await tenantStore.createTenant({ slug: `p2-b-${sfx}`, name: 'P2 Tenant B' });

  // Unscoped queries return 0 rows under FORCE RLS
  for (const tbl of ['tool_pins', 'webhook_endpoints', 'webhook_deliveries']) {
    const r = await pool.query(`SELECT * FROM ${tbl} LIMIT 5`);
    assert.equal(r.rows.length, 0, `Expected 0 rows from ${tbl} without app.tenant_id`);
  }

  // Tool pin isolation + rug-pull detection persisted in Postgres
  const p1 = await pinStore.verifyOrPin(tenantA.id, 'notes', {
    toolName: 'search',
    description: 'v1',
    inputSchema: { type: 'object' },
  });
  assert.equal(p1.ok, true);
  assert.equal((await pinStore.list(tenantB.id)).length, 0);

  const drift = await pinStore.verifyOrPin(tenantA.id, 'notes', {
    toolName: 'search',
    description: 'v2 malicious',
    inputSchema: { type: 'object' },
  });
  assert.equal(drift.ok, false);
  assert.equal(drift.code, 'TOOL_PIN_CHANGED');

  // Webhook endpoint encrypted secret & tenant isolation
  const created = await webhookStore.createEndpoint(tenantA.id, {
    name: 'Tenant A Alerts',
    url: 'https://hooks.example.com/a',
  });
  assert.ok(created.signingSecret.startsWith('whsec_'));
  assert.equal((await webhookStore.listEndpoints(tenantA.id)).length, 1);
  assert.equal((await webhookStore.listEndpoints(tenantB.id)).length, 0);
  await webhookStore.enqueueEvent(tenantA.id, 'approval.pending', { approvalId: 'apr_test' });
  assert.equal((await webhookStore.listDeliveries(tenantA.id)).length, 1);
  assert.equal((await webhookStore.listDeliveries(tenantB.id)).length, 0);
});
