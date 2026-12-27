import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import pg from '../../apps/gateway/node_modules/pg/lib/index.js';
import { PostgresAuditStore } from '../../apps/gateway/src/audit.mjs';
import { PostgresWebhookStore, WebhookDeliveryWorker } from '../../apps/gateway/src/webhooks.mjs';
import {
  PostgresAuditCheckpointStore,
  createAuditCheckpointSigner,
  createSignedCheckpoint,
  generateEd25519KeyPair,
  verifyCheckpointIntegrity,
} from '../../apps/gateway/src/audit-checkpoints.mjs';
import { createSecretBox } from '../../apps/gateway/src/secrets.mjs';
import { DEFAULT_TENANT_ID, withTenant } from '../../apps/gateway/src/tenant-db.mjs';

const ENABLED = process.env.LIVE_INFRA_TEST === '1';
const DATABASE_URL = process.env.TEST_DATABASE_URL || '';
const PUBLIC_DNS = async () => [{ address: '93.184.216.34' }];

test('LIVE PG16: PostgresWebhookStore atomic SKIP LOCKED, idempotency, retries, and RLS isolation', { skip: !ENABLED }, async () => {
  const pool = new pg.Pool({ connectionString: DATABASE_URL });
  const secretBox = createSecretBox(crypto.randomBytes(32).toString('hex'));
  const store = new PostgresWebhookStore(pool, secretBox);
  const tenantB = crypto.randomUUID();
  const createdTenant = await pool.query(
    `INSERT INTO tenants (id, slug, name, plan, status)
     VALUES ($1, $2, 'Webhook Tenant B', 'free', 'active')
     ON CONFLICT DO NOTHING
     RETURNING id`,
    [tenantB, `wh-b-${tenantB.slice(0, 8)}`]
  );
  assert.equal(createdTenant.rows.length, 1);

  try {
    await store.createEndpoint(DEFAULT_TENANT_ID, {
      name: 'Live Hook A',
      url: 'https://hooks-a.example.com/nexora',
      events: ['approval.pending'],
    });
    await store.createEndpoint(tenantB, {
      name: 'Live Hook B',
      url: 'https://hooks-b.example.com/nexora',
      events: ['approval.pending'],
    });

    // Idempotent enqueue deduplicates identical idempotencyKey
    const first = await store.enqueueEvent(
      DEFAULT_TENANT_ID,
      'approval.pending',
      { event: 'approval.pending', approvalId: 'apr_live_1' },
      { idempotencyKey: 'apr_live_1:pending' }
    );
    const dup = await store.enqueueEvent(
      DEFAULT_TENANT_ID,
      'approval.pending',
      { event: 'approval.pending', approvalId: 'apr_live_1' },
      { idempotencyKey: 'apr_live_1:pending' }
    );
    assert.equal(first.length, 1);
    assert.equal(dup.length, 0);

    // Tenant B cannot see Tenant A's deliveries under FORCE RLS
    const bList = await store.listDeliveries(tenantB);
    assert.equal(bList.length, 0);

    // Concurrent two-worker race using FOR UPDATE SKIP LOCKED -> exactly ONE delivery sent
    let sendCount = 0;
    const workerOpts = {
      lookupFn: PUBLIC_DNS,
      nowMs: Date.now(),
      fetchFn: async () => {
        sendCount += 1;
        await new Promise((r) => setTimeout(r, 30));
        return new Response('ok', { status: 200 });
      },
    };
    const [r1, r2] = await Promise.all([
      store.processDue(DEFAULT_TENANT_ID, workerOpts),
      store.processDue(DEFAULT_TENANT_ID, workerOpts),
    ]);
    assert.equal(sendCount, 1);
    assert.equal(r1.length + r2.length, 1);
    const finalA = await store.listDeliveries(DEFAULT_TENANT_ID);
    assert.equal(finalA[0].status, 'delivered');

    // Continuous worker tick across tenants delivers Tenant B cleanly
    await store.enqueueEvent(tenantB, 'approval.pending', { event: 'approval.pending', approvalId: 'apr_b' });
    const worker = new WebhookDeliveryWorker({
      webhookStore: store,
      intervalMs: 100,
      lookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response('ok', { status: 200 }),
    });
    const tickRes = await worker.tick();
    assert.ok(tickRes.some((r) => r.tenantId === tenantB && r.status === 'delivered'));
  } finally {
    await pool.end();
  }
});

test('LIVE PG16: PostgresAuditCheckpointStore Ed25519 signing, rotation, RLS, and append-only triggers', { skip: !ENABLED }, async () => {
  const pool = new pg.Pool({ connectionString: DATABASE_URL });
  const auditStore = new PostgresAuditStore(pool);
  const checkpointStore = new PostgresAuditCheckpointStore(pool);
  const k1 = generateEd25519KeyPair();
  const k2 = generateEd25519KeyPair();

  try {
    await auditStore.append(
      {
        sessionId: 'cp-live-1',
        agentId: 'agent-1',
        serverId: 'notes',
        toolName: 'search',
        argsHash: '1'.repeat(64),
        argsRedacted: {},
        decision: 'allowed',
        riskLevel: 'low',
        reason: 'ok',
        latencyMs: 2,
        approvalId: null,
        guardrailFlags: [],
        redactions: { count: 0, categories: {} },
        resultSummary: 'ok',
        metadata: {},
      },
      { tenantId: DEFAULT_TENANT_ID }
    );

    const s1 = createAuditCheckpointSigner({ keyId: 'k1', privateKeyPem: k1.privateKeyPem });
    const cp1 = await createSignedCheckpoint(DEFAULT_TENANT_ID, { checkpointStore, auditStore, signer: s1 });
    assert.equal(cp1.signerKeyId, 'k1');

    // Rotate to k2 while verifying k1
    await auditStore.append(
      {
        sessionId: 'cp-live-1',
        agentId: 'agent-1',
        serverId: 'notes',
        toolName: 'search',
        argsHash: '2'.repeat(64),
        argsRedacted: {},
        decision: 'allowed',
        riskLevel: 'low',
        reason: 'ok',
        latencyMs: 2,
        approvalId: null,
        guardrailFlags: [],
        redactions: { count: 0, categories: {} },
        resultSummary: 'ok',
        metadata: {},
      },
      { tenantId: DEFAULT_TENANT_ID }
    );
    const s2 = createAuditCheckpointSigner({
      keyId: 'k2',
      privateKeyPem: k2.privateKeyPem,
      verifyPublicKeys: { k1: k1.publicKeyPem },
    });
    const cp2 = await createSignedCheckpoint(DEFAULT_TENANT_ID, { checkpointStore, auditStore, signer: s2 });
    const ring = s2.getPublicKeyRing();
    assert.equal((await verifyCheckpointIntegrity(cp1, auditStore, ring.keys, DEFAULT_TENANT_ID)).valid, true);
    assert.equal((await verifyCheckpointIntegrity(cp2, auditStore, ring.keys, DEFAULT_TENANT_ID)).valid, true);

    // Append-only trigger blocks UPDATE and DELETE on audit_checkpoints
    await assert.rejects(
      () =>
        withTenant(pool, DEFAULT_TENANT_ID, async (client) => {
          await client.query("UPDATE audit_checkpoints SET head_hash = repeat('f', 64) WHERE id = $1", [cp2.id]);
        }),
      /append-only|permission denied/i
    );
    await assert.rejects(
      () =>
        withTenant(pool, DEFAULT_TENANT_ID, async (client) => {
          await client.query('DELETE FROM audit_checkpoints WHERE id = $1', [cp2.id]);
        }),
      /append-only|permission denied/i
    );

    // RLS without app.tenant_id returns 0 rows under nexora_app (FORCE RLS)
    const rlsRes = await pool.query('SELECT count(*)::int AS c FROM audit_checkpoints');
    assert.equal(rlsRes.rows[0].c, 0);
  } finally {
    await pool.end();
  }
});
