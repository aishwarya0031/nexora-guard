import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  InMemoryWebhookStore,
  PostgresWebhookStore,
  WebhookDeliveryWorker,
  buildApprovalWebhookPayload,
  computeBackoffMs,
  verifyWebhookSignature,
} from '../apps/gateway/src/webhooks.mjs';
import {
  AuditCheckpointWorker,
  InMemoryAuditCheckpointStore,
  createAuditCheckpointSigner,
  createSignedCheckpoint,
  generateEd25519KeyPair,
  verifyCheckpointIntegrity,
  verifyCheckpointSignature,
} from '../apps/gateway/src/audit-checkpoints.mjs';
import { createSecretBox } from '../apps/gateway/src/secrets.mjs';
import { InMemoryAuditStore, verifyAuditChainStreaming } from '../apps/gateway/src/audit.mjs';
import { createMetricsRegistry } from '../apps/gateway/src/http/metrics.mjs';
import { ApprovalInbox } from '../apps/gateway/src/approvals.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';
import { TokenAuthenticator, sha256Digest } from '../apps/gateway/src/auth.mjs';
import { createFastifyApp } from '../apps/gateway/src/http/app.mjs';
import { DEFAULT_TENANT_ID } from '../apps/gateway/src/tenant-db.mjs';

const TENANT_B = '11111111-1111-4111-8111-111111111111';
const PUBLIC_DNS = async () => [{ address: '93.184.216.34' }];

test('webhook backoff applies exponential growth with equal jitter (50%-100%)', () => {
  assert.equal(computeBackoffMs(1, { jitterFn: () => 0 }), 500);
  assert.equal(computeBackoffMs(1, { jitterFn: () => 1 }), 1000);
  assert.equal(computeBackoffMs(2, { jitterFn: () => 0 }), 2000);
  assert.equal(computeBackoffMs(2, { jitterFn: () => 1 }), 4000);
  assert.equal(computeBackoffMs(3, { jitterFn: () => 0.5 }), 12000);
  assert.equal(computeBackoffMs(10, { jitterFn: () => 1 }), 15 * 60 * 1000);
});

test('webhook enqueue deduplicates with idempotencyKey and emits signed idempotency headers', async () => {
  const store = new InMemoryWebhookStore();
  const { signingSecret } = await store.createEndpoint(DEFAULT_TENANT_ID, {
    name: 'Ops Webhook',
    url: 'https://hooks.example.com/nexora',
    events: ['approval.pending'],
  });

  const payload = { event: 'approval.pending', approvalId: 'apr_1' };
  const first = await store.enqueueEvent(DEFAULT_TENANT_ID, 'approval.pending', payload, {
    idempotencyKey: 'apr_1:pending',
  });
  const duplicate = await store.enqueueEvent(DEFAULT_TENANT_ID, 'approval.pending', payload, {
    idempotencyKey: 'apr_1:pending',
  });
  assert.equal(first.length, 1);
  assert.equal(duplicate.length, 0);

  let capturedHeaders = null;
  let capturedBody = '';
  const nowMs = Date.now();
  const results = await store.processDue(DEFAULT_TENANT_ID, {
    lookupFn: PUBLIC_DNS,
    nowMs,
    fetchFn: async (_url, init) => {
      capturedHeaders = init.headers;
      capturedBody = String(init.body);
      return new Response('ok', { status: 200 });
    },
  });

  assert.equal(results.length, 1);
  assert.equal(results[0].status, 'delivered');
  assert.equal(capturedHeaders['Idempotency-Key'], first[0].id);
  assert.equal(capturedHeaders['X-Nexora-Delivery-Id'], first[0].id);
  assert.equal(capturedHeaders['X-Nexora-Event'], 'approval.pending');
  assert.equal(
    verifyWebhookSignature(signingSecret, capturedHeaders['X-Nexora-Signature'], capturedBody, 300, Math.floor(nowMs / 1000)),
    true
  );
});

test('webhook worker retries, sanitizes errors, dead-letters after maxAttempts, and isolates tenants', async () => {
  const store = new InMemoryWebhookStore();
  await store.createEndpoint(DEFAULT_TENANT_ID, {
    name: 'Tenant A',
    url: 'https://a.example.com/hook',
    events: ['approval.pending'],
  });
  await store.createEndpoint(TENANT_B, {
    name: 'Tenant B',
    url: 'https://b.example.com/hook',
    events: ['approval.pending'],
  });

  const [dA] = await store.enqueueEvent(DEFAULT_TENANT_ID, 'approval.pending', { id: 'a' }, { maxAttempts: 2 });
  await store.enqueueEvent(TENANT_B, 'approval.pending', { id: 'b' }, { maxAttempts: 2 });

  const worker = new WebhookDeliveryWorker({
    webhookStore: store,
    intervalMs: 50,
    lookupFn: PUBLIC_DNS,
    jitterFn: () => 1,
    fetchFn: async (url) => {
      if (String(url).includes('a.example.com')) {
        throw new Error('Failed POST https://secret-host.internal/key?token=abc Bearer super-secret-tok');
      }
      return new Response('ok', { status: 200 });
    },
  });

  // First tick: A fails -> retrying (with redacted error), B delivers immediately
  const t0 = Date.now();
  const r1 = await worker.tick({ nowMs: t0 });
  assert.equal(r1.length, 2);
  const deliveriesA = await store.listDeliveries(DEFAULT_TENANT_ID);
  assert.equal(deliveriesA[0].status, 'retrying');
  assert.doesNotMatch(deliveriesA[0].lastError, /secret-host\.internal|super-secret-tok/);
  const deliveriesB = await store.listDeliveries(TENANT_B);
  assert.equal(deliveriesB[0].status, 'delivered');

  // Second tick before backoff expires -> A skipped
  const r2 = await worker.tick({ nowMs: t0 + 500 });
  assert.equal(r2.length, 0);

  // Third tick after backoff -> A reaches maxAttempts and moves to dead_letter
  const r3 = await worker.tick({ nowMs: t0 + 2000 });
  assert.equal(r3.length, 1);
  assert.equal(r3[0].status, 'dead_letter');

  // Manual retry re-queues cleanly
  const retried = await store.retryDelivery(DEFAULT_TENANT_ID, dA.id);
  assert.equal(retried.status, 'pending');
  assert.equal(retried.attempts, 0);
});

test('webhook worker honors delivery timeout and graceful stop()', async () => {
  const store = new InMemoryWebhookStore();
  await store.createEndpoint(DEFAULT_TENANT_ID, {
    name: 'Slow Hook',
    url: 'https://slow.example.com/hook',
    events: ['approval.pending'],
  });
  await store.enqueueEvent(DEFAULT_TENANT_ID, 'approval.pending', { id: 'slow' }, { maxAttempts: 2 });

  const worker = new WebhookDeliveryWorker({
    webhookStore: store,
    intervalMs: 60,
    timeoutMs: 60,
    lookupFn: PUBLIC_DNS,
    fetchFn: async (_url, init) =>
      new Promise((_resolve, reject) => {
        if (init.signal?.aborted) {
          reject(new Error('aborted'));
          return;
        }
        init.signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
      }),
  });

  const t0 = Date.now();
  const res = await worker.tick({ nowMs: t0 });
  assert.equal(res[0].status, 'retrying');
  worker.start();
  await worker.stop();
});

test('PostgresWebhookStore.processDue uses FOR UPDATE SKIP LOCKED and decrypts AAD-bound secret', async () => {
  const secretBox = createSecretBox(crypto.randomBytes(32).toString('hex'));
  const epId = crypto.randomUUID();
  const delId = crypto.randomUUID();
  const secret = 'whsec_pg_contract_test_secret_12345';
  const enc = secretBox.encrypt(secret, `${DEFAULT_TENANT_ID}:webhook:${epId}`);
  const sqlLog = [];
  const row = {
    id: delId,
    endpoint_id: epId,
    event_type: 'approval.pending',
    payload: { event: 'approval.pending', approvalId: 'apr_pg_1' },
    attempts: 0,
    max_attempts: 5,
    url: 'https://hooks.example.com/pg',
    secret_encrypted: enc.ciphertext,
    secret_iv: enc.iv,
    secret_tag: enc.tag,
    secret_key_id: enc.keyId,
    enabled: true,
  };
  const fakeClient = {
    async query(sql) {
      sqlLog.push(sql);
      if (sql.includes('FOR UPDATE OF d SKIP LOCKED')) return { rows: [row] };
      return { rows: [] };
    },
    release() {},
  };
  const fakePool = {
    async connect() {
      return fakeClient;
    },
    async query() {
      return { rows: [] };
    },
  };

  const store = new PostgresWebhookStore(fakePool, secretBox);
  let verifiedSig = false;
  const nowMs = Date.now();
  const res = await store.processDue(DEFAULT_TENANT_ID, {
    lookupFn: PUBLIC_DNS,
    nowMs,
    fetchFn: async (_url, init) => {
      verifiedSig = verifyWebhookSignature(secret, init.headers['X-Nexora-Signature'], String(init.body), 300, Math.floor(nowMs / 1000));
      return new Response(null, { status: 204 });
    },
  });

  assert.equal(res.length, 1);
  assert.equal(res[0].status, 'delivered');
  assert.equal(verifiedSig, true);
  assert.ok(sqlLog.some((s) => s.includes('FOR UPDATE OF d SKIP LOCKED')));
  assert.ok(sqlLog.some((s) => s.includes("SET status = 'delivered'")));
});

test('Ed25519 checkpoint signing, key rotation, tamper detection, and tenant isolation', async () => {
  const k1 = generateEd25519KeyPair();
  const k2 = generateEd25519KeyPair();
  const auditStore = new InMemoryAuditStore();
  const checkpointStore = new InMemoryAuditCheckpointStore();

  await auditStore.append({
    sessionId: 's1',
    agentId: 'a1',
    serverId: 'notes',
    toolName: 'search',
    argsHash: 'a'.repeat(64),
    argsRedacted: {},
    decision: 'allowed',
    riskLevel: 'low',
    reason: 'ok',
    latencyMs: 1,
    approvalId: null,
    guardrailFlags: [],
    redactions: { count: 0, categories: {} },
    resultSummary: 'ok',
    metadata: {},
  });

  // Sign checkpoint 1 with k1
  const signer1 = createAuditCheckpointSigner({ keyId: 'k1', privateKeyPem: k1.privateKeyPem });
  assert.equal(signer1.canSign, true);
  assert.equal('privateKeyPem' in signer1.getPublicKeyRing(), false);
  const cp1 = await createSignedCheckpoint(DEFAULT_TENANT_ID, {
    checkpointStore,
    auditStore,
    signer: signer1,
    nowMs: 1_750_000_000_000,
  });
  assert.equal(cp1.signerKeyId, 'k1');
  assert.equal(signer1.verify(cp1).valid, true);

  // Append entry 2 and rotate active signing key to k2 while retaining k1 public key
  await auditStore.append({
    sessionId: 's1',
    agentId: 'a1',
    serverId: 'notes',
    toolName: 'search',
    argsHash: 'b'.repeat(64),
    argsRedacted: {},
    decision: 'allowed',
    riskLevel: 'low',
    reason: 'ok',
    latencyMs: 1,
    approvalId: null,
    guardrailFlags: [],
    redactions: { count: 0, categories: {} },
    resultSummary: 'ok',
    metadata: {},
  });
  const signer2 = createAuditCheckpointSigner({
    keyId: 'k2',
    privateKeyPem: k2.privateKeyPem,
    verifyPublicKeys: { k1: k1.publicKeyPem },
  });
  const cp2 = await createSignedCheckpoint(DEFAULT_TENANT_ID, {
    checkpointStore,
    auditStore,
    signer: signer2,
    nowMs: 1_750_000_010_000,
  });
  assert.equal(cp2.signerKeyId, 'k2');

  // Both historical (k1) and new (k2) checkpoints verify with rotated keyring
  const ring = signer2.getPublicKeyRing();
  assert.equal(verifyCheckpointSignature(cp1, ring.keys).valid, true);
  assert.equal(verifyCheckpointSignature(cp2, ring.keys).valid, true);
  assert.equal((await verifyCheckpointIntegrity(cp2, auditStore, ring.keys, DEFAULT_TENANT_ID)).valid, true);

  // Tamper checks
  assert.equal(verifyCheckpointSignature({ ...cp2, headHash: 'f'.repeat(64) }, ring.keys).valid, false);
  assert.equal(verifyCheckpointSignature({ ...cp2, seq: 99 }, ring.keys).valid, false);
  assert.equal(verifyCheckpointSignature({ ...cp2, signerKeyId: 'unknown' }, ring.keys).valid, false);
  assert.equal((await verifyCheckpointIntegrity(cp2, auditStore, ring.keys, TENANT_B)).valid, false);

  // AuditCheckpointWorker skips unchanged head and signs once a new entry arrives
  const worker = new AuditCheckpointWorker({ checkpointStore, auditStore, signer: signer2, intervalMs: 500 });
  const skipped = await worker.tick();
  assert.equal(skipped.length, 0);
  await auditStore.append({
    sessionId: 's1',
    agentId: 'a1',
    serverId: 'notes',
    toolName: 'search',
    argsHash: 'c'.repeat(64),
    argsRedacted: {},
    decision: 'allowed',
    riskLevel: 'low',
    reason: 'ok',
    latencyMs: 1,
    approvalId: null,
    guardrailFlags: [],
    redactions: { count: 0, categories: {} },
    resultSummary: 'ok',
    metadata: {},
  });
  const signed = await worker.tick();
  assert.equal(signed.length, 1);
  assert.equal(signed[0].seq, 3);
  worker.start();
  await worker.stop();
});

test('gateway onApprovalEvent enqueues argument-free webhook payload and HTTP checkpoint routes enforce auth', async () => {
  const k1 = generateEd25519KeyPair();
  const auditStore = new InMemoryAuditStore();
  const approvalInbox = new ApprovalInbox();
  const webhookStore = new InMemoryWebhookStore();
  const checkpointStore = new InMemoryAuditCheckpointStore();
  const checkpointSigner = createAuditCheckpointSigner({ keyId: 'k1', privateKeyPem: k1.privateKeyPem });

  await webhookStore.createEndpoint(DEFAULT_TENANT_ID, {
    name: 'Approval Alerts',
    url: 'https://hooks.example.com/approvals',
    events: ['approval.pending', 'approval.rejected'],
  });

  const policy = {
    version: '1.0.0',
    defaultAction: 'deny',
    defaultRateLimit: { maxRequests: 60, windowSeconds: 60 },
    rules: [
      { id: 'del', server: 'notes', tool: 'delete_note', action: 'require_approval', riskLevel: 'high', reason: 'mutating' },
    ],
  };
  const policyEngine = new PolicyEngine(policy);
  const gateway = new SecurityGateway({
    policyEngine,
    auditStore,
    approvalInbox,
    onApprovalEvent: async ({ tenantId, type, approval }) => {
      const payload = buildApprovalWebhookPayload(approval, 'https://dash.example.com');
      await webhookStore.enqueueEvent(tenantId, type, payload, {
        idempotencyKey: `${approval.id}:${approval.status}`,
      });
    },
  });

  const callRes = await gateway.handleToolCall({
    sessionId: 'sess_wh_1',
    agentId: 'notes-agent',
    serverId: 'notes',
    toolName: 'delete_note',
    args: { noteId: 'n1', secretPassword: 'do-not-leak-in-webhook' },
  });
  assert.equal(callRes.decision, 'pending_approval');

  // Allow microtask queue to flush async onApprovalEvent
  await new Promise((r) => setImmediate(r));
  const pendingDeliveries = await webhookStore.listDeliveries(DEFAULT_TENANT_ID);
  assert.equal(pendingDeliveries.length, 1);
  assert.doesNotMatch(JSON.stringify(pendingDeliveries[0].payload), /do-not-leak-in-webhook/);

  const adminTok = 'admin-test-token-1234567890';
  const agentTok = 'agent-test-token-1234567890';
  const app = createFastifyApp({
    config: {
      nodeEnv: 'test',
      isProduction: false,
      allowedOrigins: ['http://localhost:5173'],
      upstreamMode: 'mock',
      webhookDashboardUrl: 'https://dash.example.com',
    },
    policy,
    policyEngine,
    authenticator: new TokenAuthenticator({
      adminCredentials: [{ id: 'admin', digest: sha256Digest(adminTok), authMethod: 'bearer_token' }],
      agentCredentials: [{ id: 'notes-agent', digest: sha256Digest(agentTok), authMethod: 'bearer_token' }],
    }),
    auditStore,
    approvalInbox,
    sessionRecorder: gateway.sessionRecorder,
    gateway,
    webhookStore,
    checkpointStore,
    checkpointSigner,
  });
  await app.ready();

  // Agent token rejected on admin checkpoint routes
  const unauth = await app.inject({
    method: 'POST',
    url: '/api/audit/checkpoints',
    headers: { Authorization: `Bearer ${agentTok}` },
  });
  assert.equal(unauth.statusCode, 401);

  // Admin signs checkpoint
  const created = await app.inject({
    method: 'POST',
    url: '/api/audit/checkpoints',
    headers: { Authorization: `Bearer ${adminTok}` },
  });
  assert.equal(created.statusCode, 201);
  assert.equal(created.json().checkpoint.signerKeyId, 'k1');

  // Verify endpoint confirms signature + audit entry match
  const verify = await app.inject({
    method: 'POST',
    url: '/api/audit/checkpoints/verify',
    headers: { Authorization: `Bearer ${adminTok}` },
  });
  assert.equal(verify.statusCode, 200);
  assert.equal(verify.json().valid, true);
  assert.equal(verify.json().auditEntryMatched, true);

  // /api/audit/verify embeds latestCheckpoint
  const auditVerify = await app.inject({
    method: 'GET',
    url: '/api/audit/verify',
    headers: { Authorization: `Bearer ${adminTok}` },
  });
  assert.equal(auditVerify.statusCode, 200);
  assert.equal(auditVerify.json().valid, true);
  assert.equal(auditVerify.json().latestCheckpoint.valid, true);

  // Public keys endpoint never exposes private key material
  const pubKeys = await app.inject({
    method: 'GET',
    url: '/api/audit/checkpoints/public-keys',
    headers: { Authorization: `Bearer ${adminTok}` },
  });
  assert.equal(pubKeys.statusCode, 200);
  assert.doesNotMatch(pubKeys.body, /PRIVATE KEY/);

  await app.close();
});

test('verifyAuditChainStreaming logs and meters recordVerificationState failure without failing verification', async () => {
  const logged = [];
  const logger = {
    error: (obj, msg) => logged.push({ obj, msg }),
  };
  const metrics = createMetricsRegistry();
  const mockStore = {
    pool: {
      connect: async () => ({
        query: async (sql) => {
          if (sql.includes('FROM audit_logs')) return { rows: [] };
          return { rows: [] };
        },
        release: () => {},
      }),
      query: async () => ({ rows: [] }),
    },
    recordVerificationState: async () => {
      throw new Error('simulated checkpoint write failure');
    },
  };

  const result = await verifyAuditChainStreaming(mockStore, {
    tenantId: TENANT_B,
    logger,
    metrics,
  });

  assert.equal(result.valid, true);
  assert.equal(result.count, 0);
  assert.equal(logged.length, 1);
  assert.equal(logged[0].msg, 'audit_checkpoint_persist_failed');
  assert.equal(logged[0].obj.tenantId, TENANT_B);
  assert.equal(logged[0].obj.err.message, 'simulated checkpoint write failure');

  const scraped = await metrics.register.metrics();
  assert.match(scraped, /ng_audit_checkpoint_persist_failures_total\s+1\b/);
});
