import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import pg from '../../apps/gateway/node_modules/pg/lib/index.js';
import Redis from '../../apps/gateway/node_modules/ioredis/built/index.js';
import { PostgresAccountFlowStore, EMAIL_VERIFY_TTL_MS } from '../../apps/gateway/src/account-flows.mjs';
import { PostgresTenantStore } from '../../apps/gateway/src/tenancy.mjs';
import { EventStreamBroker } from '../../apps/gateway/src/events.mjs';

const ENABLED = process.env.LIVE_INFRA_TEST === '1';
const DB_URL = process.env.TEST_DATABASE_URL || '';
const REDIS_URL = process.env.TEST_REDIS_URL || '';

test('LIVE PG16: migration 007 account_tokens atomic single-use consume race & lockout', { skip: !ENABLED || !DB_URL }, async () => {
  const pool = new pg.Pool({ connectionString: DB_URL });
  const tenantStore = new PostgresTenantStore(pool);
  const flow = new PostgresAccountFlowStore(pool);
  try {
    const email = `p25-${crypto.randomUUID().slice(0, 8)}@example.com`;
    const user = await tenantStore.createUser({ email, name: 'P25 User', password: 'strong-p25-password-123' });

    const issued = await flow.issueToken({
      purpose: 'email_verify',
      userId: user.id,
      email,
      ttlMs: EMAIL_VERIFY_TTL_MS,
    });
    // Race two concurrent consumeToken calls -> EXACTLY ONE succeeds
    const [a, b] = await Promise.all([
      flow.consumeToken(issued.rawToken, 'email_verify'),
      flow.consumeToken(issued.rawToken, 'email_verify'),
    ]);
    assert.equal([a, b].filter(Boolean).length, 1);

    // Lockout after 5 failed attempts persists in Postgres
    for (let i = 0; i < 5; i += 1) {
      await flow.recordFailedLogin(user.id);
    }
    assert.equal(await flow.isUserLocked(user.id), true);
    await flow.clearLoginFailures(user.id);
    assert.equal(await flow.isUserLocked(user.id), false);
  } finally {
    await pool.end();
  }
});

test('LIVE REDIS 7: SSE EventStreamBroker isolates tenant A and tenant B across two replicas', { skip: !ENABLED || !REDIS_URL }, async () => {
  const pubA = new Redis(REDIS_URL);
  const subA = new Redis(REDIS_URL);
  const pubB = new Redis(REDIS_URL);
  const subB = new Redis(REDIS_URL);
  const brokerA = new EventStreamBroker({ redisPub: pubA, redisSub: subA });
  const brokerB = new EventStreamBroker({ redisPub: pubB, redisSub: subB });
  const tA = crypto.randomUUID();
  const tB = crypto.randomUUID();

  try {
    await brokerA.start();
    await brokerB.start();
    const gotA = [];
    const gotB = [];
    const sA = brokerA.subscribe(tA, (e) => gotA.push(e));
    const sB = brokerB.subscribe(tB, (e) => gotB.push(e));

    await brokerB.publish(tB, { type: 'tool_call.decision', decision: 'denied', agentId: 'b-agent' });
    await brokerA.publish(tA, { type: 'tool_call.decision', decision: 'allowed', agentId: 'a-agent', args: { secret: 'must-strip' } });

    await new Promise((r) => setTimeout(r, 150));
    assert.equal(gotA.length, 1);
    assert.equal(gotA[0].tenantId, tA);
    assert.equal('args' in gotA[0], false);
    assert.equal(gotB.length, 1);
    assert.equal(gotB[0].tenantId, tB);

    sA.unsubscribe();
    sB.unsubscribe();
  } finally {
    await brokerA.stop();
    await brokerB.stop();
    await Promise.all([pubA.quit(), subA.quit(), pubB.quit(), subB.quit()]);
  }
});
