import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import Redis from '../../apps/gateway/node_modules/ioredis/built/index.js';
import { LoginAttemptThrottle } from '../../apps/gateway/src/login-throttle.mjs';

const ENABLED = process.env.LIVE_INFRA_TEST === '1';
const REDIS_URL = process.env.TEST_REDIS_URL || '';

test('LIVE REDIS 7: atomic Lua throttle counts EXACTLY 50 across 50 parallel failed logins', { skip: !ENABLED || !REDIS_URL }, async () => {
  const redis = new Redis(REDIS_URL);
  const throttle = new LoginAttemptThrottle({
    redisClient: redis,
    lockoutThreshold: 5,
    notifyThreshold: 3,
    accountCeiling: 20,
    windowSec: 300,
  });
  const email = `burst-${crypto.randomUUID().slice(0, 8)}@example.com`;
  const ip = '203.0.113.42';

  try {
    const results = await Promise.all(
      Array.from({ length: 50 }, () => throttle.recordFailure(email, ip))
    );
    const counts = results.map((r) => r.failures).sort((a, b) => a - b);
    assert.equal(counts.length, 50);
    assert.equal(counts[0], 1);
    assert.equal(counts[49], 50);
    assert.equal(new Set(counts).size, 50);
    assert.equal(await throttle.getCount(email, ip), 50);
    assert.equal(await throttle.getGlobalCount(email), 50);

    // Owner notify & challenge flags fire EXACTLY ONCE under 50 parallel failures
    assert.equal(results.filter((r) => r.shouldNotify).length, 1);
    assert.equal(results.filter((r) => r.shouldSendChallenge).length, 1);

    await throttle.clear(email, ip, { clearGlobal: true });
    assert.equal(await throttle.getCount(email, ip), 0);
  } finally {
    await redis.quit();
  }
});
