import crypto from 'node:crypto';

/**
 * Rate limiter interface with:
 * - InMemoryRateLimiter (sliding window, zero external deps, for local dev/tests)
 * - RedisRateLimiter (atomic sliding window via Lua script on an ioredis-compatible client)
 */

export class InMemoryRateLimiter {
  constructor() {
    /** @type {Map<string, number[]>} */
    this.buckets = new Map();
  }

  /**
   * @param {string} key
   * @param {{ maxRequests: number; windowSeconds: number }} limit
   * @param {number} [nowMs]
   */
  async check(key, limit, nowMs = Date.now()) {
    const windowMs = limit.windowSeconds * 1000;
    const cutoff = nowMs - windowMs;
    const timestamps = (this.buckets.get(key) || []).filter((ts) => ts > cutoff);

    if (timestamps.length >= limit.maxRequests) {
      const retryAfterMs = Math.max(100, timestamps[0] + windowMs - nowMs);
      this.buckets.set(key, timestamps);
      return {
        allowed: false,
        remaining: 0,
        limit: limit.maxRequests,
        retryAfterMs,
      };
    }

    timestamps.push(nowMs);
    this.buckets.set(key, timestamps);
    return {
      allowed: true,
      remaining: Math.max(0, limit.maxRequests - timestamps.length),
      limit: limit.maxRequests,
      retryAfterMs: 0,
    };
  }
}

const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local supplied_now = tonumber(ARGV[1])
local now = supplied_now
if not now or now <= 0 then
  local t = redis.call('TIME')
  now = (tonumber(t[1]) * 1000) + math.floor(tonumber(t[2]) / 1000)
end
local window_ms = tonumber(ARGV[2])
local max_requests = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window_ms)
local count = redis.call('ZCARD', key)
if count >= max_requests then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local retry_after = window_ms
  if #oldest == 2 then
    retry_after = math.max(100, math.floor(tonumber(oldest[2]) + window_ms - now))
  end
  return {0, 0, retry_after}
end

redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window_ms)
return {1, max_requests - count - 1, 0}
`;

export class RedisRateLimiter {
  /**
   * @param {{ eval: (...args: unknown[]) => Promise<unknown[]>; ping?: () => Promise<string> }} redisClient An ioredis-compatible client instance
   * @param {string} [prefix]
   */
  constructor(redisClient, prefix = 'nexora:rl:') {
    this.redis = redisClient;
    this.prefix = prefix;
  }

  /**
   * @param {string} key
   * @param {{ maxRequests: number; windowSeconds: number }} limit
   * @param {number} [nowMs] Optional deterministic clock override; when omitted, Redis server TIME is used inside Lua.
   */
  async check(key, limit, nowMs) {
    const redisKey = `${this.prefix}${key}`;
    const windowMs = limit.windowSeconds * 1000;
    const member = `${nowMs ?? 't'}-${crypto.randomUUID()}`;
    const [allowed, remaining, retryAfterMs] = await this.redis.eval(
      SLIDING_WINDOW_LUA,
      1,
      redisKey,
      String(nowMs ?? 0),
      String(windowMs),
      String(limit.maxRequests),
      member
    );
    return {
      allowed: Number(allowed) === 1,
      remaining: Number(remaining),
      limit: limit.maxRequests,
      retryAfterMs: Number(retryAfterMs),
    };
  }

  async ping() {
    if (typeof this.redis.ping === 'function') {
      const pong = await this.redis.ping();
      return String(pong).toUpperCase() === 'PONG';
    }
    return true;
  }
}
