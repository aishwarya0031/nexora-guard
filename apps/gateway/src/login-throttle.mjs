import crypto from 'node:crypto';

const DEFAULT_LOCKOUT_THRESHOLD = 5;
const DEFAULT_NOTIFY_THRESHOLD = 3;
const DEFAULT_LOCKOUT_MS = 15 * 60 * 1000;
const DEFAULT_WINDOW_SEC = 3600;

function hashIp(ip) {
  return crypto.createHash('sha256').update(String(ip || 'unknown'), 'utf8').digest('hex').slice(0, 16);
}

/**
 * Computes progressive backoff delay before hard lockout at threshold.
 * Allows immediate retry after 1–2 typos, then applies escalating delays:
 *   failure 1–2 -> 0ms
 *   failure 3   -> 2s (+ owner security email)
 *   failure 4   -> 8s
 *   failure 5+  -> 15 min lockout
 * @param {number} failures
 * @param {number} threshold
 */
export function computeLoginBackoffMs(failures, threshold = DEFAULT_LOCKOUT_THRESHOLD) {
  if (failures >= threshold) return DEFAULT_LOCKOUT_MS;
  if (failures < 3) return 0;
  return Math.min(2000 * Math.pow(4, failures - 3), 16_000);
}

/**
 * Per-(account, IP) failed-login tracker with progressive backoff and temporary lockout.
 * Prevents an attacker from locking out a victim logging in from a different IP address.
 *
 * Uses Redis when configured (`nexora:loginfail:<userId>:<ipHash>`) or an in-memory map
 * for local/unit-test environments.
 */
export class LoginAttemptThrottle {
  /**
   * @param {{
   *   redisClient?: { get?: (k: string) => Promise<string | null>; set?: (...args: any[]) => Promise<unknown>; del?: (k: string) => Promise<unknown> } | null;
   *   lockoutThreshold?: number;
   *   notifyThreshold?: number;
   *   lockoutMs?: number;
   *   windowSec?: number;
   * }} [opts]
   */
  constructor(opts = {}) {
    this.redisClient = opts.redisClient || null;
    this.lockoutThreshold = opts.lockoutThreshold ?? DEFAULT_LOCKOUT_THRESHOLD;
    this.notifyThreshold = opts.notifyThreshold ?? DEFAULT_NOTIFY_THRESHOLD;
    this.lockoutMs = opts.lockoutMs ?? DEFAULT_LOCKOUT_MS;
    this.windowSec = opts.windowSec ?? DEFAULT_WINDOW_SEC;
    /** @type {Map<string, { failures: number; blockedUntil: number; notified: boolean; expiresAt: number }>} */
    this.memory = new Map();
  }

  _key(userId, ip) {
    return `nexora:loginfail:${String(userId)}:${hashIp(ip)}`;
  }

  async _get(key, nowMs) {
    if (this.redisClient && typeof this.redisClient.get === 'function') {
      const raw = await this.redisClient.get(key);
      if (!raw) return null;
      try {
        return JSON.parse(raw);
      } catch {
        return null;
      }
    }
    const entry = this.memory.get(key);
    if (!entry || entry.expiresAt <= nowMs) {
      this.memory.delete(key);
      return null;
    }
    return entry;
  }

  async _set(key, entry) {
    if (this.redisClient && typeof this.redisClient.set === 'function') {
      await this.redisClient.set(key, JSON.stringify(entry), 'EX', this.windowSec);
      return;
    }
    this.memory.set(key, entry);
  }

  async _del(key) {
    if (this.redisClient && typeof this.redisClient.del === 'function') {
      await this.redisClient.del(key);
      return;
    }
    this.memory.delete(key);
  }

  /** @param {string} userId @param {string} ip @param {number} [nowMs] */
  async check(userId, ip, nowMs = Date.now()) {
    const entry = await this._get(this._key(userId, ip), nowMs);
    if (!entry || !entry.blockedUntil || entry.blockedUntil <= nowMs) {
      return { blocked: false, retryAfterMs: 0, failures: entry?.failures || 0 };
    }
    return {
      blocked: true,
      retryAfterMs: entry.blockedUntil - nowMs,
      failures: entry.failures,
      locked: entry.failures >= this.lockoutThreshold,
    };
  }

  /** @param {string} userId @param {string} ip @param {number} [nowMs] */
  async recordFailure(userId, ip, nowMs = Date.now()) {
    const key = this._key(userId, ip);
    const prev = (await this._get(key, nowMs)) || {
      failures: 0,
      blockedUntil: 0,
      notified: false,
      expiresAt: nowMs + this.windowSec * 1000,
    };
    const failures = prev.failures + 1;
    const backoffMs = computeLoginBackoffMs(failures, this.lockoutThreshold);
    const shouldNotify = !prev.notified && failures >= this.notifyThreshold;
    const next = {
      failures,
      blockedUntil: nowMs + backoffMs,
      notified: prev.notified || shouldNotify,
      expiresAt: nowMs + this.windowSec * 1000,
    };
    await this._set(key, next);
    return {
      failures,
      backoffMs,
      locked: failures >= this.lockoutThreshold,
      shouldNotify,
    };
  }

  /** @param {string} userId @param {string} ip */
  async clear(userId, ip) {
    await this._del(this._key(userId, ip));
  }
}
