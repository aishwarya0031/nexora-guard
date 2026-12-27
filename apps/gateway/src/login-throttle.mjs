import crypto from 'node:crypto';

const DEFAULT_LOCKOUT_THRESHOLD = 5;
const DEFAULT_NOTIFY_THRESHOLD = 3;
const DEFAULT_ACCOUNT_CEILING = 20;
const DEFAULT_LOCKOUT_MS = 15 * 60 * 1000;
const DEFAULT_WINDOW_SEC = 3600;

/**
 * Atomic Redis Lua counter with expiry set strictly on first increment.
 * Eliminates the GET-then-SET race under concurrent failed logins.
 */
export const ATOMIC_INCR_WITH_EXPIRE_LUA = `
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return n
`.trim();

function hashKeyPart(value) {
  return crypto.createHash('sha256').update(String(value || 'unknown'), 'utf8').digest('hex').slice(0, 16);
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
 * Atomic per-(account, IP) progressive backoff + global per-account ceiling tracker.
 *
 * Security properties:
 * - Keys are hashed (`nexora:loginfail:<acctHash>:<ipHash>` and `nexora:loginceil:<acctHash>`)
 *   so Redis never stores raw emails or raw IPs.
 * - Accepts normalized email (not DB userId) so unknown and existing accounts behave identically
 *   (no 423 account-existence oracle).
 * - Uses atomic Redis Lua `INCR + EXPIRE` so concurrent bursts never drop failure counts.
 * - Crossing `accountCeiling` across many IPs sets `challengeRequired: true` (email/CAPTCHA
 *   challenge) instead of hard-locking the victim's account.
 */
export class LoginAttemptThrottle {
  /**
   * @param {{
   *   redisClient?: {
   *     eval?: (script: string, numKeys: number, key: string, ...args: (string | number)[]) => Promise<unknown>;
   *     get?: (k: string) => Promise<string | null>;
   *     set?: (...args: any[]) => Promise<unknown>;
   *     del?: (...keys: string[]) => Promise<unknown>;
   *   } | null;
   *   lockoutThreshold?: number;
   *   notifyThreshold?: number;
   *   accountCeiling?: number;
   *   lockoutMs?: number;
   *   windowSec?: number;
   * }} [opts]
   */
  constructor(opts = {}) {
    this.redisClient = opts.redisClient || null;
    this.lockoutThreshold = opts.lockoutThreshold ?? DEFAULT_LOCKOUT_THRESHOLD;
    this.notifyThreshold = opts.notifyThreshold ?? DEFAULT_NOTIFY_THRESHOLD;
    this.accountCeiling = Math.max(Number(opts.accountCeiling ?? DEFAULT_ACCOUNT_CEILING) || DEFAULT_ACCOUNT_CEILING, 1);
    this.lockoutMs = opts.lockoutMs ?? DEFAULT_LOCKOUT_MS;
    this.windowSec = Math.max(Number(opts.windowSec ?? DEFAULT_WINDOW_SEC) || DEFAULT_WINDOW_SEC, 1);
    /** @type {Map<string, { count: number; expiresAt: number }>} */
    this.counts = new Map();
    /** @type {Map<string, { until: number; expiresAt: number }>} */
    this.blocks = new Map();
    /** @type {Map<string, number>} */
    this.flags = new Map();
  }

  _pairKey(accountKey, ip) {
    return `nexora:loginfail:${hashKeyPart(String(accountKey).trim().toLowerCase())}:${hashKeyPart(ip)}`;
  }

  _globalKey(accountKey) {
    return `nexora:loginceil:${hashKeyPart(String(accountKey).trim().toLowerCase())}`;
  }

  async _atomicIncr(key, nowMs) {
    if (this.redisClient && typeof this.redisClient.eval === 'function') {
      const val = await this.redisClient.eval(ATOMIC_INCR_WITH_EXPIRE_LUA, 1, key, this.windowSec);
      return Number(val);
    }
    const prev = this.counts.get(key);
    if (!prev || prev.expiresAt <= nowMs) {
      const entry = { count: 1, expiresAt: nowMs + this.windowSec * 1000 };
      this.counts.set(key, entry);
      return 1;
    }
    prev.count += 1;
    return prev.count;
  }

  async _readCount(key, nowMs) {
    if (this.redisClient && typeof this.redisClient.get === 'function') {
      const raw = await this.redisClient.get(key);
      return raw ? Math.max(0, Number(raw) || 0) : 0;
    }
    const entry = this.counts.get(key);
    if (!entry || entry.expiresAt <= nowMs) {
      this.counts.delete(key);
      return 0;
    }
    return entry.count;
  }

  async _readUntil(key, nowMs) {
    const untilKey = `${key}:until`;
    if (this.redisClient && typeof this.redisClient.get === 'function') {
      const raw = await this.redisClient.get(untilKey);
      return raw ? Math.max(0, Number(raw) || 0) : 0;
    }
    const entry = this.blocks.get(untilKey);
    if (!entry || entry.expiresAt <= nowMs) {
      this.blocks.delete(untilKey);
      return 0;
    }
    return entry.until;
  }

  async _writeUntil(key, untilMs, ttlMs) {
    const untilKey = `${key}:until`;
    if (this.redisClient && typeof this.redisClient.set === 'function') {
      await this.redisClient.set(untilKey, String(untilMs), 'PX', Math.max(1000, Math.ceil(ttlMs)));
      return;
    }
    this.blocks.set(untilKey, { until: untilMs, expiresAt: untilMs });
  }

  async _setOnceFlag(flagKey, nowMs) {
    if (this.redisClient && typeof this.redisClient.set === 'function') {
      const res = await this.redisClient.set(flagKey, '1', 'EX', this.windowSec, 'NX');
      return res === 'OK';
    }
    const exp = this.flags.get(flagKey);
    if (exp && exp > nowMs) return false;
    this.flags.set(flagKey, nowMs + this.windowSec * 1000);
    return true;
  }

  /** @param {string} accountKey @param {string} ip @param {number} [nowMs] */
  async getCount(accountKey, ip, nowMs = Date.now()) {
    return this._readCount(this._pairKey(accountKey, ip), nowMs);
  }

  /** @param {string} accountKey @param {number} [nowMs] */
  async getGlobalCount(accountKey, nowMs = Date.now()) {
    return this._readCount(this._globalKey(accountKey), nowMs);
  }

  /** @param {string} accountKey @param {string} ip @param {number} [nowMs] */
  async check(accountKey, ip, nowMs = Date.now()) {
    const pairKey = this._pairKey(accountKey, ip);
    const globalKey = this._globalKey(accountKey);
    const [failures, globalFailures, untilMs] = await Promise.all([
      this._readCount(pairKey, nowMs),
      this._readCount(globalKey, nowMs),
      this._readUntil(pairKey, nowMs),
    ]);
    const challengeRequired = globalFailures >= this.accountCeiling;
    if (untilMs > nowMs) {
      return {
        blocked: true,
        retryAfterMs: untilMs - nowMs,
        failures,
        globalFailures,
        locked: failures >= this.lockoutThreshold,
        challengeRequired,
      };
    }
    return {
      blocked: false,
      retryAfterMs: 0,
      failures,
      globalFailures,
      locked: false,
      challengeRequired,
    };
  }

  /** @param {string} accountKey @param {string} ip @param {number} [nowMs] */
  async recordFailure(accountKey, ip, nowMs = Date.now()) {
    const pairKey = this._pairKey(accountKey, ip);
    const globalKey = this._globalKey(accountKey);
    const [failures, globalFailures] = await Promise.all([
      this._atomicIncr(pairKey, nowMs),
      this._atomicIncr(globalKey, nowMs),
    ]);

    const backoffMs = computeLoginBackoffMs(failures, this.lockoutThreshold);
    if (backoffMs > 0) {
      await this._writeUntil(pairKey, nowMs + backoffMs, backoffMs);
    }

    const shouldNotify =
      failures >= this.notifyThreshold
        ? await this._setOnceFlag(`${pairKey}:notified`, nowMs)
        : false;
    const challengeRequired = globalFailures >= this.accountCeiling;
    const shouldSendChallenge = challengeRequired
      ? await this._setOnceFlag(`${globalKey}:challenged`, nowMs)
      : false;

    return {
      failures,
      globalFailures,
      backoffMs,
      locked: failures >= this.lockoutThreshold,
      challengeRequired,
      shouldNotify,
      shouldSendChallenge,
    };
  }

  /**
   * Clears per-(account, IP) counters on successful sign-in.
   * Pass `{ clearGlobal: true }` after a valid email/CAPTCHA challenge succeeds.
   * @param {string} accountKey
   * @param {string} ip
   * @param {{ clearGlobal?: boolean }} [opts]
   */
  async clear(accountKey, ip, opts = {}) {
    const pairKey = this._pairKey(accountKey, ip);
    const globalKey = this._globalKey(accountKey);
    const keys = [pairKey, `${pairKey}:until`, `${pairKey}:notified`];
    if (opts.clearGlobal) {
      keys.push(globalKey, `${globalKey}:challenged`);
    }
    if (this.redisClient && typeof this.redisClient.del === 'function') {
      await this.redisClient.del(...keys);
      return;
    }
    for (const k of keys) {
      this.counts.delete(k);
      this.blocks.delete(k);
      this.flags.delete(k);
    }
  }
}
