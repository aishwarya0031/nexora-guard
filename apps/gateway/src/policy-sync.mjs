import { EventEmitter } from 'node:events';

export const POLICY_CHANGED_CHANNEL = 'ng:policy:changed';
export const AUTH_INVALIDATE_CHANNEL = 'ng:auth:invalidate';

/**
 * Coordinates cross-replica policy version sync via Redis pub/sub
 * (`ng:policy:changed`) with a 30 s polling fallback.
 */
export class PolicySyncCoordinator extends EventEmitter {
  /**
   * @param {object} deps
   * @param {import('./policy.mjs').PolicyEngine} deps.policyEngine
   * @param {{ listEnabledEngineRules: () => Promise<import('./types.d.ts').PolicyRule[]>; getVersion?: () => Promise<number> }} deps.policyStore
   * @param {{ publish?: (ch: string, msg: string) => Promise<unknown> } | null} [deps.redisPub]
   * @param {{ subscribe?: (...args: unknown[]) => Promise<unknown>; on?: (ev: string, fn: (...args: unknown[]) => void) => void; unsubscribe?: (ch: string) => Promise<unknown> } | null} [deps.redisSub]
   * @param {number} [deps.pollIntervalMs]
   */
  constructor({ policyEngine, policyStore, redisPub = null, redisSub = null, pollIntervalMs = 30_000 }) {
    super();
    this.policyEngine = policyEngine;
    this.policyStore = policyStore;
    this.redisPub = redisPub;
    this.redisSub = redisSub;
    this.pollIntervalMs = pollIntervalMs;
    this.currentVersion = 0;
    /** @type {NodeJS.Timeout | null} */
    this.pollTimer = null;
    this._closed = false;
    this._boundMessage = (ch, msg) => {
      if (ch === POLICY_CHANGED_CHANNEL) {
        let nextVer = 0;
        try {
          const parsed = JSON.parse(String(msg || '{}'));
          if (typeof parsed.version === 'number') nextVer = parsed.version;
        } catch {}
        this.reload(nextVer).catch((err) => this.emit('error', err));
      }
    };
  }

  async start() {
    if (this.redisSub && typeof this.redisSub.subscribe === 'function' && typeof this.redisSub.on === 'function') {
      this.redisSub.on('message', this._boundMessage);
      await this.redisSub.subscribe(POLICY_CHANGED_CHANNEL);
    }
    await this.reload();
    if (this.pollIntervalMs > 0) {
      this.pollTimer = setInterval(() => {
        if (this._closed) return;
        this.checkVersionAndReload().catch((err) => this.emit('error', err));
      }, this.pollIntervalMs);
      this.pollTimer.unref?.();
    }
  }

  async checkVersionAndReload() {
    if (typeof this.policyStore.getVersion !== 'function') {
      return this.reload();
    }
    const latest = await this.policyStore.getVersion();
    if (latest > this.currentVersion) {
      return this.reload(latest);
    }
    return false;
  }

  /** @param {number} [knownVersion] */
  async reload(knownVersion) {
    const version =
      typeof knownVersion === 'number' && knownVersion > 0
        ? knownVersion
        : typeof this.policyStore.getVersion === 'function'
          ? await this.policyStore.getVersion()
          : this.currentVersion + 1;
    const rules = await this.policyStore.listEnabledEngineRules();
    this.policyEngine.setDynamicRules(rules);
    this.currentVersion = Math.max(this.currentVersion, version);
    this.emit('reloaded', this.currentVersion, rules.length);
    return true;
  }

  /** @param {number} version */
  async publishChange(version) {
    this.currentVersion = Math.max(this.currentVersion, version);
    if (this.redisPub && typeof this.redisPub.publish === 'function') {
      await this.redisPub.publish(POLICY_CHANGED_CHANNEL, JSON.stringify({ version, ts: Date.now() }));
    }
  }

  async stop() {
    this._closed = true;
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    if (this.redisSub && typeof this.redisSub.unsubscribe === 'function') {
      await this.redisSub.unsubscribe(POLICY_CHANGED_CHANNEL).catch(() => {});
    }
  }
}
