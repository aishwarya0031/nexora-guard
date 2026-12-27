import crypto from 'node:crypto';
import { DEFAULT_TENANT_ID, assertValidTenantId } from './tenant-db.mjs';

export const EVENT_CHANNEL_PREFIX = 'ng:events:';
export const EVENT_PATTERN = `${EVENT_CHANNEL_PREFIX}*`;

/**
 * Strips any raw tool arguments, credentials, or sensitive fields from SSE events.
 * Only explicitly allowlisted summary fields may ever cross the event stream.
 * @param {string} tenantId
 * @param {Record<string, unknown>} raw
 */
export function sanitizeStreamEvent(tenantId, raw) {
  const tid = assertValidTenantId(tenantId);
  const safe = {
    id: typeof raw.id === 'string' && raw.id ? raw.id : `evt_${crypto.randomUUID()}`,
    type: String(raw.type || 'gateway.event').slice(0, 64),
    tenantId: tid,
    ts: typeof raw.ts === 'string' ? raw.ts : new Date().toISOString(),
  };
  const allowedKeys = [
    'decision',
    'riskLevel',
    'serverId',
    'toolName',
    'agentId',
    'sessionId',
    'approvalId',
    'auditId',
    'status',
    'latencyMs',
    'redactionCount',
    'quarantined',
    'actorId',
  ];
  for (const key of allowedKeys) {
    if (raw[key] !== undefined && raw[key] !== null) {
      const val = raw[key];
      if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
        safe[key] = typeof val === 'string' ? val.slice(0, 128) : val;
      }
    }
  }
  return safe;
}

/**
 * Tenant-isolated real-time SSE event broker backed by Redis pub/sub (`ng:events:<tenantId>`).
 * Features:
 * - Strictly zero cross-tenant delivery (channel + tenantId match check)
 * - No raw tool arguments or secrets in events
 * - Ring buffer per tenant for `Last-Event-ID` reconnect replay
 * - Per-tenant concurrent connection cap
 */
export class EventStreamBroker {
  /**
   * @param {{
   *   redisPub?: { publish?: (ch: string, msg: string) => Promise<unknown> } | null;
   *   redisSub?: { psubscribe?: (p: string) => Promise<unknown>; punsubscribe?: (p: string) => Promise<unknown>; on?: (ev: string, fn: (...args: any[]) => void) => void; off?: (ev: string, fn: (...args: any[]) => void) => void } | null;
   *   maxConnectionsPerTenant?: number;
   *   bufferSize?: number;
   * }} [opts]
   */
  constructor(opts = {}) {
    this.redisPub = opts.redisPub || null;
    this.redisSub = opts.redisSub || null;
    this.maxConnectionsPerTenant = Math.max(Number(opts.maxConnectionsPerTenant) || 10, 1);
    this.bufferSize = Math.max(Number(opts.bufferSize) || 100, 10);
    /** @type {Map<string, Set<(evt: any) => void>>} */
    this.subscribers = new Map();
    /** @type {Map<string, any[]>} */
    this.buffers = new Map();
    this._started = false;
    this._onPMessage = (_pattern, channel, message) => {
      if (!String(channel).startsWith(EVENT_CHANNEL_PREFIX)) return;
      const channelTenantId = String(channel).slice(EVENT_CHANNEL_PREFIX.length);
      try {
        const parsed = JSON.parse(String(message || '{}'));
        if (parsed.tenantId !== channelTenantId) return; // Defense-in-depth mismatch drop
        const safe = sanitizeStreamEvent(channelTenantId, parsed);
        this._recordAndFanout(channelTenantId, safe);
      } catch {}
    };
  }

  async start() {
    if (this._started) return;
    if (this.redisSub && typeof this.redisSub.psubscribe === 'function' && typeof this.redisSub.on === 'function') {
      this.redisSub.on('pmessage', this._onPMessage);
      await this.redisSub.psubscribe(EVENT_PATTERN);
      this._started = true;
    }
  }

  async stop() {
    if (this._started && this.redisSub) {
      if (typeof this.redisSub.off === 'function') {
        this.redisSub.off('pmessage', this._onPMessage);
      }
      if (typeof this.redisSub.punsubscribe === 'function') {
        await this.redisSub.punsubscribe(EVENT_PATTERN).catch(() => {});
      }
    }
    this._started = false;
    this.subscribers.clear();
  }

  /** @param {string} tenantId @param {Record<string, unknown>} rawEvent */
  async publish(tenantId, rawEvent) {
    const tid = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);
    const event = sanitizeStreamEvent(tid, rawEvent);
    if (this.redisPub && typeof this.redisPub.publish === 'function') {
      await this.redisPub.publish(`${EVENT_CHANNEL_PREFIX}${tid}`, JSON.stringify(event));
      // If no Redis subscriber is attached locally (e.g. mocked pub), still deliver in-process
      if (!this._started) {
        this._recordAndFanout(tid, event);
      }
    } else {
      this._recordAndFanout(tid, event);
    }
    return event;
  }

  /**
   * @param {string} tenantId
   * @param {(evt: any) => void} listener
   * @param {{ lastEventId?: string | null }} [opts]
   */
  subscribe(tenantId, listener, opts = {}) {
    const tid = assertValidTenantId(tenantId);
    if (!this.subscribers.has(tid)) {
      this.subscribers.set(tid, new Set());
    }
    const set = /** @type {Set<(evt: any) => void>} */ (this.subscribers.get(tid));
    if (set.size >= this.maxConnectionsPerTenant) {
      return { ok: false, error: 'Too many active SSE connections for tenant' };
    }
    set.add(listener);

    // Replay missed events strictly within this tenant's buffer
    const replay = [];
    if (opts.lastEventId) {
      const buf = this.buffers.get(tid) || [];
      const idx = buf.findIndex((e) => e.id === opts.lastEventId);
      if (idx >= 0) {
        replay.push(...buf.slice(idx + 1));
      }
    }

    return {
      ok: true,
      replay,
      unsubscribe: () => {
        set.delete(listener);
        if (set.size === 0) this.subscribers.delete(tid);
      },
    };
  }

  /** @param {string} tenantId */
  connectionCount(tenantId) {
    return this.subscribers.get(tenantId)?.size || 0;
  }

  /** @param {string} tenantId @param {any} event */
  _recordAndFanout(tenantId, event) {
    if (!this.buffers.has(tenantId)) {
      this.buffers.set(tenantId, []);
    }
    const buf = /** @type {any[]} */ (this.buffers.get(tenantId));
    if (!buf.some((e) => e.id === event.id)) {
      buf.push(event);
      if (buf.length > this.bufferSize) buf.splice(0, buf.length - this.bufferSize);
    }
    const set = this.subscribers.get(tenantId);
    if (!set) return;
    for (const listener of set) {
      try {
        listener(event);
      } catch {}
    }
  }
}
