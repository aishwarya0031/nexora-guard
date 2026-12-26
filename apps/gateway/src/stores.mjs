import { InMemoryAuditStore, JsonlAuditStore, PostgresAuditStore } from './audit.mjs';
import { ApprovalInbox, PostgresApprovalInbox } from './approvals.mjs';
import { InMemoryRateLimiter, RedisRateLimiter } from './rate-limiter.mjs';
import { PostgresSessionRecorder, SessionRecorder } from './replay.mjs';

/**
 * Initializes runtime persistence and rate-limiting backends from config.
 *
 * Security invariant:
 * - If DATABASE_URL or REDIS_URL is configured (or required in production),
 *   startup FAILS CLOSED when the driver cannot be loaded or connectivity fails.
 *   Never silently fall back to in-memory stores.
 *
 * @param {ReturnType<import('./config.mjs').loadConfig>} config
 * @param {{ pgFactory?: (url: string) => Promise<any>; redisFactory?: (url: string) => Promise<any> }} [overrides]
 */
export async function createRuntimeStores(config, overrides = {}) {
  let pgPool = null;
  let redisClient = null;

  /** @type {InMemoryAuditStore | JsonlAuditStore | PostgresAuditStore} */
  let auditStore;
  /** @type {ApprovalInbox | PostgresApprovalInbox} */
  let approvalInbox;
  /** @type {InMemoryRateLimiter | RedisRateLimiter} */
  let rateLimiter;
  /** @type {SessionRecorder | PostgresSessionRecorder} */
  let sessionRecorder;

  let auditBackend = 'in_memory';
  let approvalBackend = 'in_memory';
  let rateLimitBackend = 'in_memory';
  let sessionTraceBackend = 'in_memory';

  try {
    if (config.databaseUrl) {
      if (overrides.pgFactory) {
        pgPool = await overrides.pgFactory(config.databaseUrl);
      } else {
        const pgModule = await import('pg');
        const Pool = pgModule.default?.Pool || pgModule.Pool;
        pgPool = new Pool({ connectionString: config.databaseUrl });
      }
      auditStore = new PostgresAuditStore(pgPool);
      approvalInbox = new PostgresApprovalInbox(pgPool, { ttlMs: config.approvalTtlMs });
      sessionRecorder = new PostgresSessionRecorder(pgPool);
      await auditStore.ping();
      auditBackend = 'postgres';
      approvalBackend = 'postgres';
      sessionTraceBackend = 'postgres';
    } else if (config.requirePersistence) {
      throw new Error('DATABASE_URL is required in persistent/production mode');
    } else {
      auditStore = config.auditFilePath
        ? new JsonlAuditStore(config.auditFilePath)
        : new InMemoryAuditStore();
      auditBackend = config.auditFilePath ? 'jsonl' : 'in_memory';
      approvalInbox = new ApprovalInbox({ ttlMs: config.approvalTtlMs });
      sessionRecorder = new SessionRecorder();
    }

    if (config.redisUrl) {
      if (overrides.redisFactory) {
        redisClient = await overrides.redisFactory(config.redisUrl);
      } else {
        const redisModule = await import('ioredis');
        const RedisCtor = /** @type {typeof import('ioredis').Redis} */ (
          typeof redisModule.default === 'function' ? redisModule.default : redisModule.Redis
        );
        redisClient = new RedisCtor(config.redisUrl, {
          lazyConnect: false,
          maxRetriesPerRequest: 2,
          enableReadyCheck: true,
        });
      }
      rateLimiter = new RedisRateLimiter(redisClient);
      const ok = await rateLimiter.ping();
      if (!ok) {
        throw new Error('Redis PING did not return PONG');
      }
      rateLimitBackend = 'redis';
    } else if (config.requirePersistence) {
      throw new Error('REDIS_URL is required in persistent/production mode');
    } else {
      rateLimiter = new InMemoryRateLimiter();
    }
  } catch (err) {
    // Clean up partially opened handles before failing startup.
    if (redisClient && typeof redisClient.quit === 'function') {
      await redisClient.quit().catch(() => {});
    }
    if (pgPool && typeof pgPool.end === 'function') {
      await pgPool.end().catch(() => {});
    }
    throw err;
  }

  async function close() {
    if (redisClient && typeof redisClient.quit === 'function') {
      await redisClient.quit();
    }
    if (pgPool && typeof pgPool.end === 'function') {
      await pgPool.end();
    }
  }

  return {
    auditStore,
    approvalInbox,
    rateLimiter,
    sessionRecorder,
    backends: {
      auditStore: auditBackend,
      approvalInbox: approvalBackend,
      rateLimiter: rateLimitBackend,
      sessionRecorder: sessionTraceBackend,
    },
    close,
  };
}
