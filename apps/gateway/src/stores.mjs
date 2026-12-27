import { InMemoryAuditStore, JsonlAuditStore, PostgresAuditStore } from './audit.mjs';
import { ApprovalInbox, PostgresApprovalInbox } from './approvals.mjs';
import { InMemoryRateLimiter, RedisRateLimiter } from './rate-limiter.mjs';
import { PostgresSessionRecorder, SessionRecorder } from './replay.mjs';
import { InMemoryAgentRegistry, PostgresAgentRegistry } from './agents.mjs';
import { InMemoryPolicyStore, PostgresPolicyStore } from './policy-store.mjs';
import { InMemoryTenantStore, PostgresTenantStore } from './tenancy.mjs';
import { InMemoryAccountFlowStore, PostgresAccountFlowStore } from './account-flows.mjs';
import { LoginAttemptThrottle } from './login-throttle.mjs';
import { EventStreamBroker } from './events.mjs';
import { createEmailSender } from './email.mjs';
import { InMemoryToolPinStore, PostgresToolPinStore } from './tool-pins.mjs';
import { InMemoryWebhookStore, PostgresWebhookStore } from './webhooks.mjs';
import {
  InMemoryAuditCheckpointStore,
  PostgresAuditCheckpointStore,
  createAuditCheckpointSigner,
} from './audit-checkpoints.mjs';
import { createSecretBox } from './secrets.mjs';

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
  let redisSubClient = null;

  /** @type {InMemoryAuditStore | JsonlAuditStore | PostgresAuditStore} */
  let auditStore;
  /** @type {ApprovalInbox | PostgresApprovalInbox} */
  let approvalInbox;
  /** @type {InMemoryRateLimiter | RedisRateLimiter} */
  let rateLimiter;
  /** @type {SessionRecorder | PostgresSessionRecorder} */
  let sessionRecorder;
  /** @type {InMemoryAgentRegistry | PostgresAgentRegistry} */
  let agentRegistry;
  /** @type {InMemoryPolicyStore | PostgresPolicyStore} */
  let policyStore;
  /** @type {InMemoryTenantStore | PostgresTenantStore} */
  let tenantStore;
  /** @type {InMemoryToolPinStore | PostgresToolPinStore} */
  let toolPinStore;
  /** @type {InMemoryWebhookStore | PostgresWebhookStore} */
  let webhookStore;
  /** @type {InMemoryAuditCheckpointStore | PostgresAuditCheckpointStore} */
  let checkpointStore;
  /** @type {InMemoryAccountFlowStore | PostgresAccountFlowStore} */
  let accountFlowStore;
  /** @type {EventStreamBroker} */
  let eventBroker;
  const emailSender = createEmailSender({
    driver: config.emailDriver || 'console',
    from: config.emailFrom,
    resendApiKey: config.resendApiKey,
  });
  const secretBox = createSecretBox(config.credentialsEncryptionKey || '');
  const checkpointSigner = createAuditCheckpointSigner({
    keyId: config.auditSigningKeyId || 'k1',
    privateKeyPem: config.auditSigningPrivateKeyPem || '',
    verifyPublicKeys: config.auditVerifyPublicKeys || {},
  });

  let auditBackend = 'in_memory';
  let approvalBackend = 'in_memory';
  let rateLimitBackend = 'in_memory';
  let sessionTraceBackend = 'in_memory';
  let agentRegistryBackend = 'in_memory';
  let policyStoreBackend = 'in_memory';
  let tenantStoreBackend = 'in_memory';

  try {
    if (config.databaseUrl) {
      if (overrides.pgFactory) {
        pgPool = await overrides.pgFactory(config.databaseUrl);
      } else {
        const pgModule = await import('pg');
        const Pool = pgModule.default?.Pool || pgModule.Pool;
        const ssl =
          config.pgSsl === 'require' || config.pgSsl === 'verify-full'
            ? { rejectUnauthorized: config.pgSsl === 'verify-full' }
            : config.isProduction && config.pgSsl !== 'disable'
              ? { rejectUnauthorized: false }
              : undefined;
        pgPool = new Pool({
          connectionString: config.databaseUrl,
          max: config.pgPoolMax || 20,
          idleTimeoutMillis: config.pgIdleTimeoutMs || 30_000,
          connectionTimeoutMillis: config.pgConnectTimeoutMs || 5_000,
          statement_timeout: config.pgStatementTimeoutMs || 15_000,
          application_name: 'nexora-guard-gateway',
          ...(ssl ? { ssl } : {}),
        });
      }
      auditStore = new PostgresAuditStore(pgPool);
      approvalInbox = new PostgresApprovalInbox(pgPool, { ttlMs: config.approvalTtlMs });
      sessionRecorder = new PostgresSessionRecorder(pgPool);
      agentRegistry = new PostgresAgentRegistry(pgPool, { apiKeyPepper: config.apiKeyPepper || '' });
      policyStore = new PostgresPolicyStore(pgPool);
      tenantStore = new PostgresTenantStore(pgPool);
      toolPinStore = new PostgresToolPinStore(pgPool);
      webhookStore = new PostgresWebhookStore(pgPool, secretBox);
      checkpointStore = new PostgresAuditCheckpointStore(pgPool);
      accountFlowStore = new PostgresAccountFlowStore(pgPool);
      await auditStore.ping();
      auditBackend = 'postgres';
      approvalBackend = 'postgres';
      sessionTraceBackend = 'postgres';
      agentRegistryBackend = 'postgres';
      policyStoreBackend = 'postgres';
      tenantStoreBackend = 'postgres';
    } else if (config.requirePersistence) {
      throw new Error('DATABASE_URL is required in persistent/production mode');
    } else {
      auditStore = config.auditFilePath
        ? new JsonlAuditStore(config.auditFilePath)
        : new InMemoryAuditStore();
      auditBackend = config.auditFilePath ? 'jsonl' : 'in_memory';
      approvalInbox = new ApprovalInbox({ ttlMs: config.approvalTtlMs });
      sessionRecorder = new SessionRecorder();
      agentRegistry = new InMemoryAgentRegistry();
      policyStore = new InMemoryPolicyStore();
      tenantStore = new InMemoryTenantStore();
      toolPinStore = new InMemoryToolPinStore();
      webhookStore = new InMemoryWebhookStore();
      checkpointStore = new InMemoryAuditCheckpointStore();
      accountFlowStore = new InMemoryAccountFlowStore(tenantStore);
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
      // Dedicated subscriber connection for pub/sub (ng:auth:invalidate, ng:policy:changed).
      if (typeof redisClient.duplicate === 'function') {
        redisSubClient = redisClient.duplicate();
      }
      if (agentRegistry instanceof PostgresAgentRegistry) {
        agentRegistry.attachRedis(redisClient, redisSubClient);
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

  eventBroker = new EventStreamBroker({
    redisPub: redisClient,
    redisSub: redisSubClient,
    maxConnectionsPerTenant: config.maxSseConnectionsPerTenant || 10,
  });
  const loginThrottle = new LoginAttemptThrottle({
    redisClient,
    accountCeiling: config.loginAccountCeiling || 20,
  });
  await eventBroker.start();

  async function close() {
    await eventBroker.stop().catch(() => {});
    if (agentRegistry instanceof PostgresAgentRegistry) {
      await agentRegistry.detachRedis().catch(() => {});
    }
    if (redisSubClient && typeof redisSubClient.quit === 'function') {
      await redisSubClient.quit().catch(() => {});
    }
    if (redisClient && typeof redisClient.quit === 'function') {
      await redisClient.quit();
    }
    if (pgPool && typeof pgPool.end === 'function') {
      await pgPool.end();
    }
  }

  return {
    pgPool,
    redisClient,
    redisSubClient,
    auditStore,
    approvalInbox,
    rateLimiter,
    sessionRecorder,
    agentRegistry,
    policyStore,
    tenantStore,
    toolPinStore,
    webhookStore,
    checkpointStore,
    checkpointSigner,
    accountFlowStore,
    loginThrottle,
    emailSender,
    eventBroker,
    secretBox,
    backends: {
      auditStore: auditBackend,
      approvalInbox: approvalBackend,
      rateLimiter: rateLimitBackend,
      sessionRecorder: sessionTraceBackend,
      agentRegistry: agentRegistryBackend,
      policyStore: policyStoreBackend,
      tenantStore: tenantStoreBackend,
    },
    close,
  };
}
