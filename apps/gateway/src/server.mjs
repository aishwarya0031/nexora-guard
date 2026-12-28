import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { loadConfig, loadPolicyFromFile, validateConfig } from './config.mjs';
import { TokenAuthenticator } from './auth.mjs';
import { PolicyEngine } from './policy.mjs';
import { SecurityGateway } from './gateway.mjs';
import { createRuntimeStores } from './stores.mjs';
import { McpUpstreamManager } from './mcp-client.mjs';
import { PolicySyncCoordinator } from './policy-sync.mjs';
import { WebhookDeliveryWorker, buildApprovalWebhookPayload } from './webhooks.mjs';
import { AuditCheckpointWorker } from './audit-checkpoints.mjs';
import { InMemoryUsageMeter, RedisPostgresUsageMeter } from './billing.mjs';
import { createCompositeScanner, createExternalClassifierScanner, createRegexScanner } from './scanners/index.mjs';
import { createFastifyApp } from './http/app.mjs';
import { createMetricsRegistry } from './http/metrics.mjs';
import { decodeRouteParam } from './http/auth-helpers.mjs';

export { decodeRouteParam, createFastifyApp };

/**
 * Backward-compatible synchronous `http.Server` wrapper backed by Fastify.
 * Existing unit/integration tests invoke `server.emit('request', req, res)` synchronously,
 * so this wrapper awaits `app.ready()` transparently before delegating to Fastify's router.
 *
 * @param {object} deps
 * @param {any} deps.config
 * @param {import('./types.d.ts').PolicyConfig} deps.policy
 * @param {PolicyEngine} deps.policyEngine
 * @param {TokenAuthenticator} deps.authenticator
 * @param {any} deps.auditStore
 * @param {any} deps.approvalInbox
 * @param {any} deps.sessionRecorder
 * @param {SecurityGateway} deps.gateway
 * @param {McpUpstreamManager | null} [deps.upstreamManager]
 * @param {any} [deps.agentRegistry]
 * @param {any} [deps.policyStore]
 * @param {any} [deps.policySync]
 * @param {any} [deps.pgPool]
 * @param {Record<string, string>} [deps.backends]
 */
export function createGatewayServer(deps) {
  const app = createFastifyApp(deps);
  const readyPromise = Promise.resolve(app.ready());
  const server = http.createServer(async (req, res) => {
    try {
      await readyPromise;
      const isRealHttpRes =
        typeof res.getHeader === 'function' && typeof res.hasHeader === 'function';
      if (isRealHttpRes) {
        app.routing(req, res);
        return;
      }

      // Support minimal mock { setHeader, writeHead, end } objects used in unit tests
      // via Fastify's official `app.inject()` so every request still traverses the full
      // Fastify pipeline (hooks, CORS, zod schemas, error handlers, security headers).
      // Guard raw percent-encoded traversal / malformed encoding BEFORE light-my-request normalizes URL.
      const rawUrl = String(req.url || '/');
      const rawPathname = rawUrl.split('?')[0];
      let malformedEncoding = false;
      try {
        decodeURIComponent(rawPathname);
      } catch {
        malformedEncoding = true;
      }
      if (malformedEncoding || /%2e%2e|%2f|%5c|%00|\.\./i.test(rawPathname) || /%00|\0/.test(rawUrl)) {
        res.setHeader('Content-Type', 'application/json');
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            error: malformedEncoding
              ? 'Malformed percent-encoded request path'
              : 'Invalid characters or traversal sequence in request path',
          })
        );
        return;
      }

      const chunks = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const payload = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
      const injected = await app.inject({
        method: /** @type {any} */ (req.method || 'GET'),
        url: rawUrl,
        headers: req.headers || {},
        ...(payload ? { payload } : {}),
      });
      for (const [k, v] of Object.entries(injected.headers)) {
        if (v !== undefined) res.setHeader(k, v);
      }
      res.writeHead(injected.statusCode, injected.headers);
      res.end(injected.body);
    } catch {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Internal gateway error' }));
    }
  });
  server.headersTimeout = 15_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 5_000;
  return server;
}

async function startServer() {
  const config = loadConfig();
  validateConfig(config);

  const policy = loadPolicyFromFile(config.policyPath);
  const policyEngine = new PolicyEngine(policy);
  const authenticator = new TokenAuthenticator({
    agentCredentials: config.agentCredentials,
    adminCredentials: config.adminCredentials,
  });

  if (!config.isProduction && config.allowInsecureDevAuth) {
    console.warn(
      'WARNING: ALLOW_INSECURE_DEV_AUTH=true is active. Never use this setting outside local development.'
    );
  }
  if (config.agentCredentials.length > 0) {
    console.warn(
      'DEPRECATION: Static env agent tokens (GATEWAY_AGENT_TOKEN*) are deprecated; migrate to database-managed ngk_live_* API keys.'
    );
  }

  const stores = await createRuntimeStores(config);
  /** @type {McpUpstreamManager | null} */
  let upstreamManager = null;
  if (config.upstreamMode === 'mcp' || config.mcpUpstreamServers.length > 0) {
    upstreamManager = new McpUpstreamManager(config.mcpUpstreamServers, {
      defaultTimeoutMs: config.mcpRequestTimeoutMs,
      maxResponseBytes: config.mcpMaxResponseBytes,
      maxToolsPerServer: config.mcpMaxToolsPerServer,
    });
    const discovered = await upstreamManager.connectAll();
    console.log(
      `Connected to ${config.mcpUpstreamServers.length} upstream MCP server(s); discovered ${discovered.length} tool(s).`
    );
  }

  const policySync = new PolicySyncCoordinator({
    policyEngine,
    policyStore: stores.policyStore,
    redisPub: stores.redisClient,
    redisSub: stores.redisSubClient,
    pollIntervalMs: 30_000,
  });
  await policySync.start();

  const metrics = createMetricsRegistry({
    getPoolStats: () =>
      stores.pgPool
        ? {
            total: Number(stores.pgPool.totalCount || 0),
            idle: Number(stores.pgPool.idleCount || 0),
            waiting: Number(stores.pgPool.waitingCount || 0),
          }
        : null,
  });

  // Instrument audit append latency without mutating audit.mjs hashing/chain logic.
  const origAppend = stores.auditStore.append.bind(stores.auditStore);
  stores.auditStore.append = async (entry, options) => {
    const t0 = performance.now();
    try {
      return await origAppend(entry, options);
    } finally {
      metrics.auditAppendSeconds.observe((performance.now() - t0) / 1000);
    }
  };

  const contentScanner = config.classifierUrl
    ? createCompositeScanner([
        createRegexScanner(),
        createExternalClassifierScanner({
          url: config.classifierUrl,
          timeoutMs: config.classifierTimeoutMs,
          failMode: config.classifierFailMode === 'open' ? 'open' : 'closed',
          apiKey: config.classifierApiKey || undefined,
        }),
      ])
    : null;

  const gateway = new SecurityGateway({
    policyEngine,
    rateLimiter: stores.rateLimiter,
    auditStore: stores.auditStore,
    approvalInbox: stores.approvalInbox,
    sessionRecorder: stores.sessionRecorder,
    contentScanner,
    onApprovalEvent: async ({ tenantId, type, approval }) => {
      const payload = buildApprovalWebhookPayload(approval, config.webhookDashboardUrl);
      await stores.webhookStore.enqueueEvent(tenantId, type, payload, {
        idempotencyKey: `${approval.id}:${approval.status}`,
      });
      await stores.eventBroker?.publish(tenantId, {
        type: 'approval.created',
        approvalId: approval.id,
        status: approval.status,
        agentId: approval.agentId,
        serverId: approval.serverId,
        toolName: approval.toolName,
        riskLevel: approval.riskLevel,
      });
    },
  });
  if (upstreamManager) {
    gateway.setDefaultUpstreamExecutor(upstreamManager.createGatewayExecutor(gateway));
  }

  const webhookWorker = config.webhookWorkerEnabled
    ? new WebhookDeliveryWorker({
        webhookStore: stores.webhookStore,
        intervalMs: config.webhookWorkerIntervalMs,
        timeoutMs: config.webhookTimeoutMs,
        ssrfAllowlist: config.ssrfAllowlistHosts || [],
        allowHttp: !config.isProduction,
        onError: (err, tenantId) => {
          console.error(
            JSON.stringify({
              level: 'error',
              msg: 'webhook_worker_error',
              tenantId: tenantId || null,
              error: err instanceof Error ? err.message : 'unknown error',
            })
          );
        },
      })
    : null;
  webhookWorker?.start();

  const checkpointWorker =
    process.env.AUDIT_CHECKPOINT_WORKER_ENABLED !== 'false' && stores.checkpointSigner?.canSign
      ? new AuditCheckpointWorker({
          checkpointStore: stores.checkpointStore,
          auditStore: stores.auditStore,
          signer: stores.checkpointSigner,
          intervalMs: config.auditCheckpointIntervalMs,
          onError: (err, tenantId) => {
            console.error(
              JSON.stringify({
                level: 'error',
                msg: 'audit_checkpoint_worker_error',
                tenantId: tenantId || null,
                error: err instanceof Error ? err.message : 'unknown error',
              })
            );
          },
        })
      : null;
  checkpointWorker?.start();

  const usageMeter = stores.pgPool
    ? new RedisPostgresUsageMeter({
        redis: stores.redisClient,
        pool: stores.pgPool,
        planLimits: { free: config.planLimitFree, team: config.planLimitTeam },
      })
    : new InMemoryUsageMeter({ free: config.planLimitFree, team: config.planLimitTeam });

  const app = createFastifyApp({
    config,
    policy,
    policyEngine,
    authenticator,
    auditStore: stores.auditStore,
    approvalInbox: stores.approvalInbox,
    sessionRecorder: stores.sessionRecorder,
    gateway,
    upstreamManager,
    agentRegistry: stores.agentRegistry,
    policyStore: stores.policyStore,
    tenantStore: stores.tenantStore,
    toolPinStore: stores.toolPinStore,
    webhookStore: stores.webhookStore,
    checkpointStore: stores.checkpointStore,
    checkpointSigner: stores.checkpointSigner,
    accountFlowStore: stores.accountFlowStore,
    loginThrottle: stores.loginThrottle,
    emailSender: stores.emailSender,
    eventBroker: stores.eventBroker,
    usageMeter,
    policySync,
    pgPool: stores.pgPool,
    redisClient: stores.redisClient,
    rateLimiter: stores.rateLimiter,
    backends: stores.backends,
    metrics,
  });

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    const forceTimer = setTimeout(() => process.exit(1), 10_000);
    forceTimer.unref?.();

    await webhookWorker?.stop().catch(() => {});
    await checkpointWorker?.stop().catch(() => {});
    await policySync.stop().catch(() => {});
    await app.close().catch(() => {});
    if (upstreamManager) {
      await upstreamManager.closeAll().catch(() => {});
    }
    await stores.close().catch(() => {});
    clearTimeout(forceTimer);
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  await app.listen({ port: config.port, host: config.host });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startServer().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
