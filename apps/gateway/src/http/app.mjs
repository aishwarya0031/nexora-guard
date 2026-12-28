import crypto from 'node:crypto';
import Fastify from 'fastify';
import cors from '@fastify/cors';
import rateLimit from '@fastify/rate-limit';
import { ZodError } from 'zod';
import { ApprovalError } from '../approvals.mjs';
import { McpUpstreamError } from '../mcp-client.mjs';
import { SessionOwnershipError } from '../replay.mjs';
import { InMemoryAgentRegistry, RegistryError } from '../agents.mjs';
import { InMemoryPolicyStore } from '../policy-store.mjs';
import { InMemoryTenantStore, TenancyError } from '../tenancy.mjs';
import { InMemoryToolPinStore } from '../tool-pins.mjs';
import { InMemoryWebhookStore } from '../webhooks.mjs';
import { InMemoryAuditCheckpointStore, createAuditCheckpointSigner } from '../audit-checkpoints.mjs';
import { InMemoryAccountFlowStore } from '../account-flows.mjs';
import { LoginAttemptThrottle } from '../login-throttle.mjs';
import { EventStreamBroker } from '../events.mjs';
import { createEmailSender } from '../email.mjs';
import { SsrfBlockedError } from '../ssrf.mjs';
import { SecretsError } from '../secrets.mjs';
import { HttpError } from './auth-helpers.mjs';
import { createLogger } from './logger.mjs';
import { createMetricsRegistry } from './metrics.mjs';
import { registerHealthRoutes } from './routes/health.mjs';
import { registerAuthRoutes } from './routes/auth.mjs';
import { registerTenantRoutes } from './routes/tenants.mjs';
import { registerMcpRoutes } from './routes/mcp.mjs';
import { registerRemoteMcpRoutes } from './routes/mcp-remote.mjs';
import { registerPhase2Routes } from './routes/phase2.mjs';
import { registerEventRoutes } from './routes/events.mjs';
import { InMemoryUsageMeter, StripeBillingClient } from '../billing.mjs';
import { registerBillingRoutes } from './routes/billing.mjs';
import { registerAdminRoutes } from './routes/admin.mjs';

/**
 * Builds a configured Fastify instance for NEXORA GUARD with:
 * - Structured pino JSON logging (with strict secret redaction)
 * - Request ID propagation (`X-Request-Id`)
 * - 1 MiB body limit + slowloris timeouts
 * - Strict CORS allowlist + security headers
 * - Central typed error mapping (preserving existing JSON shapes & status codes)
 * - Prometheus metrics (`GET /metrics`)
 *
 * @param {object} deps
 */
export function createFastifyApp(deps) {
  const {
    config,
    policy,
    policyEngine,
    authenticator,
    auditStore,
    approvalInbox,
    sessionRecorder,
    gateway,
    upstreamManager = null,
    agentRegistry = new InMemoryAgentRegistry(),
    policyStore = new InMemoryPolicyStore(),
    tenantStore = new InMemoryTenantStore(),
    toolPinStore = new InMemoryToolPinStore(),
    webhookStore = new InMemoryWebhookStore(),
    checkpointStore = new InMemoryAuditCheckpointStore(),
    checkpointSigner = createAuditCheckpointSigner({
      keyId: config.auditSigningKeyId || 'k1',
      privateKeyPem: config.auditSigningPrivateKeyPem || '',
      verifyPublicKeys: config.auditVerifyPublicKeys || {},
    }),
    accountFlowStore = new InMemoryAccountFlowStore(tenantStore),
    loginThrottle = new LoginAttemptThrottle({ accountCeiling: config.loginAccountCeiling || 20 }),
    captchaVerifier = null,
    emailSender = createEmailSender({ driver: 'console' }),
    eventBroker = new EventStreamBroker(),
    usageMeter = new InMemoryUsageMeter({ free: config.planLimitFree, team: config.planLimitTeam }),
    stripeClient = new StripeBillingClient({
      enabled: Boolean(config.stripeEnabled),
      secretKey: config.stripeSecretKey,
      webhookSecret: config.stripeWebhookSecret,
      prices: { team: config.stripePriceTeam, enterprise: config.stripePriceEnterprise },
    }),
    policySync = null,
    pgPool = null,
    redisClient = null,
    rateLimiter = gateway?.rateLimiter,
    backends = {
      auditStore: 'in_memory',
      approvalInbox: 'in_memory',
      rateLimiter: 'in_memory',
      sessionRecorder: 'in_memory',
      agentRegistry: 'in_memory',
      policyStore: 'in_memory',
      tenantStore: 'in_memory',
    },
    logger = createLogger({ enabled: config.nodeEnv !== 'test' && config.nodeEnv !== 'demo' }),
    metrics: providedMetrics = null,
  } = deps;

  const metrics =
    providedMetrics ||
    createMetricsRegistry({
      getPoolStats: () =>
        pgPool
          ? {
              total: Number(pgPool.totalCount || 0),
              idle: Number(pgPool.idleCount || 0),
              waiting: Number(pgPool.waitingCount || 0),
            }
          : null,
    });

  const app = Fastify({
    loggerInstance: /** @type {any} */ (logger),
    bodyLimit: 1024 * 1024,
    trustProxy: config.trustProxy === true,
    // Preserve raw percent-encoded path segments so route handlers can reject traversal/invalid encodings cleanly.
    routerOptions: { maxParamLength: 256, ignoreTrailingSlash: false },
    genReqId: (req) => {
      const incoming = req.headers['x-request-id'];
      if (typeof incoming === 'string' && /^[a-zA-Z0-9._-]{1,64}$/.test(incoming.trim())) {
        return incoming.trim();
      }
      return crypto.randomUUID();
    },
  });

  app.removeContentTypeParser('application/json');
  app.addContentTypeParser('application/json', { parseAs: 'string' }, (req, body, done) => {
    const text = typeof body === 'string' ? body.trim() : '';
    if (String(req.raw.url || '').startsWith('/webhooks/stripe')) {
      /** @type {any} */ (req).rawBody = typeof body === 'string' ? body : '';
    }
    if (!text) return done(null, {});
    try {
      done(null, JSON.parse(text));
    } catch {
      const err = new HttpError('Invalid JSON payload', 400);
      done(err, undefined);
    }
  });

  // Security headers + raw-path traversal/NUL/encoding guards BEFORE routing.
  app.addHook('onRequest', async (req, reply) => {
    reply.header('X-Request-Id', req.id);
    reply.header('Cache-Control', 'no-store');
    reply.header('X-Content-Type-Options', 'nosniff');

    const rawReqUrl = String(req.raw.url || '/');
    const rawPathname = rawReqUrl.split('?')[0];
    if (/%2e%2e|%2f|%5c|%00|\.\./i.test(rawPathname)) {
      return reply.code(400).send({ error: 'Invalid characters or traversal sequence in request path' });
    }
    if (/%00|\0/.test(rawReqUrl)) {
      return reply.code(400).send({ error: 'Invalid null byte in request URL' });
    }
    try {
      decodeURIComponent(rawPathname);
    } catch {
      return reply.code(400).send({ error: 'Malformed percent-encoded request path' });
    }
  });

  app.register(cors, {
    origin: (origin, cb) => {
      if (!origin) return cb(null, false);
      if (Array.isArray(config.allowedOrigins) && config.allowedOrigins.includes(origin)) {
        return cb(null, true);
      }
      return cb(null, false);
    },
    methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Request-Id', 'X-CSRF-Token', 'X-Tenant-Id'],
    exposedHeaders: ['X-Request-Id'],
    credentials: true,
  });

  // Opt-in per-route rate limiting (global: false) backed by Redis when configured
  // so limits apply consistently across horizontally scaled gateway replicas.
  const httpRateLimitRedis = redisClient || (rateLimiter && 'redis' in rateLimiter ? rateLimiter.redis : null);
  app.register(rateLimit, {
    global: false,
    skipOnError: false,
    ...(httpRateLimitRedis ? { redis: httpRateLimitRedis, nameSpace: 'nexora:rl:http:' } : {}),
    errorResponseBuilder: (_req, context) => ({
      statusCode: 429,
      error: 'Too Many Requests',
      message: `Rate limit exceeded; retry in ${context.after}.`,
    }),
  });

  app.setErrorHandler((err, _req, reply) => {
    const anyErr = /** @type {any} */ (err);
    if (
      err instanceof HttpError ||
      err instanceof ApprovalError ||
      err instanceof McpUpstreamError ||
      err instanceof SessionOwnershipError ||
      err instanceof RegistryError ||
      err instanceof TenancyError ||
      err instanceof SsrfBlockedError ||
      err instanceof SecretsError
    ) {
      return reply.code(err.statusCode).send({ error: err.message });
    }
    if (err instanceof ZodError) {
      return reply.code(400).send({ error: 'Invalid request payload' });
    }
    if (anyErr?.statusCode === 429) {
      return reply.code(429).send({
        error: anyErr.error || 'Too Many Requests',
        message: anyErr.message || 'Rate limit exceeded',
      });
    }
    if (anyErr?.statusCode === 413) {
      return reply.code(413).send({ error: 'Request body exceeds 1MB limit' });
    }
    if (anyErr?.statusCode === 415) {
      return reply.code(415).send({ error: 'Unsupported media type' });
    }
    if (anyErr?.statusCode === 400) {
      return reply.code(400).send({ error: anyErr.message || 'Bad request' });
    }
    return reply.code(500).send({ error: 'Internal gateway error' });
  });

  app.setNotFoundHandler((_req, reply) => {
    return reply.code(404).send({ error: 'Not found' });
  });

  const ctx = {
    config,
    policy,
    policyEngine,
    authenticator,
    auditStore,
    approvalInbox,
    sessionRecorder,
    gateway,
    upstreamManager,
    agentRegistry,
    policyStore,
    tenantStore,
    toolPinStore,
    webhookStore,
    checkpointStore,
    checkpointSigner,
    accountFlowStore,
    loginThrottle,
    captchaVerifier,
    emailSender,
    eventBroker,
    usageMeter,
    stripeClient,
    policySync,
    rateLimiter,
    backends,
    metrics,
  };

  app.register(async (instance) => {
    await registerHealthRoutes(instance, ctx);
    await registerAuthRoutes(instance, ctx);
    await registerTenantRoutes(instance, ctx);
    await registerPhase2Routes(instance, ctx);
    await registerEventRoutes(instance, ctx);
    await registerBillingRoutes(instance, ctx);
    await registerMcpRoutes(instance, ctx);
    await registerRemoteMcpRoutes(instance, ctx);
    instance.register(async (adminScope) => {
      await registerAdminRoutes(adminScope, ctx);
    });
  });

  // Protect against slowloris / hung HTTP connections.
  app.server.headersTimeout = 15_000;
  app.server.requestTimeout = 30_000;
  app.server.keepAliveTimeout = 5_000;

  return app;
}
