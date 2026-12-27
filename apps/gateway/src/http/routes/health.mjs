import crypto from 'node:crypto';
import { extractBearerToken } from '../../auth.mjs';

/**
 * Registers health, readiness, and Prometheus metrics routes.
 * @param {import('fastify').FastifyInstance} app
 * @param {object} ctx
 */
export async function registerHealthRoutes(app, ctx) {
  const { config, policy, authenticator, upstreamManager, backends, auditStore, rateLimiter, metrics } = ctx;

  // Liveness probe (fast, zero external dependency calls)
  app.get('/healthz', async () => ({ status: 'ok' }));

  // Readiness probe (verifies PostgreSQL + Redis when configured)
  app.get('/readyz', async (_req, reply) => {
    const checks = { postgres: 'skipped', redis: 'skipped' };
    let ready = true;

    if (backends.auditStore === 'postgres' && typeof auditStore?.ping === 'function') {
      try {
        await auditStore.ping();
        checks.postgres = 'ok';
      } catch {
        checks.postgres = 'error';
        ready = false;
      }
    }
    if (backends.rateLimiter === 'redis' && typeof rateLimiter?.ping === 'function') {
      try {
        const ok = await rateLimiter.ping();
        checks.redis = ok ? 'ok' : 'error';
        if (!ok) ready = false;
      } catch {
        checks.redis = 'error';
        ready = false;
        metrics?.redisErrorsTotal.inc();
      }
    }
    return reply.code(ready ? 200 : 503).send({ status: ready ? 'ready' : 'not_ready', checks });
  });

  // Backward-compatible gateway health summary
  app.get('/api/health', async () => ({
    status: 'ok',
    policyVersion: policy.version,
    mode: config.upstreamMode,
    environment: config.nodeEnv,
    backends,
    upstreams: upstreamManager ? upstreamManager.status() : [],
    auth: {
      agentAuthConfigured: authenticator.hasAgentCredentials(),
      adminAuthConfigured: authenticator.hasAdminCredentials(),
      insecureDevAuth: !config.isProduction && config.allowInsecureDevAuth,
    },
  }));

  // Prometheus scrape endpoint (protected by METRICS_TOKEN or loopback-only when unset)
  app.get('/metrics', async (req, reply) => {
    const expectedToken = config.metricsToken || '';
    if (expectedToken) {
      const provided = extractBearerToken(req.headers?.authorization) || '';
      const a = Buffer.from(provided);
      const b = Buffer.from(expectedToken);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return reply.code(401).send({ error: 'Unauthorized: invalid or missing metrics token' });
      }
    } else {
      const ip = String(req.ip || req.socket?.remoteAddress || '');
      const isLoopback = ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1' || ip === '';
      if (!isLoopback && config.isProduction) {
        return reply.code(403).send({ error: 'Forbidden: /metrics requires METRICS_TOKEN or loopback access' });
      }
    }
    const text = await metrics.register.metrics();
    return reply.header('Content-Type', metrics.register.contentType).send(text);
  });
}
