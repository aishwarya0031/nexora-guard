import { buildOpenApiSpec } from '../openapi.mjs';
import { requireAdminAuth } from '../auth-helpers.mjs';
import { DEFAULT_TENANT_ID } from '../../tenant-db.mjs';

/**
 * Registers OpenAPI 3.1 spec (`GET /openapi.json`) and tenant-scoped live SSE
 * event stream (`GET /v1/events`).
 * @param {import('fastify').FastifyInstance} app
 * @param {object} ctx
 */
export async function registerEventRoutes(app, ctx) {
  const { config, authenticator, tenantStore, eventBroker } = ctx;

  app.get('/openapi.json', async () => {
    return buildOpenApiSpec();
  });

  app.get('/v1/events', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'viewer',
      skipCsrf: true,
    });
    if (!principal) return;
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    const lastEventId =
      typeof req.headers['last-event-id'] === 'string'
        ? req.headers['last-event-id'].trim()
        : null;

    if (!eventBroker) {
      return reply.code(503).send({ error: 'Event stream unavailable' });
    }

    const rawRes = reply.raw;
    const writeEvent = (evt) => {
      rawRes.write(`id: ${evt.id}\n`);
      rawRes.write(`event: ${evt.type}\n`);
      rawRes.write(`data: ${JSON.stringify(evt)}\n\n`);
    };

    const sub = eventBroker.subscribe(tenantId, writeEvent, { lastEventId });
    if (!sub.ok) {
      return reply.code(429).send({ error: sub.error });
    }

    // Take over raw response so Fastify does not auto-close the SSE stream.
    reply.hijack();
    const origin = req.headers.origin;
    const corsHeaders =
      origin && Array.isArray(config.allowedOrigins) && config.allowedOrigins.includes(origin)
        ? {
            'Access-Control-Allow-Origin': origin,
            'Access-Control-Allow-Credentials': 'true',
          }
        : {};
    rawRes.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
      'X-Content-Type-Options': 'nosniff',
      ...corsHeaders,
    });
    rawRes.write(`: connected tenant=${tenantId}\n\n`);
    for (const missed of sub.replay) {
      writeEvent(missed);
    }

    const heartbeat = setInterval(() => {
      try {
        rawRes.write(': ping\n\n');
      } catch {}
    }, 15_000);
    heartbeat.unref?.();

    const cleanup = () => {
      clearInterval(heartbeat);
      sub.unsubscribe();
    };
    req.raw.on('close', cleanup);
    req.raw.on('error', cleanup);
  });
}
