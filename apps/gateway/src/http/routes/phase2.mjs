import { z } from 'zod';
import { POLICY_TEMPLATES } from '../../policy-templates.mjs';
import { redactSensitiveData, scanForPromptInjection } from '../../guardrails.mjs';
import { assertSafeIdentifier, assertSafeServerId } from '../../mcp-client.mjs';
import { assertValidAgentId } from '../../agents.mjs';
import { assertSafeOutboundUrl } from '../../ssrf.mjs';
import { DEFAULT_TENANT_ID } from '../../tenant-db.mjs';
import { decodeRouteParam, requireAdminAuth } from '../auth-helpers.mjs';

const simulatePolicySchema = z.object({
  agentId: z.string().trim().min(1).max(64),
  serverId: z.string().trim().min(1).max(64),
  toolName: z.string().trim().min(1).max(64),
  args: z.record(z.string(), z.unknown()).optional(),
});

const createWebhookSchema = z.object({
  name: z.string().trim().min(1).max(120),
  url: z.string().url().max(2048),
  events: z.array(z.string().trim().min(1).max(64)).max(20).optional(),
});

/**
 * Registers Phase 2 MCP-native routes:
 * - Policy templates & full dry-run simulator (`/v1/policies/templates`, `/v1/policies/simulate`)
 * - Tool pinning review & approval (`/api/tools/pins`, `/api/tools/pins/:serverId/:toolName/approve`)
 * - Signed approval webhooks (`/api/webhooks`, `/api/webhooks/deliveries`)
 *
 * @param {import('fastify').FastifyInstance} app
 * @param {object} ctx
 */
export async function registerPhase2Routes(app, ctx) {
  const { config, policyEngine, authenticator, tenantStore, toolPinStore, webhookStore } = ctx;

  // --- Policy Templates & Simulator ---
  app.get('/v1/policies/templates', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'viewer',
    });
    if (!principal) return;
    return { templates: POLICY_TEMPLATES };
  });

  app.post('/v1/policies/simulate', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'viewer',
    });
    if (!principal) return;
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    const parsed = simulatePolicySchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid simulation payload' });

    const agentId = assertValidAgentId(parsed.data.agentId);
    assertSafeServerId(parsed.data.serverId);
    assertSafeIdentifier(parsed.data.toolName, 'toolName');
    const args = parsed.data.args ?? {};

    const evaluation = policyEngine.evaluate({
      tenantId,
      agentId,
      serverId: parsed.data.serverId,
      toolName: parsed.data.toolName,
    });
    const injectionFindings = scanForPromptInjection(args, 'args');
    const redaction = redactSensitiveData(args, 'args');
    const blockedByInputGuardrail = injectionFindings.some(
      (f) => f.action === 'quarantine' || f.severity === 'critical'
    );

    const predictedDecision =
      evaluation.action === 'deny'
        ? 'denied'
        : blockedByInputGuardrail
          ? 'blocked_guardrail'
          : evaluation.action === 'require_approval'
            ? 'pending_approval'
            : 'allowed';

    return {
      dryRun: true,
      executed: false,
      tenantId,
      request: { agentId, serverId: parsed.data.serverId, toolName: parsed.data.toolName },
      predictedDecision,
      policy: evaluation,
      guardrails: {
        blockedByInputGuardrail,
        injectionFindings: injectionFindings.map((f) => ({
          ruleId: f.ruleId,
          severity: f.severity,
          action: f.action,
          message: f.message,
        })),
        redactionSummary: redaction.summary,
        argsRedacted: redaction.redacted,
      },
    };
  });

  // --- Tool Pinning (rug-pull defense) ---
  app.get('/api/tools/pins', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'viewer',
    });
    if (!principal) return;
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    const q = /** @type {Record<string, string | undefined>} */ (req.query || {});
    return {
      pins: await toolPinStore.list(tenantId, {
        status: q.status || undefined,
        serverId: q.serverId || undefined,
      }),
    };
  });

  app.post('/api/tools/pins/:serverId/:toolName/approve', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'admin',
    });
    if (!principal) return;
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    const serverId = decodeRouteParam(String(/** @type {any} */ (req.params)?.serverId || ''), 'serverId');
    const toolName = decodeRouteParam(String(/** @type {any} */ (req.params)?.toolName || ''), 'toolName');
    const approved = await toolPinStore.approvePin(tenantId, serverId, toolName, principal.id);
    if (!approved) return reply.code(404).send({ error: 'Tool pin not found' });
    return { pin: approved };
  });

  // --- Approval Webhooks ---
  app.get('/api/webhooks', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'viewer',
    });
    if (!principal) return;
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    return { endpoints: await webhookStore.listEndpoints(tenantId) };
  });

  app.post('/api/webhooks', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'admin',
    });
    if (!principal) return;
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    const parsed = createWebhookSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid webhook payload' });

    await assertSafeOutboundUrl(parsed.data.url, {
      allowlist: config.ssrfAllowlistHosts || [],
      allowHttp: !config.isProduction,
    });
    const created = await webhookStore.createEndpoint(tenantId, parsed.data);
    return reply.code(201).send({
      ...created,
      warning: 'Save signingSecret now. It is stored encrypted and will not be returned again.',
    });
  });

  app.delete('/api/webhooks/:id', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'admin',
    });
    if (!principal) return;
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    const id = decodeRouteParam(String(/** @type {any} */ (req.params)?.id || ''), 'webhookId');
    const ok = await webhookStore.deleteEndpoint(tenantId, id);
    if (!ok) return reply.code(404).send({ error: 'Webhook endpoint not found' });
    return { deleted: true };
  });

  app.get('/api/webhooks/deliveries', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'viewer',
    });
    if (!principal) return;
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    return { deliveries: await webhookStore.listDeliveries(tenantId) };
  });
}
