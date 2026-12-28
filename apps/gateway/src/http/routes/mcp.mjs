import { assertSafeIdentifier, assertSafeServerId } from '../../mcp-client.mjs';
import { DEFAULT_TENANT_ID } from '../../tenant-db.mjs';
import {
  authenticateAgentPrincipal,
  authenticateHumanPrincipal,
  requireAdminAuth,
  requireAgentAuth,
} from '../auth-helpers.mjs';
import { mcpCallBodySchema } from '../schemas.mjs';

/**
 * Registers MCP interception and tool catalog routes.
 * @param {import('fastify').FastifyInstance} app
 * @param {object} ctx
 */
export async function registerMcpRoutes(app, ctx) {
  const { config, policyEngine, authenticator, gateway, upstreamManager, agentRegistry, tenantStore, eventBroker, usageMeter, metrics } = ctx;

  app.get('/api/tools', async (req, reply) => {
    const principal =
      (await authenticateHumanPrincipal(req, authenticator, tenantStore)) ||
      (await authenticateAgentPrincipal(req, authenticator, agentRegistry));
    if (!principal) {
      return reply.code(401).send({ error: 'Unauthorized: invalid or missing Bearer token' });
    }
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    const discovered = upstreamManager ? upstreamManager.listTools() : [];
    const tenantTools =
      tenantStore && typeof tenantStore.listUpstreamTools === 'function'
        ? await tenantStore.listUpstreamTools(tenantId)
        : [];
    const merged = [
      ...discovered,
      ...tenantTools.map((t) => ({
        name: `${t.serverId}.${t.toolName}`,
        serverId: t.serverId,
        toolName: t.toolName,
        description: t.description,
        inputSchema: t.inputSchema,
        source: 'tenant_registry',
      })),
    ];
    const isHuman = principal.role !== 'agent';
    const tools = isHuman
      ? merged
      : merged.filter(
          (t) =>
            policyEngine.evaluate({
              tenantId,
              serverId: t.serverId,
              toolName: t.toolName,
              agentId: principal.id,
            }).action !== 'deny'
        );
    return {
      mode: config.upstreamMode,
      upstreams: upstreamManager ? upstreamManager.status() : [],
      tools,
    };
  });

  app.post('/api/tools/refresh', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'admin',
    });
    if (!admin) return;
    if (!upstreamManager) {
      return {
        mode: config.upstreamMode,
        diffs: [],
        errors: [],
        status: [],
        tools: [],
      };
    }
    const report = await upstreamManager.refreshAllTools();
    return {
      mode: config.upstreamMode,
      ...report,
    };
  });

  const handleRestToolCall = async (req, reply) => {
    const rawBody =
      req.body && typeof req.body === 'object' && !Array.isArray(req.body)
        ? /** @type {Record<string, unknown>} */ (req.body)
        : {};

    // Authenticate first so unauthenticated callers never probe field validation or schema rules.
    const agentPrincipal = await requireAgentAuth(req, reply, authenticator, config, rawBody, agentRegistry);
    if (!agentPrincipal) return;

    const parsed = mcpCallBodySchema.safeParse(rawBody);
    if (!parsed.success) {
      const hasArgsIssue = parsed.error.issues.some((i) => i.path[0] === 'args');
      return reply.code(400).send({
        error: hasArgsIssue
          ? 'args must be a JSON object when provided'
          : 'Missing required string fields: sessionId, serverId, toolName',
      });
    }
    const body = parsed.data;

    // Never allow untrusted body fields to carry auth credentials downstream.
    const rawMetadata = body.metadata ? { ...body.metadata } : {};
    delete rawMetadata.authorization;
    delete rawMetadata.authToken;

    assertSafeServerId(body.serverId);
    assertSafeIdentifier(body.toolName, 'toolName');

    const callTenantId = agentPrincipal.tenantId || DEFAULT_TENANT_ID;
    if (usageMeter && config.billingEnforced) {
      const tenant = tenantStore ? await tenantStore.getTenant(callTenantId) : null;
      const quota = await usageMeter.checkQuota(callTenantId, tenant?.plan || 'free');
      if (!quota.allowed) {
        return reply.code(429).send({
          ok: false,
          decision: 'quota_exceeded',
          error: `Monthly tool-call limit reached for plan '${quota.plan}' (${quota.toolCalls}/${quota.limit}).`,
          usage: quota,
        });
      }
    }

    const startHr = performance.now();
    const result = await gateway.handleToolCall({
      tenantId: callTenantId,
      sessionId: body.sessionId,
      agentId: agentPrincipal.id,
      serverId: body.serverId,
      toolName: body.toolName,
      args: body.args ?? {},
      approvalId: body.approvalId?.trim() || undefined,
      metadata: {
        ...rawMetadata,
        agentAuthMethod: agentPrincipal.authMethod,
        requestId: req.id,
      },
    });
    const elapsedSec = (performance.now() - startHr) / 1000;

    metrics?.toolCallsTotal.inc({ decision: result.decision });
    metrics?.gatewayLatencySeconds.observe(elapsedSec);
    if (result.decision === 'rate_limited') metrics?.rateLimitedTotal.inc();
    if (usageMeter) {
      Promise.resolve(
        usageMeter.recordCall(callTenantId, { blocked: !result.ok && result.decision !== 'pending_approval' })
      ).catch(() => {});
    }
    if (eventBroker) {
      Promise.resolve(
        eventBroker.publish(agentPrincipal.tenantId || DEFAULT_TENANT_ID, {
          type: 'tool_call.decision',
          decision: result.decision,
          riskLevel: result.riskLevel,
          serverId: body.serverId,
          toolName: body.toolName,
          agentId: agentPrincipal.id,
          sessionId: body.sessionId,
          auditId: result.auditId,
          approvalId: result.approvalId || undefined,
          latencyMs: result.latencyMs,
          redactionCount: result.redactions?.count || 0,
          quarantined: Boolean(result.quarantined),
        })
      ).catch(() => {});
    }

    const status =
      result.decision === 'pending_approval'
        ? 202
        : result.decision === 'rate_limited'
          ? 429
          : result.decision === 'upstream_error'
            ? 502
            : result.ok
              ? 200
              : 403;

    if (result.decision === 'blocked_guardrail' && result.quarantined) {
      return reply.code(403).send({
        ok: false,
        auditId: result.auditId,
        decision: 'blocked_guardrail',
        riskLevel: result.riskLevel,
        reason: result.reason,
        latencyMs: result.latencyMs,
        quarantined: true,
      });
    }
    return reply.code(status).send(result);
  };

  app.post('/mcp/call', handleRestToolCall);
  app.post('/v1/tool-calls', handleRestToolCall);
}
