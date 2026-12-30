import { verifyAuditChain, verifyAuditChainStreaming } from '../../audit.mjs';
import { InMemoryAuditStore } from '../../audit.mjs';
import { InMemoryRateLimiter } from '../../rate-limiter.mjs';
import { ApprovalInbox } from '../../approvals.mjs';
import { SecurityGateway } from '../../gateway.mjs';
import { replaySession } from '../../replay.mjs';
import { assertSafeIdentifier, assertSafeServerId } from '../../mcp-client.mjs';
import { assertValidAgentId } from '../../agents.mjs';
import { DEFAULT_TENANT_ID } from '../../tenant-db.mjs';
import { buildApprovalWebhookPayload } from '../../webhooks.mjs';
import { verifyCheckpointIntegrity } from '../../audit-checkpoints.mjs';
import {
  auditAdminAction,
  buildAgentView,
  decodeRouteParam,
  requireAdminAuth,
} from '../auth-helpers.mjs';
import {
  agentStatusBodySchema,
  approvalResolveBodySchema,
  createAgentBodySchema,
  createPolicyRuleBodySchema,
  evaluatePolicyBodySchema,
  updateAgentBodySchema,
  updatePolicyRuleBodySchema,
} from '../schemas.mjs';

/**
 * Registers all tenant-scoped admin, reviewer, and viewer routes with RBAC enforcement.
 * Role matrix:
 *   viewer   -> read-only views (metrics, system info, agents, policies, approvals, audit, sessions)
 *   reviewer -> viewer + resolve approvals (identity strictly from authenticated session/token)
 *   admin    -> reviewer + agents/policies CRUD/rotate/revoke + session replay
 *   owner    -> admin + tenant/workspace/member management (also break-glass Bearer tokens)
 *
 * @param {import('fastify').FastifyInstance} app
 * @param {object} ctx
 */
export async function registerAdminRoutes(app, ctx) {
  const {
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
    policySync,
    tenantStore,
    webhookStore,
    checkpointStore,
    checkpointSigner,
    eventBroker,
    backends,
    metrics,
  } = ctx;

  const syncDynamicPolicies = async (actorId) => {
    void actorId;
    if (policyStore && typeof policyStore.listEnabledEngineRules === 'function') {
      const version =
        typeof policyStore.getVersion === 'function' ? await policyStore.getVersion() : undefined;
      if (policySync && typeof policySync.reload === 'function') {
        await policySync.reload(version);
        if (typeof version === 'number') await policySync.publishChange(version);
      } else {
        const rules = await policyStore.listEnabledEngineRules();
        policyEngine.setDynamicRules(rules);
      }
    }
  };

  // Reject unauthenticated requests BEFORE body parsing (DoS resistance + content-type safety).
  app.addHook('onRequest', async (req, reply) => {
    if (req.method === 'OPTIONS') return;
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'viewer',
    });
    if (!principal) {
      return reply;
    }
  });

  const parseSinceParam = (raw, reply) => {
    if (!raw || typeof raw !== 'string') return { ok: true, since: undefined };
    const trimmed = raw.trim();
    if (!trimmed) return { ok: true, since: undefined };
    const ms = Date.parse(trimmed);
    if (!Number.isFinite(ms)) {
      reply.code(400).send({ error: 'Invalid since timestamp (expected ISO-8601)' });
      return { ok: false, since: undefined };
    }
    return { ok: true, since: new Date(ms).toISOString() };
  };

  // --- Metrics & System Info (viewer+) ---
  app.get('/api/metrics', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'viewer' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const q = /** @type {Record<string, string | undefined>} */ (req.query || {});
    const sinceRes = parseSinceParam(q.since, reply);
    if (!sinceRes.ok) return;
    if (typeof auditStore.getMetrics === 'function') {
      return auditStore.getMetrics({ tenantId, since: sinceRes.since });
    }
    return gateway.getMetricsSnapshot(tenantId);
  });

  app.get('/api/system/info', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'viewer' });
    if (!admin) return;
    return {
      status: 'ok',
      environment: config.nodeEnv,
      mode: config.upstreamMode,
      tenantId: admin.tenantId || DEFAULT_TENANT_ID,
      policyVersion: policy.version,
      defaultAction: policy.defaultAction || 'deny',
      defaultRiskLevel: policy.defaultRiskLevel || 'high',
      defaultRateLimit: policy.defaultRateLimit,
      approvalTtlMs: config.approvalTtlMs,
      mcpRequestTimeoutMs: config.mcpRequestTimeoutMs,
      mcpMaxResponseBytes: config.mcpMaxResponseBytes,
      mcpMaxToolsPerServer: config.mcpMaxToolsPerServer,
      allowedOrigins: config.allowedOrigins,
      backends,
      upstreams: upstreamManager ? upstreamManager.status() : [],
      auth: {
        agentAuthConfigured: authenticator.hasAgentCredentials(),
        adminAuthConfigured: authenticator.hasAdminCredentials(),
        insecureDevAuth: !config.isProduction && config.allowInsecureDevAuth,
      },
      nodeVersion: process.version,
      uptimeSeconds: Math.floor(process.uptime()),
    };
  });

  // --- Agents ---
  app.get('/api/agents', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'viewer' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const regAgents = await agentRegistry.list({ tenantId });
    const regIds = new Set(regAgents.map((a) => a.agentId));
    const envAgents =
      tenantId === DEFAULT_TENANT_ID
        ? (authenticator.agentCredentials || [])
            .filter((c) => !regIds.has(c.id))
            .map((c) => ({
              agentId: c.id,
              displayName: c.id,
              description: 'Configured via environment credentials (read-only until registered in DB)',
              status: /** @type {'active'} */ ('active'),
              hasToken: true,
              tokenVersion: 1,
              tokenRotatedAt: null,
              createdAt: '',
              updatedAt: '',
              source: /** @type {'env'} */ ('env'),
            }))
        : [];
    const views = await Promise.all(
      [...regAgents, ...envAgents].map((a) =>
        buildAgentView(a, { policyEngine, upstreamManager, sessionRecorder, tenantId })
      )
    );
    return { agents: views };
  });

  app.post('/api/agents', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'admin' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const parsed = createAgentBodySchema.safeParse(req.body || {});
    if (!parsed.success) {
      return reply.code(400).send({ error: 'agentId and displayName are required strings' });
    }
    const { agent, token } = await agentRegistry.create({ ...parsed.data, tenantId });
    await auditAdminAction(auditStore, {
      decision: 'agent_registered',
      admin,
      targetAgentId: agent.agentId,
      resource: 'agents.create',
      summary: `Agent '${agent.agentId}' registered by '${admin.id}'`,
      riskLevel: 'high',
      requestId: req.id,
      metadata: { agentId: agent.agentId, displayName: agent.displayName, tokenVersion: agent.tokenVersion },
    });
    return reply.code(201).send({
      agent: await buildAgentView(agent, { policyEngine, upstreamManager, sessionRecorder, tenantId }),
      token,
      warning: 'Copy this credential now. Only a cryptographic hash is stored and it cannot be retrieved again.',
    });
  });

  app.get('/api/agents/:agentId', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'viewer' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const agentId = decodeRouteParam(String(/** @type {any} */ (req.params)?.agentId || ''), 'agentId');
    let agent = await agentRegistry.get(agentId, { tenantId });
    if (!agent && tenantId === DEFAULT_TENANT_ID) {
      const envMatch = (authenticator.agentCredentials || []).find((c) => c.id === agentId);
      if (envMatch) {
        agent = {
          agentId: envMatch.id,
          displayName: envMatch.id,
          description: 'Configured via environment credentials (read-only until registered in DB)',
          status: 'active',
          hasToken: true,
          tokenVersion: 1,
          tokenRotatedAt: null,
          createdAt: '',
          updatedAt: '',
          source: 'env',
        };
      }
    }
    if (!agent) return reply.code(404).send({ error: 'Agent not found' });
    const rules = await policyStore.list({ agentId, includeDisabled: true, tenantId });
    return {
      agent: await buildAgentView(agent, { policyEngine, upstreamManager, sessionRecorder, tenantId }),
      rules,
    };
  });

  const handleAgentUpdate = async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'admin' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const agentId = decodeRouteParam(String(/** @type {any} */ (req.params)?.agentId || ''), 'agentId');
    const parsed = updateAgentBodySchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid agent update payload' });
    const updated = await agentRegistry.update(agentId, { ...parsed.data, tenantId });
    await auditAdminAction(auditStore, {
      decision: 'agent_updated',
      admin,
      targetAgentId: updated.agentId,
      resource: 'agents.update',
      summary: `Agent '${updated.agentId}' metadata updated by '${admin.id}'`,
      riskLevel: 'medium',
      requestId: req.id,
      metadata: { agentId: updated.agentId, displayName: updated.displayName },
    });
    return {
      agent: await buildAgentView(updated, { policyEngine, upstreamManager, sessionRecorder, tenantId }),
    };
  };
  app.patch('/api/agents/:agentId', handleAgentUpdate);
  app.post('/api/agents/:agentId/update', handleAgentUpdate);

  app.post('/api/agents/:agentId/status', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'admin' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const agentId = decodeRouteParam(String(/** @type {any} */ (req.params)?.agentId || ''), 'agentId');
    const parsed = agentStatusBodySchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: "status must be 'active' or 'disabled'" });
    const nextStatus = parsed.data.status;
    const updated = await agentRegistry.setStatus(agentId, nextStatus, { tenantId });
    await auditAdminAction(auditStore, {
      decision: nextStatus === 'active' ? 'agent_enabled' : 'agent_disabled',
      admin,
      targetAgentId: updated.agentId,
      resource: 'agents.status',
      summary: `Agent '${updated.agentId}' set to '${nextStatus}' by '${admin.id}'`,
      riskLevel: nextStatus === 'disabled' ? 'high' : 'medium',
      requestId: req.id,
      metadata: { agentId: updated.agentId, status: nextStatus },
    });
    if (eventBroker) {
      Promise.resolve(
        eventBroker.publish(tenantId, {
          type: 'agent.status_changed',
          agentId: updated.agentId,
          status: nextStatus,
          actorId: admin.id,
        })
      ).catch(() => {});
    }
    return {
      agent: await buildAgentView(updated, { policyEngine, upstreamManager, sessionRecorder, tenantId }),
    };
  });

  app.post('/api/agents/:agentId/rotate-token', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'admin' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const agentId = decodeRouteParam(String(/** @type {any} */ (req.params)?.agentId || ''), 'agentId');
    const { agent, token } = await agentRegistry.rotateToken(agentId, { tenantId });
    await auditAdminAction(auditStore, {
      decision: 'agent_token_rotated',
      admin,
      targetAgentId: agent.agentId,
      resource: 'agents.rotate_token',
      summary: `Credential rotated for agent '${agent.agentId}' (v${agent.tokenVersion}) by '${admin.id}'`,
      riskLevel: 'high',
      requestId: req.id,
      metadata: { agentId: agent.agentId, tokenVersion: agent.tokenVersion },
    });
    return {
      agent: await buildAgentView(agent, { policyEngine, upstreamManager, sessionRecorder, tenantId }),
      token,
      warning: 'Copy this rotated credential now. The previous token is revoked and this value cannot be retrieved again.',
    };
  });

  app.post('/api/agents/:agentId/revoke-token', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'admin' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const agentId = decodeRouteParam(String(/** @type {any} */ (req.params)?.agentId || ''), 'agentId');
    const agent = await agentRegistry.revokeToken(agentId, { tenantId });
    await auditAdminAction(auditStore, {
      decision: 'agent_token_revoked',
      admin,
      targetAgentId: agent.agentId,
      resource: 'agents.revoke_token',
      summary: `Credential revoked for agent '${agent.agentId}' (v${agent.tokenVersion}) by '${admin.id}'`,
      riskLevel: 'critical',
      requestId: req.id,
      metadata: { agentId: agent.agentId, tokenVersion: agent.tokenVersion },
    });
    return {
      agent: await buildAgentView(agent, { policyEngine, upstreamManager, sessionRecorder, tenantId }),
    };
  });

  // --- Policies ---
  app.get('/api/policies', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'viewer' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const q = /** @type {Record<string, string | undefined>} */ (req.query || {});
    const rules = await policyStore.list({
      tenantId,
      agentId: q.agentId || undefined,
      includeDisabled: q.includeDisabled === 'true',
    });
    return {
      version: policy.version,
      policyVersion:
        typeof policyStore.getVersion === 'function' ? await policyStore.getVersion() : 1,
      defaultAction: policy.defaultAction || 'deny',
      defaultRiskLevel: policy.defaultRiskLevel || 'high',
      defaultRateLimit: policy.defaultRateLimit,
      staticRules: policy.rules,
      rules,
    };
  });

  app.post('/api/policies/evaluate', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'viewer' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const parsed = evaluatePolicyBodySchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid policy evaluate request' });
    const serverId = (parsed.data.serverId || '').trim();
    const toolName = (parsed.data.toolName || '').trim();
    assertSafeServerId(serverId);
    assertSafeIdentifier(toolName, 'toolName');
    const agentId = parsed.data.agentId?.trim() ? assertValidAgentId(parsed.data.agentId) : '';
    const evaluation = policyEngine.evaluate({ tenantId, serverId, toolName, agentId });
    return {
      dryRun: true,
      request: { tenantId, agentId: agentId || null, serverId, toolName },
      evaluation,
    };
  });

  app.post('/api/policies/rules', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'admin' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const parsed = createPolicyRuleBodySchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid policy rule payload' });
    const body = parsed.data;

    if (body.agentId) assertValidAgentId(body.agentId);
    if (body.agentId && body.action && ['allow', 'require_approval'].includes(String(body.action))) {
      const stricter = policyEngine.findStricterGlobalRule({
        tenantId,
        server: String(body.server || ''),
        tool: String(body.tool || ''),
        action: /** @type {'allow' | 'require_approval' | 'deny'} */ (String(body.action)),
      });
      if (stricter) {
        return reply.code(409).send({
          error: `Cannot weaken global ${stricter.action} restriction (${stricter.server}:${stricter.tool}) with agent-specific '${body.action}' rule`,
        });
      }
    }

    const rule = await policyStore.create(body, admin.id, { tenantId });
    await syncDynamicPolicies(admin.id);
    await auditAdminAction(auditStore, {
      decision: 'policy_rule_created',
      admin,
      targetAgentId: rule.agentId || admin.id,
      resource: 'policies.create',
      summary: `Policy rule ${rule.id} created (${rule.agentId || 'global'}: ${rule.server}:${rule.tool} -> ${rule.action}) by '${admin.id}'`,
      riskLevel: rule.action === 'allow' ? 'high' : 'medium',
      requestId: req.id,
      metadata: { ruleId: rule.id, agentId: rule.agentId, server: rule.server, tool: rule.tool, action: rule.action, riskLevel: rule.riskLevel },
    });
    return reply.code(201).send({ rule });
  });

  const handleRuleUpdate = async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'admin' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const ruleId = decodeRouteParam(String(/** @type {any} */ (req.params)?.id || ''), 'ruleId');
    const parsed = updatePolicyRuleBodySchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid policy update payload' });
    const body = parsed.data;
    const existing = await policyStore.get(ruleId, { tenantId });
    if (!existing) return reply.code(404).send({ error: `Policy rule '${ruleId}' not found` });

    if (existing.agentId && body.action && ['allow', 'require_approval'].includes(String(body.action))) {
      const stricter = policyEngine.findStricterGlobalRule({
        tenantId,
        server: existing.server,
        tool: existing.tool,
        action: /** @type {'allow' | 'require_approval' | 'deny'} */ (String(body.action)),
      });
      if (stricter) {
        return reply.code(409).send({
          error: `Cannot weaken global ${stricter.action} restriction (${stricter.server}:${stricter.tool}) with agent-specific '${body.action}' rule`,
        });
      }
    }

    const updated = await policyStore.update(ruleId, { ...body, tenantId }, admin.id);
    await syncDynamicPolicies(admin.id);
    await auditAdminAction(auditStore, {
      decision: 'policy_rule_updated',
      admin,
      targetAgentId: updated.agentId || admin.id,
      resource: 'policies.update',
      summary: `Policy rule ${updated.id} updated (${updated.server}:${updated.tool} -> ${updated.action}, enabled=${updated.enabled}) by '${admin.id}'`,
      riskLevel: updated.action === 'allow' ? 'high' : 'medium',
      requestId: req.id,
      metadata: { ruleId: updated.id, agentId: updated.agentId, action: updated.action, enabled: updated.enabled, riskLevel: updated.riskLevel },
    });
    return { rule: updated };
  };
  app.patch('/api/policies/rules/:id', handleRuleUpdate);
  app.post('/api/policies/rules/:id/update', handleRuleUpdate);

  const handleRuleRevoke = async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'admin' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const ruleId = decodeRouteParam(String(/** @type {any} */ (req.params)?.id || ''), 'ruleId');
    const revoked = await policyStore.revoke(ruleId, admin.id, { tenantId });
    await syncDynamicPolicies(admin.id);
    await auditAdminAction(auditStore, {
      decision: 'policy_rule_revoked',
      admin,
      targetAgentId: revoked.agentId || admin.id,
      resource: 'policies.revoke',
      summary: `Policy rule ${revoked.id} revoked (${revoked.agentId || 'global'}: ${revoked.server}:${revoked.tool}) by '${admin.id}'`,
      riskLevel: 'high',
      requestId: req.id,
      metadata: { ruleId: revoked.id, agentId: revoked.agentId, server: revoked.server, tool: revoked.tool },
    });
    return { rule: revoked };
  };
  app.delete('/api/policies/rules/:id', handleRuleRevoke);
  app.post('/api/policies/rules/:id/revoke', handleRuleRevoke);

  // --- Approvals (reviewer+ to resolve) ---
  app.get('/api/approvals', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'viewer' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const q = /** @type {Record<string, string | undefined>} */ (req.query || {});
    const approvals = await approvalInbox.list({ tenantId, status: q.status || undefined });
    return { approvals };
  });

  app.post('/api/approvals/:id/resolve', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'reviewer' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const approvalId = decodeRouteParam(String(/** @type {any} */ (req.params)?.id || ''), 'approvalId');
    const parsed = approvalResolveBodySchema.safeParse(req.body || {});
    if (!parsed.success) {
      return reply.code(400).send({ error: "decision must be 'approve' or 'reject'" });
    }
    const body = parsed.data;
    const claimedReviewer = body.reviewer?.trim() || null;
    if (claimedReviewer && claimedReviewer !== admin.id) {
      return reply.code(403).send({
        error: `Forbidden: body.reviewer '${claimedReviewer}' does not match authenticated reviewer '${admin.id}'`,
      });
    }
    const resolved = await approvalInbox.resolve(approvalId, {
      tenantId,
      decision: body.decision,
      reviewer: admin.id,
      note: body.note,
    });
    await gateway.recordApprovalResolution(resolved, admin);
    if (eventBroker) {
      Promise.resolve(
        eventBroker.publish(tenantId, {
          type: 'approval.resolved',
          approvalId: resolved.id,
          status: resolved.status,
          agentId: resolved.agentId,
          serverId: resolved.serverId,
          toolName: resolved.toolName,
          riskLevel: resolved.riskLevel,
          actorId: admin.id,
        })
      ).catch(() => {});
    }
    if (webhookStore && typeof webhookStore.enqueueEvent === 'function') {
      const payload = buildApprovalWebhookPayload(resolved, config.webhookDashboardUrl);
      Promise.resolve(
        webhookStore.enqueueEvent(tenantId, payload.event, payload, {
          idempotencyKey: `${resolved.id}:${resolved.status}`,
        })
      ).catch(() => {});
    }
    return { approval: resolved };
  });

  // --- Audit Log (viewer+) ---
  app.get('/api/audit', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'viewer' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const q = /** @type {Record<string, string | undefined>} */ (req.query || {});
    const sinceRes = parseSinceParam(q.since, reply);
    if (!sinceRes.ok) return;
    const entries = await auditStore.list({
      tenantId,
      limit: Number(q.limit || 100),
      sessionId: q.sessionId || undefined,
      decision: q.decision || undefined,
      since: sinceRes.since,
    });
    return { entries };
  });

  app.get('/api/audit/verify', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'viewer' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const result =
      typeof auditStore.iterate === 'function' && auditStore.pool
        ? await verifyAuditChainStreaming(auditStore, { tenantId, logger: req.log, metrics })
        : verifyAuditChain(await auditStore.allOrdered({ tenantId }));

    if (checkpointStore && checkpointSigner) {
      const latest = await checkpointStore.getLatest(tenantId);
      if (latest) {
        const ring = checkpointSigner.getPublicKeyRing();
        const latestCheckpoint = await verifyCheckpointIntegrity(latest, auditStore, ring.keys, tenantId);
        return { ...result, latestCheckpoint };
      }
    }
    return result;
  });

  // --- Sessions & Replay ---
  app.get('/api/sessions', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'viewer' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const q = /** @type {Record<string, string | undefined>} */ (req.query || {});
    const rawLimit = Number(q.limit || 25);
    const rawOffset = Number(q.offset || 0);
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(rawLimit), 1), 200) : 25;
    const offset = Number.isFinite(rawOffset) ? Math.min(Math.max(Math.trunc(rawOffset), 0), 1_000_000) : 0;
    const filters = {
      tenantId,
      limit,
      offset,
      agentId: q.agentId || undefined,
      sessionId: q.sessionId || undefined,
      q: q.q || undefined,
      agentQuery: q.agentQuery || undefined,
      sessionQuery: q.sessionQuery || undefined,
      since: q.since || undefined,
    };
    const sessions = await sessionRecorder.list(filters);
    const total =
      typeof sessionRecorder.count === 'function'
        ? await sessionRecorder.count(filters)
        : offset + sessions.length;
    return {
      sessions,
      limit,
      offset,
      total,
      hasMore: offset + sessions.length < total,
    };
  });

  app.get('/api/sessions/:id', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'viewer' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const sessionId = decodeRouteParam(String(/** @type {any} */ (req.params)?.id || ''), 'sessionId');
    const trace = await sessionRecorder.get(sessionId, { tenantId });
    if (!trace) return reply.code(404).send({ error: 'Session trace not found' });

    const q = /** @type {Record<string, string | undefined>} */ (req.query || {});
    const rawEventsLimit = Number(q.eventsLimit || 100);
    const rawEventsOffset = Number(q.eventsOffset || 0);
    const eventsLimit = Number.isFinite(rawEventsLimit)
      ? Math.min(Math.max(Math.trunc(rawEventsLimit), 1), 500)
      : 100;
    const eventsOffset = Number.isFinite(rawEventsOffset)
      ? Math.min(Math.max(Math.trunc(rawEventsOffset), 0), 1_000_000)
      : 0;
    return {
      sessionId: trace.sessionId,
      agentId: trace.agentId,
      recordedAt: trace.recordedAt,
      ...(trace.label ? { label: trace.label } : {}),
      eventCount: trace.events.length,
      eventsOffset,
      eventsLimit,
      events: trace.events.slice(eventsOffset, eventsOffset + eventsLimit),
    };
  });

  app.post('/api/sessions/:id/replay', async (req, reply) => {
    const admin = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'admin' });
    if (!admin) return;
    const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
    const sessionId = decodeRouteParam(String(/** @type {any} */ (req.params)?.id || ''), 'sessionId');
    const trace = await sessionRecorder.get(sessionId, { tenantId });
    if (!trace) return reply.code(404).send({ error: 'Session trace not found' });
    const candidate = new SecurityGateway({
      policyEngine,
      rateLimiter: new InMemoryRateLimiter(),
      auditStore: new InMemoryAuditStore(),
      approvalInbox: new ApprovalInbox(),
    });
    return replaySession(trace, candidate);
  });
}
