import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { loadConfig, loadPolicyFromFile, validateConfig } from './config.mjs';
import { TokenAuthenticator, extractBearerToken } from './auth.mjs';
import { PolicyEngine, sha256Canonical } from './policy.mjs';
import { InMemoryRateLimiter } from './rate-limiter.mjs';
import { InMemoryAuditStore, verifyAuditChain } from './audit.mjs';
import { ApprovalError, ApprovalInbox } from './approvals.mjs';
import { PostgresSessionRecorder, SessionOwnershipError, SessionRecorder, replaySession } from './replay.mjs';
import { SecurityGateway } from './gateway.mjs';
import { createRuntimeStores } from './stores.mjs';
import { McpUpstreamError, McpUpstreamManager, assertSafeIdentifier, assertSafeServerId } from './mcp-client.mjs';
import { InMemoryAgentRegistry, RegistryError, assertValidAgentId } from './agents.mjs';
import { InMemoryPolicyStore } from './policy-store.mjs';

class HttpError extends Error {
  /**
   * @param {string} message
   * @param {number} statusCode
   */
  constructor(message, statusCode) {
    super(message);
    this.statusCode = statusCode;
  }
}

const SAFE_ROUTE_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:@-]{0,127}$/;

/**
 * Safely decodes and validates a URL route parameter (rejects malformed percent-encoding,
 * path traversal, slashes, null bytes, control chars, and excessive length).
 * @param {string} rawSegment
 * @param {string} label
 * @returns {string}
 */
export function decodeRouteParam(rawSegment, label) {
  let decoded;
  try {
    decoded = decodeURIComponent(rawSegment);
  } catch {
    throw new HttpError(`Malformed percent-encoded ${label} parameter`, 400);
  }
  if (
    !decoded ||
    decoded.includes('..') ||
    decoded.includes('/') ||
    decoded.includes('\\') ||
    decoded.includes('\0') ||
    !SAFE_ROUTE_ID_RE.test(decoded)
  ) {
    throw new HttpError(`Invalid ${label} parameter`, 400);
  }
  return decoded;
}

function setCors(req, res, allowedOrigins) {
  const origin = req.headers.origin;
  if (origin && allowedOrigins.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
}

function sendJson(res, status, payload) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(JSON.stringify(payload, null, 2));
}

async function readJsonBody(req) {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of req) {
    bytes += chunk.length;
    if (bytes > 1024 * 1024) {
      throw new HttpError('Request body exceeds 1MB limit', 413);
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw) return {};
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new HttpError('Invalid JSON request body', 400);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new HttpError('Request body must be a JSON object', 400);
  }
  return parsed;
}

/**
 * Verifies admin authentication on protected management endpoints.
 * Fails closed unless explicit `allowInsecureDevAuth` is enabled outside production.
 */
function requireAdminAuth(req, res, authenticator, config) {
  if (!authenticator.hasAdminCredentials()) {
    if (!config.isProduction && config.allowInsecureDevAuth) {
      return { id: 'insecure-dev-admin', role: /** @type {'admin'} */ ('admin'), authMethod: /** @type {'bearer_token'} */ ('bearer_token') };
    }
    sendJson(res, 401, { error: 'Unauthorized: admin authentication is not configured' });
    return null;
  }

  const principal = authenticator.authenticateAdminHeaders(req.headers);
  if (!principal) {
    sendJson(res, 401, { error: 'Unauthorized: invalid or missing admin Bearer token' });
    return null;
  }
  return principal;
}

/**
 * Authenticates an agent Bearer token against persistent `agentRegistry` first,
 * falling back to static env-configured credentials only if that agent ID is NOT
 * managed in the persistent registry (so disabling/rotating/revoking overrides env).
 */
async function authenticateAgentPrincipal(req, authenticator, agentRegistry) {
  const bearer = extractBearerToken(req.headers?.authorization);
  if (!bearer) return null;

  if (agentRegistry && typeof agentRegistry.authenticateToken === 'function') {
    const regPrincipal = await agentRegistry.authenticateToken(bearer);
    if (regPrincipal) return regPrincipal;
  }

  const staticPrincipal = authenticator.authenticateAgentHeaders(req.headers);
  if (staticPrincipal) {
    if (agentRegistry && typeof agentRegistry.has === 'function') {
      const managedInRegistry = await agentRegistry.has(staticPrincipal.id);
      if (managedInRegistry) {
        return null;
      }
    }
    return staticPrincipal;
  }
  return null;
}

/**
 * Verifies agent authentication on POST /mcp/call.
 * Identity is always derived from verified credentials (never untrusted body.agentId).
 */
async function requireAgentAuth(req, res, authenticator, config, body, agentRegistry) {
  const claimedAgentId =
    typeof body.agentId === 'string' && body.agentId.trim() ? body.agentId.trim() : null;

  const hasAnyEnvAgent = authenticator.hasAgentCredentials();
  const hasAnyRegistryAgent =
    agentRegistry && typeof agentRegistry.list === 'function'
      ? (await agentRegistry.list()).length > 0
      : false;

  if (!hasAnyEnvAgent && !hasAnyRegistryAgent) {
    if (!config.isProduction && config.allowInsecureDevAuth) {
      if (!claimedAgentId) {
        sendJson(res, 400, { error: 'Missing required field: agentId (insecure dev mode)' });
        return null;
      }
      return { id: claimedAgentId, role: /** @type {'agent'} */ ('agent'), authMethod: /** @type {'bearer_token'} */ ('bearer_token') };
    }
    sendJson(res, 401, { error: 'Unauthorized: agent authentication is not configured' });
    return null;
  }

  const principal = await authenticateAgentPrincipal(req, authenticator, agentRegistry);
  if (!principal) {
    sendJson(res, 401, { error: 'Unauthorized: invalid, revoked, or disabled agent Bearer token' });
    return null;
  }

  if (claimedAgentId && claimedAgentId !== principal.id) {
    sendJson(res, 403, {
      error: `Forbidden: body.agentId '${claimedAgentId}' does not match authenticated agent '${principal.id}'`,
    });
    return null;
  }

  return principal;
}

/**
 * Records a sensitive admin action (agent/policy change) in the append-only audit chain.
 * Never logs plaintext credentials or token hashes.
 */
async function auditAdminAction(auditStore, { decision, admin, targetAgentId, resource, summary, riskLevel = 'high', metadata = {} }) {
  const safeMeta = {
    actor: admin.id,
    actorRole: admin.role,
    authMethod: admin.authMethod,
    ...metadata,
  };
  return auditStore.append({
    sessionId: `admin:${admin.id}`,
    agentId: targetAgentId || admin.id,
    serverId: 'gateway-admin',
    toolName: resource,
    argsHash: sha256Canonical({ decision, targetAgentId, resource, summary, metadata: safeMeta }),
    argsRedacted: safeMeta,
    decision,
    riskLevel,
    reason: summary,
    latencyMs: 0,
    approvalId: null,
    guardrailFlags: [],
    redactions: { count: 0, categories: {} },
    resultSummary: decision,
    metadata: safeMeta,
  });
}

/**
 * Builds combined public agent list (persistent registry + unmanaged static env agents).
 */
async function buildAgentView(agent, { policyEngine, upstreamManager, sessionRecorder }) {
  const discovered = upstreamManager ? upstreamManager.listTools() : [];
  const allowedTools = discovered
    .map((t) => ({
      name: t.name,
      serverId: t.serverId,
      toolName: t.toolName,
      action: policyEngine.evaluate({
        serverId: t.serverId,
        toolName: t.toolName,
        agentId: agent.agentId,
      }).action,
    }))
    .filter((t) => t.action !== 'deny');

  let sessionCount = 0;
  let lastActivityAt = null;
  if (sessionRecorder && typeof sessionRecorder.list === 'function') {
    const recent = await sessionRecorder.list({ agentId: agent.agentId, limit: 10, offset: 0 });
    sessionCount =
      typeof sessionRecorder.count === 'function'
        ? await sessionRecorder.count({ agentId: agent.agentId })
        : recent.length;
    for (const s of recent) {
      const ts = s.lastActivityAt || s.recordedAt;
      if (ts && (!lastActivityAt || Date.parse(ts) > Date.parse(lastActivityAt))) {
        lastActivityAt = ts;
      }
    }
  }

  return {
    ...agent,
    allowedTools,
    recentActivity: {
      sessionCount,
      lastActivityAt,
    },
  };
}

/**
 * Creates the HTTP server instance without calling listen(), enabling clean integration testing.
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
 * @param {InMemoryAgentRegistry | import('./agents.mjs').PostgresAgentRegistry} [deps.agentRegistry]
 * @param {InMemoryPolicyStore | import('./policy-store.mjs').PostgresPolicyStore} [deps.policyStore]
 * @param {Record<string, string>} [deps.backends]
 */
export function createGatewayServer({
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
  backends = {
    auditStore: 'in_memory',
    approvalInbox: 'in_memory',
    rateLimiter: 'in_memory',
    sessionRecorder: 'in_memory',
    agentRegistry: 'in_memory',
    policyStore: 'in_memory',
  },
}) {
  const server = http.createServer(async (req, res) => {
    setCors(req, res, config.allowedOrigins);
    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const rawReqUrl = String(req.url || '/');
    const rawPathname = rawReqUrl.split('?')[0];
    if (/%2e%2e|%2f|%5c|%00|\.\./i.test(rawPathname)) {
      return sendJson(res, 400, { error: 'Invalid characters or traversal sequence in request path' });
    }
    if (/%00|\0/.test(rawReqUrl)) {
      return sendJson(res, 400, { error: 'Invalid null byte in request URL' });
    }
    let url;
    try {
      url = new URL(rawReqUrl, `http://${req.headers.host || 'localhost'}`);
    } catch {
      return sendJson(res, 400, { error: 'Malformed request URL' });
    }

    try {
      if (req.method === 'GET' && url.pathname === '/api/health') {
        return sendJson(res, 200, {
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
        });
      }

      if (req.method === 'GET' && url.pathname === '/api/tools') {
        const principal =
          authenticator.authenticateAdminHeaders(req.headers) ||
          (await authenticateAgentPrincipal(req, authenticator, agentRegistry));
        if (!principal) {
          return sendJson(res, 401, {
            error: 'Unauthorized: invalid or missing Bearer token',
          });
        }
        const discovered = upstreamManager ? upstreamManager.listTools() : [];
        // Least privilege: agents only see non-denied tools; admins see full catalog.
        const tools =
          principal.role === 'admin'
            ? discovered
            : discovered.filter(
                (t) =>
                  policyEngine.evaluate({
                    serverId: t.serverId,
                    toolName: t.toolName,
                    agentId: principal.id,
                  }).action !== 'deny'
              );
        return sendJson(res, 200, {
          mode: config.upstreamMode,
          upstreams: upstreamManager ? upstreamManager.status() : [],
          tools,
        });
      }

      if (req.method === 'POST' && url.pathname === '/api/tools/refresh') {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        if (!upstreamManager) {
          return sendJson(res, 200, {
            mode: config.upstreamMode,
            diffs: [],
            errors: [],
            status: [],
            tools: [],
          });
        }
        const report = await upstreamManager.refreshAllTools();
        return sendJson(res, 200, {
          mode: config.upstreamMode,
          ...report,
        });
      }

      if (req.method === 'GET' && url.pathname === '/api/metrics') {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        return sendJson(res, 200, gateway.getMetricsSnapshot());
      }

      if (req.method === 'GET' && url.pathname === '/api/system/info') {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        return sendJson(res, 200, {
          status: 'ok',
          environment: config.nodeEnv,
          mode: config.upstreamMode,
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
        });
      }

      // Main gateway interception endpoint for authenticated agent tool calls
      if (req.method === 'POST' && url.pathname === '/mcp/call') {
        const body = await readJsonBody(req);
        const agentPrincipal = await requireAgentAuth(req, res, authenticator, config, body, agentRegistry);
        if (!agentPrincipal) return;

        if (
          typeof body.sessionId !== 'string' ||
          !body.sessionId.trim() ||
          typeof body.serverId !== 'string' ||
          !body.serverId.trim() ||
          typeof body.toolName !== 'string' ||
          !body.toolName.trim()
        ) {
          return sendJson(res, 400, {
            error: 'Missing required string fields: sessionId, serverId, toolName',
          });
        }
        if (
          body.args !== undefined &&
          (body.args === null || typeof body.args !== 'object' || Array.isArray(body.args))
        ) {
          return sendJson(res, 400, { error: 'args must be a JSON object when provided' });
        }

        // Never allow untrusted body fields to carry auth credentials downstream.
        const rawMetadata =
          body.metadata && typeof body.metadata === 'object' && !Array.isArray(body.metadata)
            ? { ...body.metadata }
            : {};
        delete rawMetadata.authorization;
        delete rawMetadata.authToken;

        const serverId = body.serverId.trim();
        const toolName = body.toolName.trim();
        assertSafeServerId(serverId);
        assertSafeIdentifier(toolName, 'toolName');

        const result = await gateway.handleToolCall({
          sessionId: body.sessionId.trim(),
          agentId: agentPrincipal.id,
          serverId,
          toolName,
          args: body.args ?? {},
          approvalId:
            typeof body.approvalId === 'string' && body.approvalId.trim()
              ? body.approvalId.trim()
              : undefined,
          metadata: {
            ...rawMetadata,
            agentAuthMethod: agentPrincipal.authMethod,
          },
        });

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
          return sendJson(res, 403, {
            ok: false,
            auditId: result.auditId,
            decision: 'blocked_guardrail',
            riskLevel: result.riskLevel,
            reason: result.reason,
            latencyMs: result.latencyMs,
            quarantined: true,
          });
        }
        return sendJson(res, status, result);
      }

      // ------------------------------------------------------------------
      // Multi-Agent Registry endpoints (strictly admin-authenticated)
      // ------------------------------------------------------------------
      const syncDynamicPolicies = async () => {
        if (policyStore && typeof policyStore.listEnabledEngineRules === 'function') {
          const rules = await policyStore.listEnabledEngineRules();
          policyEngine.setDynamicRules(rules);
        }
      };

      if (req.method === 'GET' && url.pathname === '/api/agents') {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const regAgents = await agentRegistry.list();
        const regIds = new Set(regAgents.map((a) => a.agentId));
        const envAgents = (authenticator.agentCredentials || [])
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
          }));
        const all = [...regAgents, ...envAgents];
        const views = await Promise.all(
          all.map((a) => buildAgentView(a, { policyEngine, upstreamManager, sessionRecorder }))
        );
        return sendJson(res, 200, { agents: views });
      }

      if (req.method === 'POST' && url.pathname === '/api/agents') {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const body = await readJsonBody(req);
        const { agent, token } = await agentRegistry.create({
          agentId: body.agentId,
          displayName: body.displayName,
          description: body.description,
        });
        await auditAdminAction(auditStore, {
          decision: 'agent_registered',
          admin,
          targetAgentId: agent.agentId,
          resource: 'agents.create',
          summary: `Agent '${agent.agentId}' registered by admin '${admin.id}'`,
          riskLevel: 'high',
          metadata: { agentId: agent.agentId, displayName: agent.displayName, tokenVersion: agent.tokenVersion },
        });
        return sendJson(res, 201, {
          agent: await buildAgentView(agent, { policyEngine, upstreamManager, sessionRecorder }),
          token,
          warning: 'Copy this credential now. Only a SHA-256 hash is stored and it cannot be retrieved again.',
        });
      }

      const agentGetMatch = url.pathname.match(/^\/api\/agents\/([^/]+)$/);
      if (req.method === 'GET' && agentGetMatch) {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const agentId = decodeRouteParam(agentGetMatch[1], 'agentId');
        let agent = await agentRegistry.get(agentId);
        if (!agent) {
          const envMatch = (authenticator.agentCredentials || []).find((c) => c.id === agentId);
          if (!envMatch) return sendJson(res, 404, { error: 'Agent not found' });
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
        const rules = await policyStore.list({ agentId, includeDisabled: true });
        return sendJson(res, 200, {
          agent: await buildAgentView(agent, { policyEngine, upstreamManager, sessionRecorder }),
          rules,
        });
      }

      const agentUpdateMatch = url.pathname.match(/^\/api\/agents\/([^/]+)(?:\/update)?$/);
      if ((req.method === 'PATCH' || (req.method === 'POST' && url.pathname.endsWith('/update'))) && agentUpdateMatch) {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const agentId = decodeRouteParam(agentUpdateMatch[1], 'agentId');
        const body = await readJsonBody(req);
        const updated = await agentRegistry.update(agentId, {
          displayName: body.displayName,
          description: body.description,
        });
        await auditAdminAction(auditStore, {
          decision: 'agent_updated',
          admin,
          targetAgentId: updated.agentId,
          resource: 'agents.update',
          summary: `Agent '${updated.agentId}' metadata updated by admin '${admin.id}'`,
          riskLevel: 'medium',
          metadata: { agentId: updated.agentId, displayName: updated.displayName },
        });
        return sendJson(res, 200, {
          agent: await buildAgentView(updated, { policyEngine, upstreamManager, sessionRecorder }),
        });
      }

      const agentStatusMatch = url.pathname.match(/^\/api\/agents\/([^/]+)\/status$/);
      if (req.method === 'POST' && agentStatusMatch) {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const agentId = decodeRouteParam(agentStatusMatch[1], 'agentId');
        const body = await readJsonBody(req);
        const nextStatus = body.status;
        if (nextStatus !== 'active' && nextStatus !== 'disabled') {
          return sendJson(res, 400, { error: "status must be 'active' or 'disabled'" });
        }
        const updated = await agentRegistry.setStatus(agentId, nextStatus);
        await auditAdminAction(auditStore, {
          decision: nextStatus === 'active' ? 'agent_enabled' : 'agent_disabled',
          admin,
          targetAgentId: updated.agentId,
          resource: 'agents.status',
          summary: `Agent '${updated.agentId}' set to '${nextStatus}' by admin '${admin.id}'`,
          riskLevel: nextStatus === 'disabled' ? 'high' : 'medium',
          metadata: { agentId: updated.agentId, status: nextStatus },
        });
        return sendJson(res, 200, {
          agent: await buildAgentView(updated, { policyEngine, upstreamManager, sessionRecorder }),
        });
      }

      const agentRotateMatch = url.pathname.match(/^\/api\/agents\/([^/]+)\/rotate-token$/);
      if (req.method === 'POST' && agentRotateMatch) {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const agentId = decodeRouteParam(agentRotateMatch[1], 'agentId');
        const { agent, token } = await agentRegistry.rotateToken(agentId);
        await auditAdminAction(auditStore, {
          decision: 'agent_token_rotated',
          admin,
          targetAgentId: agent.agentId,
          resource: 'agents.rotate_token',
          summary: `Credential rotated for agent '${agent.agentId}' (v${agent.tokenVersion}) by admin '${admin.id}'`,
          riskLevel: 'high',
          metadata: { agentId: agent.agentId, tokenVersion: agent.tokenVersion },
        });
        return sendJson(res, 200, {
          agent: await buildAgentView(agent, { policyEngine, upstreamManager, sessionRecorder }),
          token,
          warning: 'Copy this rotated credential now. The previous token is revoked and this value cannot be retrieved again.',
        });
      }

      const agentRevokeMatch = url.pathname.match(/^\/api\/agents\/([^/]+)\/revoke-token$/);
      if (req.method === 'POST' && agentRevokeMatch) {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const agentId = decodeRouteParam(agentRevokeMatch[1], 'agentId');
        const agent = await agentRegistry.revokeToken(agentId);
        await auditAdminAction(auditStore, {
          decision: 'agent_token_revoked',
          admin,
          targetAgentId: agent.agentId,
          resource: 'agents.revoke_token',
          summary: `Credential revoked for agent '${agent.agentId}' (v${agent.tokenVersion}) by admin '${admin.id}'`,
          riskLevel: 'critical',
          metadata: { agentId: agent.agentId, tokenVersion: agent.tokenVersion },
        });
        return sendJson(res, 200, {
          agent: await buildAgentView(agent, { policyEngine, upstreamManager, sessionRecorder }),
        });
      }

      // ------------------------------------------------------------------
      // Policy Administration endpoints (strictly admin-authenticated)
      // ------------------------------------------------------------------
      if (req.method === 'GET' && url.pathname === '/api/policies') {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const filterAgentId = url.searchParams.get('agentId') || undefined;
        const includeDisabled = url.searchParams.get('includeDisabled') === 'true';
        const rules = await policyStore.list({ agentId: filterAgentId, includeDisabled });
        return sendJson(res, 200, {
          version: policy.version,
          defaultAction: policy.defaultAction || 'deny',
          defaultRiskLevel: policy.defaultRiskLevel || 'high',
          defaultRateLimit: policy.defaultRateLimit,
          staticRules: policy.rules,
          rules,
        });
      }

      if (req.method === 'POST' && url.pathname === '/api/policies/evaluate') {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const body = await readJsonBody(req);
        const serverId = typeof body.serverId === 'string' ? body.serverId.trim() : '';
        const toolName = typeof body.toolName === 'string' ? body.toolName.trim() : '';
        assertSafeServerId(serverId);
        assertSafeIdentifier(toolName, 'toolName');
        const agentId =
          typeof body.agentId === 'string' && body.agentId.trim()
            ? assertValidAgentId(body.agentId)
            : '';
        const evaluation = policyEngine.evaluate({ serverId, toolName, agentId });
        return sendJson(res, 200, {
          dryRun: true,
          request: { agentId: agentId || null, serverId, toolName },
          evaluation,
        });
      }

      if (req.method === 'POST' && url.pathname === '/api/policies/rules') {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const body = await readJsonBody(req);

        // If scoped to an agentId, validate identifier format.
        if (body.agentId !== undefined && body.agentId !== null && body.agentId !== '') {
          assertValidAgentId(body.agentId);
        }

        // Prevent creating a rule that attempts to weaken a stricter global security floor.
        if (body.agentId && body.action && ['allow', 'require_approval'].includes(String(body.action))) {
          const stricter = policyEngine.findStricterGlobalRule({
            server: String(body.server || ''),
            tool: String(body.tool || ''),
            action: /** @type {'allow' | 'require_approval' | 'deny'} */ (String(body.action)),
          });
          if (stricter) {
            return sendJson(res, 409, {
              error: `Cannot weaken global ${stricter.action} restriction (${stricter.server}:${stricter.tool}) with agent-specific '${body.action}' rule`,
            });
          }
        }

        const rule = await policyStore.create(body, admin.id);
        await syncDynamicPolicies();
        await auditAdminAction(auditStore, {
          decision: 'policy_rule_created',
          admin,
          targetAgentId: rule.agentId || admin.id,
          resource: 'policies.create',
          summary: `Policy rule ${rule.id} created (${rule.agentId || 'global'}: ${rule.server}:${rule.tool} -> ${rule.action}) by admin '${admin.id}'`,
          riskLevel: rule.action === 'allow' ? 'high' : 'medium',
          metadata: {
            ruleId: rule.id,
            agentId: rule.agentId,
            server: rule.server,
            tool: rule.tool,
            action: rule.action,
            riskLevel: rule.riskLevel,
          },
        });
        return sendJson(res, 201, { rule });
      }

      const ruleUpdateMatch = url.pathname.match(/^\/api\/policies\/rules\/([^/]+)(?:\/update)?$/);
      if (
        (req.method === 'PATCH' || (req.method === 'POST' && url.pathname.endsWith('/update'))) &&
        ruleUpdateMatch
      ) {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const ruleId = decodeRouteParam(ruleUpdateMatch[1], 'ruleId');
        const body = await readJsonBody(req);
        const existing = await policyStore.get(ruleId);
        if (!existing) return sendJson(res, 404, { error: `Policy rule '${ruleId}' not found` });

        if (
          existing.agentId &&
          body.action &&
          ['allow', 'require_approval'].includes(String(body.action))
        ) {
          const stricter = policyEngine.findStricterGlobalRule({
            server: existing.server,
            tool: existing.tool,
            action: /** @type {'allow' | 'require_approval' | 'deny'} */ (String(body.action)),
          });
          if (stricter) {
            return sendJson(res, 409, {
              error: `Cannot weaken global ${stricter.action} restriction (${stricter.server}:${stricter.tool}) with agent-specific '${body.action}' rule`,
            });
          }
        }

        const updated = await policyStore.update(ruleId, body, admin.id);
        await syncDynamicPolicies();
        await auditAdminAction(auditStore, {
          decision: 'policy_rule_updated',
          admin,
          targetAgentId: updated.agentId || admin.id,
          resource: 'policies.update',
          summary: `Policy rule ${updated.id} updated (${updated.server}:${updated.tool} -> ${updated.action}, enabled=${updated.enabled}) by admin '${admin.id}'`,
          riskLevel: updated.action === 'allow' ? 'high' : 'medium',
          metadata: {
            ruleId: updated.id,
            agentId: updated.agentId,
            action: updated.action,
            enabled: updated.enabled,
            riskLevel: updated.riskLevel,
          },
        });
        return sendJson(res, 200, { rule: updated });
      }

      const ruleRevokeMatch = url.pathname.match(/^\/api\/policies\/rules\/([^/]+)(?:\/revoke)?$/);
      if (
        (req.method === 'DELETE' || (req.method === 'POST' && url.pathname.endsWith('/revoke'))) &&
        ruleRevokeMatch
      ) {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const ruleId = decodeRouteParam(ruleRevokeMatch[1], 'ruleId');
        const revoked = await policyStore.revoke(ruleId, admin.id);
        await syncDynamicPolicies();
        await auditAdminAction(auditStore, {
          decision: 'policy_rule_revoked',
          admin,
          targetAgentId: revoked.agentId || admin.id,
          resource: 'policies.revoke',
          summary: `Policy rule ${revoked.id} revoked (${revoked.agentId || 'global'}: ${revoked.server}:${revoked.tool}) by admin '${admin.id}'`,
          riskLevel: 'high',
          metadata: { ruleId: revoked.id, agentId: revoked.agentId, server: revoked.server, tool: revoked.tool },
        });
        return sendJson(res, 200, { rule: revoked });
      }

      // Human Approval Inbox endpoints
      if (req.method === 'GET' && url.pathname === '/api/approvals') {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const status = url.searchParams.get('status') || undefined;
        const approvals = await approvalInbox.list({ status });
        return sendJson(res, 200, { approvals });
      }

      const resolveMatch = url.pathname.match(/^\/api\/approvals\/([^/]+)\/resolve$/);
      if (req.method === 'POST' && resolveMatch) {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const approvalId = decodeRouteParam(resolveMatch[1], 'approvalId');

        const body = await readJsonBody(req);
        if (!['approve', 'reject'].includes(body.decision)) {
          return sendJson(res, 400, { error: "decision must be 'approve' or 'reject'" });
        }

        // Reject attempts to spoof a different reviewer identity in the request body.
        const claimedReviewer =
          typeof body.reviewer === 'string' && body.reviewer.trim() ? body.reviewer.trim() : null;
        if (claimedReviewer && claimedReviewer !== admin.id) {
          return sendJson(res, 403, {
            error: `Forbidden: body.reviewer '${claimedReviewer}' does not match authenticated reviewer '${admin.id}'`,
          });
        }

        const resolved = await approvalInbox.resolve(approvalId, {
          decision: body.decision,
          reviewer: admin.id,
          note: typeof body.note === 'string' ? body.note : undefined,
        });

        await gateway.recordApprovalResolution(resolved, admin);
        return sendJson(res, 200, { approval: resolved });
      }

      // Audit Log endpoints
      if (req.method === 'GET' && url.pathname === '/api/audit') {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const entries = await auditStore.list({
          limit: Number(url.searchParams.get('limit') || 100),
          sessionId: url.searchParams.get('sessionId') || undefined,
          decision: url.searchParams.get('decision') || undefined,
        });
        return sendJson(res, 200, { entries });
      }

      if (req.method === 'GET' && url.pathname === '/api/audit/verify') {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const ordered = await auditStore.allOrdered();
        return sendJson(res, 200, verifyAuditChain(ordered));
      }

      // Session trace & replay endpoints (admin-authenticated)
      if (req.method === 'GET' && url.pathname === '/api/sessions') {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const rawLimit = Number(url.searchParams.get('limit') || 25);
        const rawOffset = Number(url.searchParams.get('offset') || 0);
        const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(rawLimit), 1), 200) : 25;
        const offset = Number.isFinite(rawOffset)
          ? Math.min(Math.max(Math.trunc(rawOffset), 0), 1_000_000)
          : 0;
        const filters = {
          limit,
          offset,
          agentId: url.searchParams.get('agentId') || undefined,
          sessionId: url.searchParams.get('sessionId') || undefined,
          q: url.searchParams.get('q') || undefined,
          agentQuery: url.searchParams.get('agentQuery') || undefined,
          sessionQuery: url.searchParams.get('sessionQuery') || undefined,
          since: url.searchParams.get('since') || undefined,
        };
        const sessions = await sessionRecorder.list(filters);
        const total =
          typeof sessionRecorder.count === 'function'
            ? await sessionRecorder.count(filters)
            : offset + sessions.length;
        return sendJson(res, 200, {
          sessions,
          limit,
          offset,
          total,
          hasMore: offset + sessions.length < total,
        });
      }

      const sessionGetMatch = url.pathname.match(/^\/api\/sessions\/([^/]+)$/);
      if (req.method === 'GET' && sessionGetMatch) {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const sessionId = decodeRouteParam(sessionGetMatch[1], 'sessionId');
        const trace = await sessionRecorder.get(sessionId);
        if (!trace) return sendJson(res, 404, { error: 'Session trace not found' });

        const rawEventsLimit = Number(url.searchParams.get('eventsLimit') || 100);
        const rawEventsOffset = Number(url.searchParams.get('eventsOffset') || 0);
        const eventsLimit = Number.isFinite(rawEventsLimit)
          ? Math.min(Math.max(Math.trunc(rawEventsLimit), 1), 500)
          : 100;
        const eventsOffset = Number.isFinite(rawEventsOffset)
          ? Math.min(Math.max(Math.trunc(rawEventsOffset), 0), 1_000_000)
          : 0;
        const pagedEvents = trace.events.slice(eventsOffset, eventsOffset + eventsLimit);

        return sendJson(res, 200, {
          sessionId: trace.sessionId,
          agentId: trace.agentId,
          recordedAt: trace.recordedAt,
          ...(trace.label ? { label: trace.label } : {}),
          eventCount: trace.events.length,
          eventsOffset,
          eventsLimit,
          events: pagedEvents,
        });
      }

      const replayMatch = url.pathname.match(/^\/api\/sessions\/([^/]+)\/replay$/);
      if (req.method === 'POST' && replayMatch) {
        const admin = requireAdminAuth(req, res, authenticator, config);
        if (!admin) return;
        const sessionId = decodeRouteParam(replayMatch[1], 'sessionId');
        const trace = await sessionRecorder.get(sessionId);
        if (!trace) return sendJson(res, 404, { error: 'Session trace not found' });
        const candidate = new SecurityGateway({
          policyEngine,
          rateLimiter: new InMemoryRateLimiter(),
          auditStore: new InMemoryAuditStore(),
          approvalInbox: new ApprovalInbox(),
        });
        const report = await replaySession(trace, candidate);
        return sendJson(res, 200, report);
      }

      return sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      if (
        err instanceof HttpError ||
        err instanceof ApprovalError ||
        err instanceof McpUpstreamError ||
        err instanceof SessionOwnershipError ||
        err instanceof RegistryError
      ) {
        return sendJson(res, err.statusCode, { error: err.message });
      }
      return sendJson(res, 500, { error: 'Internal gateway error' });
    }
  });
  // Protect against slowloris / hung HTTP connections without affecting normal MCP calls.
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

  const sessionRecorder = stores.sessionRecorder;
  const agentRegistry = stores.agentRegistry;
  const policyStore = stores.policyStore;
  const initialDynamicRules = await policyStore.listEnabledEngineRules();
  if (initialDynamicRules.length > 0) {
    policyEngine.setDynamicRules(initialDynamicRules);
  }
  const gateway = new SecurityGateway({
    policyEngine,
    rateLimiter: stores.rateLimiter,
    auditStore: stores.auditStore,
    approvalInbox: stores.approvalInbox,
    sessionRecorder,
  });
  if (upstreamManager) {
    gateway.setDefaultUpstreamExecutor(upstreamManager.createGatewayExecutor(gateway));
  }

  const server = createGatewayServer({
    config,
    policy,
    policyEngine,
    authenticator,
    auditStore: stores.auditStore,
    approvalInbox: stores.approvalInbox,
    sessionRecorder,
    gateway,
    upstreamManager,
    agentRegistry,
    policyStore,
    backends: stores.backends,
  });

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    const forceTimer = setTimeout(() => {
      process.exit(1);
    }, 10_000);
    forceTimer.unref?.();

    server.closeIdleConnections?.();
    await new Promise((resolve) => server.close(() => resolve()));
    if (upstreamManager) {
      await upstreamManager.closeAll().catch(() => {});
    }
    await stores.close().catch(() => {});
    clearTimeout(forceTimer);
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  server.listen(config.port, config.host, () => {
    console.log(
      `NEXORA GUARD Gateway listening on http://${config.host}:${config.port} (env=${config.nodeEnv}, audit=${stores.backends.auditStore}, approvals=${stores.backends.approvalInbox}, sessions=${stores.backends.sessionRecorder}, rateLimit=${stores.backends.rateLimiter})`
    );
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startServer().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
