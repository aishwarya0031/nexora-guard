import { extractBearerToken } from '../auth.mjs';
import { sha256Canonical } from '../policy.mjs';

export class HttpError extends Error {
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

/**
 * Verifies admin authentication on protected management endpoints.
 * Fails closed unless explicit `allowInsecureDevAuth` is enabled outside production.
 */
export function requireAdminAuth(req, reply, authenticator, config) {
  if (!authenticator.hasAdminCredentials()) {
    if (!config.isProduction && config.allowInsecureDevAuth) {
      return { id: 'insecure-dev-admin', role: /** @type {'admin'} */ ('admin'), authMethod: /** @type {'bearer_token'} */ ('bearer_token') };
    }
    reply.code(401).send({ error: 'Unauthorized: admin authentication is not configured' });
    return null;
  }

  const principal = authenticator.authenticateAdminHeaders(req.headers);
  if (!principal) {
    reply.code(401).send({ error: 'Unauthorized: invalid or missing admin Bearer token' });
    return null;
  }
  return principal;
}

/**
 * Authenticates an agent Bearer token against persistent `agentRegistry` first,
 * falling back to static env-configured credentials only if that agent ID is NOT
 * managed in the persistent registry (so disabling/rotating/revoking overrides env).
 */
export async function authenticateAgentPrincipal(req, authenticator, agentRegistry) {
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
 * Verifies agent authentication on POST /mcp/call without calling `registry.list()`
 * on the request hot path (uses cached `hasAnyAgents()`).
 */
export async function requireAgentAuth(req, reply, authenticator, config, body, agentRegistry) {
  const claimedAgentId =
    typeof body.agentId === 'string' && body.agentId.trim() ? body.agentId.trim() : null;

  const hasAnyEnvAgent = authenticator.hasAgentCredentials();
  let hasAnyRegistryAgent = false;
  if (!hasAnyEnvAgent && agentRegistry) {
    if (typeof agentRegistry.hasAnyAgents === 'function') {
      hasAnyRegistryAgent = await agentRegistry.hasAnyAgents();
    } else if (typeof agentRegistry.list === 'function') {
      hasAnyRegistryAgent = (await agentRegistry.list()).length > 0;
    }
  }

  if (!hasAnyEnvAgent && !hasAnyRegistryAgent) {
    if (!config.isProduction && config.allowInsecureDevAuth) {
      if (!claimedAgentId) {
        reply.code(400).send({ error: 'Missing required field: agentId (insecure dev mode)' });
        return null;
      }
      return { id: claimedAgentId, role: /** @type {'agent'} */ ('agent'), authMethod: /** @type {'bearer_token'} */ ('bearer_token') };
    }
    reply.code(401).send({ error: 'Unauthorized: agent authentication is not configured' });
    return null;
  }

  const principal = await authenticateAgentPrincipal(req, authenticator, agentRegistry);
  if (!principal) {
    reply.code(401).send({ error: 'Unauthorized: invalid, revoked, or disabled agent Bearer token' });
    return null;
  }

  if (claimedAgentId && claimedAgentId !== principal.id) {
    reply.code(403).send({
      error: `Forbidden: body.agentId '${claimedAgentId}' does not match authenticated agent '${principal.id}'`,
    });
    return null;
  }

  return principal;
}

/**
 * Records a sensitive admin action in the append-only audit chain.
 * Never logs plaintext credentials or token hashes.
 */
export async function auditAdminAction(
  auditStore,
  { decision, admin, targetAgentId, resource, summary, riskLevel = 'high', metadata = {}, requestId = null }
) {
  const safeMeta = {
    actor: admin.id,
    actorRole: admin.role,
    authMethod: admin.authMethod,
    ...(requestId ? { requestId } : {}),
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
 * Builds combined public agent list view.
 */
export async function buildAgentView(agent, { policyEngine, upstreamManager, sessionRecorder }) {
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
