import crypto from 'node:crypto';
import { extractBearerToken } from '../auth.mjs';
import { sha256Canonical } from '../policy.mjs';
import { hasRole, hashSessionSecret } from '../tenancy.mjs';
import { DEFAULT_TENANT_ID, assertValidTenantId } from '../tenant-db.mjs';

export const SESSION_COOKIE_NAME = 'ng_session';
export const CSRF_COOKIE_NAME = 'ng_csrf';

/**
 * Formats a Set-Cookie header value for the readable same-origin CSRF cookie.
 * NOTE: Server ALWAYS verifies X-CSRF-Token against the SHA-256 hash stored
 * in `user_sessions.csrf_token_hash` via `crypto.timingSafeEqual` (never naive cookie equality).
 * @param {string} token
 * @param {{ secure?: boolean; maxAgeSeconds?: number }} [opts]
 */
export function buildCsrfCookie(token, { secure = false, maxAgeSeconds = 7 * 24 * 60 * 60 } = {}) {
  const parts = [
    `${CSRF_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'SameSite=Lax',
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
  ];
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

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
 * Parses Cookie header into a simple map.
 * @param {string | string[] | undefined} header
 * @returns {Record<string, string>}
 */
export function parseCookieHeader(header) {
  /** @type {Record<string, string>} */
  const out = {};
  if (typeof header !== 'string' || !header.trim()) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const rawVal = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(rawVal);
    } catch {
      out[key] = rawVal;
    }
  }
  return out;
}

/**
 * Formats a Set-Cookie header value for the HTTP-only session cookie.
 * @param {string} token
 * @param {{ secure?: boolean; maxAgeSeconds?: number }} [opts]
 */
export function buildSessionCookie(token, { secure = false, maxAgeSeconds = 7 * 24 * 60 * 60 } = {}) {
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
  ];
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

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
 * Verifies CSRF token header in constant time for cookie-authenticated mutations.
 * @param {any} req
 * @param {import('../types.d.ts').AuthenticatedPrincipal} principal
 */
export function verifyCsrfToken(req, principal) {
  if (principal.authMethod !== 'session_cookie') return true;
  const method = String(req.method || 'GET').toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return true;
  const headerToken = typeof req.headers?.['x-csrf-token'] === 'string' ? req.headers['x-csrf-token'].trim() : '';
  if (!headerToken || !principal.csrfTokenHash) return false;
  const a = Buffer.from(hashSessionSecret(headerToken), 'hex');
  const b = Buffer.from(principal.csrfTokenHash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/**
 * Authenticates a human principal via either:
 * 1) Bootstrap/break-glass Admin Bearer token (granted `owner` role, tenant from X-Tenant-Id or default)
 * 2) HTTP-only `ng_session` cookie (role + tenant strictly from DB membership)
 *
 * @param {any} req
 * @param {any} authenticator
 * @param {any} [tenantStore]
 * @returns {Promise<import('../types.d.ts').AuthenticatedPrincipal | null>}
 */
export async function authenticateHumanPrincipal(req, authenticator, tenantStore) {
  // 1) Break-glass / bootstrap Bearer token
  const bearerPrincipal = authenticator.authenticateAdminHeaders(req.headers);
  if (bearerPrincipal) {
    const rawTenantHeader = req.headers?.['x-tenant-id'];
    const tenantId =
      typeof rawTenantHeader === 'string' && rawTenantHeader.trim()
        ? assertValidTenantId(rawTenantHeader.trim())
        : DEFAULT_TENANT_ID;
    return {
      ...bearerPrincipal,
      role: 'owner',
      tenantId,
    };
  }

  // 2) HTTP-only cookie session
  if (tenantStore && typeof tenantStore.authenticateSession === 'function') {
    const cookies = parseCookieHeader(req.headers?.cookie);
    const rawSession = cookies[SESSION_COOKIE_NAME];
    if (rawSession) {
      const session = await tenantStore.authenticateSession(rawSession);
      if (session) {
        return {
          id: session.userId,
          email: session.email,
          name: session.name,
          role: /** @type {any} */ (session.role),
          tenantId: session.tenantId,
          sessionId: session.sessionId,
          csrfTokenHash: session.csrfTokenHash,
          authMethod: 'session_cookie',
        };
      }
    }
  }

  return null;
}

/**
 * Verifies admin/user authentication, CSRF (for cookie sessions), tenant boundary,
 * and minimum organization role (`viewer` | `reviewer` | `admin` | `owner`).
 *
 * Fails closed unless explicit `allowInsecureDevAuth` is enabled outside production.
 *
 * @param {any} req
 * @param {any} reply
 * @param {any} authenticator
 * @param {any} config
 * @param {{ tenantStore?: any; minRole?: 'viewer' | 'reviewer' | 'admin' | 'owner'; skipCsrf?: boolean }} [options]
 * @returns {Promise<import('../types.d.ts').AuthenticatedPrincipal | null>}
 */
export async function requireAdminAuth(req, reply, authenticator, config, options = {}) {
  const cookies = parseCookieHeader(req.headers?.cookie);
  const hasSessionCookie = Boolean(cookies[SESSION_COOKIE_NAME]);
  const hasAdminCreds = authenticator.hasAdminCredentials();

  if (!hasAdminCreds && !hasSessionCookie) {
    if (!config.isProduction && config.allowInsecureDevAuth) {
      return {
        id: 'insecure-dev-admin',
        tenantId: DEFAULT_TENANT_ID,
        role: 'owner',
        authMethod: 'bearer_token',
      };
    }
    reply.code(401).send({ error: 'Unauthorized: admin authentication is not configured' });
    return null;
  }

  const principal = await authenticateHumanPrincipal(req, authenticator, options.tenantStore);
  if (!principal) {
    reply.code(401).send({ error: 'Unauthorized: invalid or missing admin credentials' });
    return null;
  }

  // Prevent cross-tenant header spoofing on cookie sessions
  if (principal.authMethod === 'session_cookie') {
    const rawHeader = req.headers?.['x-tenant-id'];
    if (typeof rawHeader === 'string' && rawHeader.trim()) {
      const requestedTenant = assertValidTenantId(rawHeader.trim());
      if (requestedTenant !== principal.tenantId) {
        reply.code(403).send({ error: 'Forbidden: X-Tenant-Id does not match active session organization' });
        return null;
      }
    }
    if (!options.skipCsrf && !verifyCsrfToken(req, principal)) {
      reply.code(403).send({ error: 'Forbidden: invalid or missing X-CSRF-Token' });
      return null;
    }
  }

  const minRole = options.minRole;
  if (minRole && principal.role !== 'admin' && !hasRole(principal.role, minRole)) {
    reply.code(403).send({ error: `Forbidden: role '${principal.role}' lacks required permission '${minRole}'` });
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
    if (regPrincipal) {
      return {
        ...regPrincipal,
        tenantId: regPrincipal.tenantId || DEFAULT_TENANT_ID,
      };
    }
  }

  const staticPrincipal = authenticator.authenticateAgentHeaders(req.headers);
  if (staticPrincipal) {
    if (agentRegistry && typeof agentRegistry.has === 'function') {
      const managedInRegistry = await agentRegistry.has(staticPrincipal.id, { tenantId: DEFAULT_TENANT_ID });
      if (managedInRegistry) {
        return null;
      }
    }
    return {
      ...staticPrincipal,
      tenantId: DEFAULT_TENANT_ID,
    };
  }
  return null;
}

/**
 * Verifies agent authentication on POST /mcp/call without calling `registry.list()`
 * on the request hot path (uses cached `hasAnyAgents()`).
 * Rejects both conflicting `body.agentId` and conflicting `body.tenantId` with HTTP 403.
 */
export async function requireAgentAuth(req, reply, authenticator, config, body, agentRegistry) {
  const claimedAgentId =
    typeof body.agentId === 'string' && body.agentId.trim() ? body.agentId.trim() : null;
  const claimedTenantId =
    typeof body.tenantId === 'string' && body.tenantId.trim() ? body.tenantId.trim() : null;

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
      return {
        id: claimedAgentId,
        tenantId: claimedTenantId ? assertValidTenantId(claimedTenantId) : DEFAULT_TENANT_ID,
        role: /** @type {'agent'} */ ('agent'),
        authMethod: /** @type {'bearer_token'} */ ('bearer_token'),
      };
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
  if (claimedTenantId && claimedTenantId.toLowerCase() !== String(principal.tenantId || DEFAULT_TENANT_ID).toLowerCase()) {
    reply.code(403).send({
      error: 'Forbidden: body.tenantId does not match authenticated agent organization',
    });
    return null;
  }

  return principal;
}

/**
 * Records a sensitive admin action in the tenant's append-only audit chain.
 * Never logs plaintext credentials or token hashes.
 */
export async function auditAdminAction(
  auditStore,
  { decision, admin, targetAgentId, resource, summary, riskLevel = 'high', metadata = {}, requestId = null }
) {
  const tenantId = admin.tenantId || DEFAULT_TENANT_ID;
  const safeMeta = {
    actor: admin.id,
    actorRole: admin.role,
    authMethod: admin.authMethod,
    ...(requestId ? { requestId } : {}),
    ...metadata,
  };
  return auditStore.append(
    {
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
    },
    { tenantId }
  );
}

/**
 * Builds combined public agent list view (tenant-scoped).
 */
export async function buildAgentView(agent, { policyEngine, upstreamManager, sessionRecorder, tenantId = DEFAULT_TENANT_ID }) {
  const discovered = upstreamManager ? upstreamManager.listTools() : [];
  const allowedTools = discovered
    .map((t) => ({
      name: t.name,
      serverId: t.serverId,
      toolName: t.toolName,
      action: policyEngine.evaluate({
        tenantId,
        serverId: t.serverId,
        toolName: t.toolName,
        agentId: agent.agentId,
      }).action,
    }))
    .filter((t) => t.action !== 'deny');

  let sessionCount = 0;
  let lastActivityAt = null;
  if (sessionRecorder && typeof sessionRecorder.list === 'function') {
    const recent = await sessionRecorder.list({ tenantId, agentId: agent.agentId, limit: 10, offset: 0 });
    sessionCount =
      typeof sessionRecorder.count === 'function'
        ? await sessionRecorder.count({ tenantId, agentId: agent.agentId })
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
    tenantId,
    allowedTools,
    recentActivity: {
      sessionCount,
      lastActivityAt,
    },
  };
}
