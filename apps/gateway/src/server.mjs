import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { loadConfig, loadPolicyFromFile, validateConfig } from './config.mjs';
import { TokenAuthenticator } from './auth.mjs';
import { PolicyEngine } from './policy.mjs';
import { InMemoryRateLimiter } from './rate-limiter.mjs';
import { InMemoryAuditStore, verifyAuditChain } from './audit.mjs';
import { ApprovalError, ApprovalInbox } from './approvals.mjs';
import { PostgresSessionRecorder, SessionOwnershipError, SessionRecorder, replaySession } from './replay.mjs';
import { SecurityGateway } from './gateway.mjs';
import { createRuntimeStores } from './stores.mjs';
import { McpUpstreamError, McpUpstreamManager, assertSafeIdentifier, assertSafeServerId } from './mcp-client.mjs';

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
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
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
 * Verifies agent authentication on POST /mcp/call.
 * Identity is always derived from verified credentials (never untrusted body.agentId).
 */
function requireAgentAuth(req, res, authenticator, config, body) {
  const claimedAgentId =
    typeof body.agentId === 'string' && body.agentId.trim() ? body.agentId.trim() : null;

  if (!authenticator.hasAgentCredentials()) {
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

  const principal = authenticator.authenticateAgentHeaders(req.headers);
  if (!principal) {
    sendJson(res, 401, { error: 'Unauthorized: invalid or missing agent Bearer token' });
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
 * Creates the HTTP server instance without calling listen(), enabling clean integration testing.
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
  backends = {
    auditStore: 'in_memory',
    approvalInbox: 'in_memory',
    rateLimiter: 'in_memory',
  },
}) {
  return http.createServer(async (req, res) => {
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
          authenticator.authenticateAgentHeaders(req.headers);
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

      // Main gateway interception endpoint for authenticated agent tool calls
      if (req.method === 'POST' && url.pathname === '/mcp/call') {
        const body = await readJsonBody(req);
        const agentPrincipal = requireAgentAuth(req, res, authenticator, config, body);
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
        const rawLimit = Number(url.searchParams.get('limit') || 50);
        const rawOffset = Number(url.searchParams.get('offset') || 0);
        const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(rawLimit), 1), 200) : 50;
        const offset = Number.isFinite(rawOffset) ? Math.max(Math.trunc(rawOffset), 0) : 0;
        const sessions = await sessionRecorder.list({
          limit,
          offset,
          agentId: url.searchParams.get('agentId') || undefined,
          sessionId: url.searchParams.get('sessionId') || undefined,
          since: url.searchParams.get('since') || undefined,
        });
        return sendJson(res, 200, { sessions, limit, offset });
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
          ? Math.max(Math.trunc(rawEventsOffset), 0)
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
        err instanceof SessionOwnershipError
      ) {
        return sendJson(res, err.statusCode, { error: err.message });
      }
      return sendJson(res, 500, { error: 'Internal gateway error' });
    }
  });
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
