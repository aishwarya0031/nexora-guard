/**
 * MCP Server Proxy Adapter (uses `@modelcontextprotocol/sdk`).
 *
 * Security invariant:
 * - Never trusts bare `request.params._meta.agentId`.
 * - Every tool call must resolve to a cryptographically verified agent principal:
 *   either (a) bound at startup via `agentToken` for single-agent stdio transports,
 *   or (b) verified per request from `_meta.authorization` / `_meta.authToken`.
 * - Conflicting `_meta.agentId` values are rejected to prevent identity spoofing.
 * - Credentials are stripped before forwarding to the gateway or upstream tools.
 */

import { extractBearerToken } from './auth.mjs';
import { assertSafeIdentifier, assertSafeServerId } from './mcp-client.mjs';

/**
 * Extracts and verifies the calling agent principal for an MCP `tools/call` request.
 * @param {Record<string, any> | undefined} meta
 * @param {{ authenticator: import('./auth.mjs').TokenAuthenticator; boundIdentity?: import('./types.d.ts').AuthenticatedPrincipal | null }} ctx
 * @returns {{ ok: true; principal: import('./types.d.ts').AuthenticatedPrincipal } | { ok: false; code: 'UNAUTHENTICATED' | 'FORBIDDEN'; message: string }}
 */
export function resolveMcpAgentIdentity(meta, { authenticator, boundIdentity = null }) {
  const safeMeta = meta && typeof meta === 'object' ? meta : {};
  const claimedAgentId =
    typeof safeMeta.agentId === 'string' && safeMeta.agentId.trim() ? safeMeta.agentId.trim() : null;

  /** @type {import('./types.d.ts').AuthenticatedPrincipal | null} */
  let principal = null;

  // Prefer explicit per-request credential if provided; otherwise use startup-bound stdio identity.
  const rawAuthHeader = typeof safeMeta.authorization === 'string' ? safeMeta.authorization : undefined;
  const rawAuthToken = typeof safeMeta.authToken === 'string' ? safeMeta.authToken.trim() : undefined;

  if (rawAuthHeader || rawAuthToken) {
    if (!authenticator) {
      return {
        ok: false,
        code: 'UNAUTHENTICATED',
        message: 'Authenticator is not configured for MCP proxy credential verification',
      };
    }
    const token = rawAuthHeader ? extractBearerToken(rawAuthHeader) : rawAuthToken;
    principal = authenticator.authenticateAgentToken(token);
    if (!principal) {
      return {
        ok: false,
        code: 'UNAUTHENTICATED',
        message: 'Invalid agent credential in MCP request metadata',
      };
    }
    if (boundIdentity && principal.id !== boundIdentity.id) {
      return {
        ok: false,
        code: 'FORBIDDEN',
        message: `Per-request credential for '${principal.id}' does not match bound proxy identity '${boundIdentity.id}'`,
      };
    }
  } else if (boundIdentity) {
    principal = boundIdentity;
  } else {
    return {
      ok: false,
      code: 'UNAUTHENTICATED',
      message: 'Missing verified agent identity for MCP tool call',
    };
  }

  if (claimedAgentId && claimedAgentId !== principal.id) {
    return {
      ok: false,
      code: 'FORBIDDEN',
      message: `Identity spoofing rejected: claimed agentId '${claimedAgentId}' does not match authenticated agent '${principal.id}'`,
    };
  }

  return { ok: true, principal };
}

/**
 * Builds a testable MCP `tools/call` handler enforcing verified agent identities.
 * @param {object} deps
 * @param {import('./gateway.mjs').SecurityGateway} deps.gateway
 * @param {import('./auth.mjs').TokenAuthenticator} deps.authenticator
 * @param {(serverId: string, toolName: string, args: Record<string, unknown>, executionTicket?: object) => Promise<unknown>} deps.upstreamCallTool
 * @param {import('./types.d.ts').AuthenticatedPrincipal | null} [deps.boundIdentity]
 */
export function createMcpToolCallHandler({ gateway, authenticator, upstreamCallTool, boundIdentity = null }) {
  return async function handleMcpCallTool(request) {
    const meta = request?.params?._meta;
    const identity = resolveMcpAgentIdentity(meta, { authenticator, boundIdentity });
    if (!identity.ok) {
      const errorCode = 'code' in identity ? identity.code : 'UNAUTHENTICATED';
      const reason = 'message' in identity ? identity.message : 'Authentication failed';
      return {
        isError: true,
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                decision: 'denied',
                errorCode,
                reason,
              },
              null,
              2
            ),
          },
        ],
      };
    }

    const fullToolName = String(request.params.name || '').trim();
    if (!fullToolName || !fullToolName.includes('.')) {
      return {
        isError: true,
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                decision: 'denied',
                errorCode: 'INVALID_TOOL_NAME',
                reason: "Tool name must be namespaced as '<serverId>.<toolName>'",
              },
              null,
              2
            ),
          },
        ],
      };
    }
    const dotIdx = fullToolName.indexOf('.');
    const serverId = fullToolName.slice(0, dotIdx);
    const toolName = fullToolName.slice(dotIdx + 1);
    try {
      assertSafeServerId(serverId);
      assertSafeIdentifier(toolName, 'toolName');
    } catch (err) {
      return {
        isError: true,
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                decision: 'denied',
                errorCode: 'INVALID_TOOL_NAME',
                reason: err instanceof Error ? err.message : 'Invalid tool name',
              },
              null,
              2
            ),
          },
        ],
      };
    }

    const rawArgs = request.params.arguments;
    const args =
      rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? rawArgs : {};

    // Never forward credential fields from _meta into metadata, audit logs, or upstream tools.
    const metadata = {
      transport: 'mcp',
      agentAuthMethod: identity.principal.authMethod,
    };

    const result = await gateway.handleToolCall(
      {
        sessionId: String(meta?.sessionId || `mcp:${identity.principal.id}`),
        agentId: identity.principal.id,
        serverId,
        toolName,
        args,
        approvalId: meta?.approvalId ? String(meta.approvalId) : undefined,
        metadata,
      },
      {
        upstreamExecutor: (req, executionTicket) =>
          upstreamCallTool(req.serverId, req.toolName, req.args ?? {}, executionTicket),
      }
    );

    if (!result.ok) {
      return {
        isError: true,
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                decision: result.decision,
                reason: result.reason,
                approvalId: result.approvalId,
                auditId: result.auditId,
              },
              null,
              2
            ),
          },
        ],
      };
    }

    return {
      content: [
        {
          type: 'text',
          text:
            typeof result.output === 'string'
              ? result.output
              : JSON.stringify(result.output, null, 2),
        },
      ],
    };
  };
}

/**
 * Starts the MCP stdio proxy using `@modelcontextprotocol/sdk`.
 *
 * Requires an `authenticator`. When `agentToken` is provided (recommended for
 * single-agent stdio child processes), it is verified once at startup and bound
 * to every call on this transport.
 */
export async function startMcpStdioProxy({
  gateway,
  authenticator,
  agentToken,
  upstreamManager,
  upstreamTools,
  upstreamCallTool,
  serverName = 'nexora-guard-mcp-gateway',
  version = '0.2.0',
}) {
  if (!authenticator) {
    throw new Error('startMcpStdioProxy requires an authenticator instance');
  }

  const resolveTools = async () =>
    upstreamManager ? upstreamManager.listTools() : upstreamTools || [];
  const invokeUpstream =
    upstreamCallTool ||
    (upstreamManager
      ? (() => {
          const boundExecutor = upstreamManager.createGatewayExecutor(gateway);
          return (serverId, toolName, args, executionTicket) =>
            boundExecutor({ serverId, toolName, args, agentId: executionTicket?.agentId }, executionTicket);
        })()
      : null);

  if (!invokeUpstream) {
    throw new Error('startMcpStdioProxy requires either upstreamManager or upstreamCallTool');
  }

  /** @type {import('./types.d.ts').AuthenticatedPrincipal | null} */
  let boundIdentity = null;
  if (agentToken !== undefined && agentToken !== null && String(agentToken).trim() !== '') {
    const verified = authenticator.authenticateAgentToken(String(agentToken).trim());
    if (!verified) {
      throw new Error('Invalid agentToken supplied to startMcpStdioProxy');
    }
    boundIdentity = {
      id: verified.id,
      role: 'agent',
      authMethod: 'bound_stdio',
    };
  }

  const { Server } = await import('@modelcontextprotocol/sdk/server/index.js');
  const { StdioServerTransport } = await import('@modelcontextprotocol/sdk/server/stdio.js');
  const { CallToolRequestSchema, ListToolsRequestSchema } = await import(
    '@modelcontextprotocol/sdk/types.js'
  );

  const server = new Server(
    { name: serverName, version },
    { capabilities: { tools: {} } }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const allTools = await resolveTools();
    // Least privilege for bound single-agent stdio transports: hide denied tools.
    const tools =
      boundIdentity && gateway?.policyEngine
        ? allTools.filter(
            (t) =>
              gateway.policyEngine.evaluate({
                serverId: t.serverId,
                toolName: t.toolName,
                agentId: boundIdentity.id,
              }).action !== 'deny'
          )
        : allTools;
    return {
      tools: tools.map((t) => ({
        name: t.name,
        description: t.description || '',
        inputSchema: t.inputSchema || { type: 'object', properties: {} },
      })),
    };
  });

  server.setRequestHandler(
    CallToolRequestSchema,
    createMcpToolCallHandler({
      gateway,
      authenticator,
      upstreamCallTool: invokeUpstream,
      boundIdentity,
    })
  );

  const transport = new StdioServerTransport();
  await server.connect(transport);
  return server;
}
