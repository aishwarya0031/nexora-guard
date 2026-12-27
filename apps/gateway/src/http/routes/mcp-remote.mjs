import crypto from 'node:crypto';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { DEFAULT_TENANT_ID } from '../../tenant-db.mjs';
import { assertSafeIdentifier, assertSafeServerId } from '../../mcp-client.mjs';
import { authenticateAgentPrincipal } from '../auth-helpers.mjs';

/**
 * Splits `<server>__<tool>` namespaced MCP tool name safely.
 * @param {string} namespaced
 */
export function parseNamespacedTool(namespaced) {
  const raw = String(namespaced || '').trim();
  const idx = raw.indexOf('__');
  if (idx <= 0 || idx >= raw.length - 2) {
    throw new Error(`Invalid namespaced tool '${raw}': expected '<serverId>__<toolName>'`);
  }
  const serverId = raw.slice(0, idx);
  const toolName = raw.slice(idx + 2);
  assertSafeServerId(serverId);
  assertSafeIdentifier(toolName, 'toolName');
  return { serverId, toolName };
}

/**
 * Registers the stateless remote MCP Streamable HTTP server endpoint at `POST /mcp`.
 *
 * Security invariants:
 * - Bearer agent API key authentication runs BEFORE any MCP protocol handling.
 * - `(tenantId, agentId)` are derived strictly from the verified key (never `_meta`).
 * - `tools/list` filters out tools denied to the authenticated agent by PolicyEngine.
 * - `tools/call` routes EVERY invocation through `SecurityGateway.handleToolCall()`,
 *   enforcing rate limits, policy, tool pinning, guardrails, approvals, audit, and quarantine.
 * - Pending approvals return a clear structured MCP tool result containing `approvalId`.
 *
 * @param {import('fastify').FastifyInstance} app
 * @param {object} ctx
 */
export async function registerRemoteMcpRoutes(app, ctx) {
  const { policyEngine, authenticator, gateway, upstreamManager, agentRegistry, toolPinStore } = ctx;

  app.get('/mcp', async (_req, reply) => {
    return reply.code(405).send({ error: 'Method Not Allowed: stateless Streamable HTTP MCP accepts POST /mcp' });
  });

  app.delete('/mcp', async (_req, reply) => {
    return reply.code(405).send({ error: 'Method Not Allowed: stateless Streamable HTTP MCP does not maintain sessions' });
  });

  app.post('/mcp', async (req, reply) => {
    const agentPrincipal = await authenticateAgentPrincipal(req, authenticator, agentRegistry);
    if (!agentPrincipal) {
      return reply.code(401).send({ error: 'Unauthorized: invalid or missing agent Bearer API key' });
    }
    const tenantId = agentPrincipal.tenantId || DEFAULT_TENANT_ID;

    const mcpServer = new Server(
      { name: 'nexora-guard-gateway', version: '2.0.0' },
      { capabilities: { tools: {} } }
    );

    mcpServer.setRequestHandler(ListToolsRequestSchema, async () => {
      const discovered = upstreamManager ? upstreamManager.listTools() : [];
      const visible = discovered.filter(
        (t) =>
          policyEngine.evaluate({
            tenantId,
            serverId: t.serverId,
            toolName: t.toolName,
            agentId: agentPrincipal.id,
          }).action !== 'deny'
      );
      return {
        tools: visible.map((t) => ({
          name: `${t.serverId}__${t.toolName}`,
          description: t.description || '',
          inputSchema: t.inputSchema || { type: 'object' },
        })),
      };
    });

    mcpServer.setRequestHandler(CallToolRequestSchema, async (mcpReq) => {
      const rawName = String(mcpReq.params?.name || '');
      const rawArgs =
        mcpReq.params?.arguments && typeof mcpReq.params.arguments === 'object' && !Array.isArray(mcpReq.params.arguments)
          ? /** @type {Record<string, unknown>} */ (mcpReq.params.arguments)
          : {};

      let parsedTool;
      try {
        parsedTool = parseNamespacedTool(rawName);
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ ok: false, error: err instanceof Error ? err.message : 'Invalid tool name' }) }],
        };
      }

      // Rug-pull defense: verify pinned description/schema if tool exists in discovered catalog
      if (toolPinStore && upstreamManager) {
        const discovered = upstreamManager.listTools();
        const match = discovered.find(
          (t) => t.serverId === parsedTool.serverId && t.toolName === parsedTool.toolName
        );
        if (match) {
          const pinCheck = await toolPinStore.verifyOrPin(tenantId, parsedTool.serverId, match);
          if (!pinCheck.ok) {
            return {
              isError: true,
              content: [
                {
                  type: 'text',
                  text: JSON.stringify({
                    ok: false,
                    decision: 'blocked_tool_pin',
                    code: pinCheck.code,
                    status: pinCheck.status,
                    message: 'Tool call blocked because its upstream description or schema changed and requires admin review.',
                  }),
                },
              ],
            };
          }
        }
      }

      const rawMeta = mcpReq.params?._meta && typeof mcpReq.params._meta === 'object'
        ? /** @type {Record<string, unknown>} */ (mcpReq.params._meta)
        : {};
      const sessionId =
        typeof rawMeta.sessionId === 'string' && rawMeta.sessionId.trim()
          ? rawMeta.sessionId.trim().slice(0, 128)
          : `mcp:${agentPrincipal.id}:${crypto.randomUUID().slice(0, 8)}`;
      const approvalId =
        typeof rawMeta.approvalId === 'string' && rawMeta.approvalId.trim()
          ? rawMeta.approvalId.trim()
          : undefined;

      const result = await gateway.handleToolCall({
        tenantId,
        sessionId,
        agentId: agentPrincipal.id,
        serverId: parsedTool.serverId,
        toolName: parsedTool.toolName,
        args: rawArgs,
        approvalId,
        metadata: {
          transport: 'streamable_http_mcp_server',
          requestId: req.id,
        },
      });

      if (result.decision === 'pending_approval') {
        return {
          isError: false,
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                ok: false,
                decision: 'pending_approval',
                approvalId: result.approvalId,
                riskLevel: result.riskLevel,
                message: `Tool call is awaiting human approval (${result.approvalId}). Re-invoke with _meta.approvalId once approved.`,
              }),
            },
          ],
        };
      }

      if (result.decision === 'blocked_guardrail' && result.quarantined) {
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                ok: false,
                decision: 'blocked_guardrail',
                quarantined: true,
                message: 'Response blocked by output security guardrail.',
              }),
            },
          ],
        };
      }

      return {
        isError: !result.ok,
        content: [{ type: 'text', text: JSON.stringify(result) }],
      };
    });

    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });

    reply.hijack();
    try {
      await mcpServer.connect(transport);
      await transport.handleRequest(req.raw, reply.raw, req.body);
    } catch {
      if (!reply.raw.headersSent) {
        reply.raw.writeHead(500, { 'Content-Type': 'application/json' });
        reply.raw.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal MCP gateway error' }, id: null }));
      }
    } finally {
      await transport.close().catch(() => {});
      await mcpServer.close().catch(() => {});
    }
  });
}
