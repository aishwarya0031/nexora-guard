import { z } from 'zod';
import {
  agentStatusBodySchema,
  approvalResolveBodySchema,
  createAgentBodySchema,
  createPolicyRuleBodySchema,
  evaluatePolicyBodySchema,
  mcpCallBodySchema,
  updateAgentBodySchema,
  updatePolicyRuleBodySchema,
} from './schemas.mjs';

function schemaToJson(zodSchema) {
  try {
    return z.toJSONSchema(zodSchema, { io: 'input', unrepresentable: 'any' });
  } catch {
    return { type: 'object' };
  }
}

/**
 * Generates an OpenAPI 3.1.0 specification directly from the gateway's Zod schemas.
 * Served at `GET /openapi.json`.
 */
export function buildOpenApiSpec() {
  return {
    openapi: '3.1.0',
    info: {
      title: 'NEXORA GUARD API',
      version: '2.5.0',
      description:
        'AI Agent Security & Reliability Gateway REST + MCP API. Human UI routes use HttpOnly session cookies + X-CSRF-Token; agent tool calls use Bearer API keys.',
    },
    servers: [{ url: 'http://localhost:8080', description: 'Local gateway' }],
    components: {
      securitySchemes: {
        bearerApiKey: { type: 'http', scheme: 'bearer', bearerFormat: 'ngk_live_*' },
        sessionCookie: { type: 'apiKey', in: 'cookie', name: 'ng_session' },
      },
      schemas: {
        ToolCallRequest: schemaToJson(mcpCallBodySchema),
        ApprovalResolveRequest: schemaToJson(approvalResolveBodySchema),
        CreateAgentRequest: schemaToJson(createAgentBodySchema),
        UpdateAgentRequest: schemaToJson(updateAgentBodySchema),
        AgentStatusRequest: schemaToJson(agentStatusBodySchema),
        CreatePolicyRuleRequest: schemaToJson(createPolicyRuleBodySchema),
        UpdatePolicyRuleRequest: schemaToJson(updatePolicyRuleBodySchema),
        EvaluatePolicyRequest: schemaToJson(evaluatePolicyBodySchema),
      },
    },
    paths: {
      '/healthz': { get: { summary: 'Liveness probe', responses: { '200': { description: 'OK' } } } },
      '/readyz': { get: { summary: 'Readiness probe (Postgres + Redis)', responses: { '200': { description: 'Ready' }, '503': { description: 'Unavailable' } } } },
      '/openapi.json': { get: { summary: 'OpenAPI 3.1 specification', responses: { '200': { description: 'Spec JSON' } } } },
      '/v1/tool-calls': {
        post: {
          summary: 'Invoke an MCP tool through the security gateway pipeline',
          security: [{ bearerApiKey: [] }],
          requestBody: { required: true, content: { 'application/json': { schema: { $ref: '#/components/schemas/ToolCallRequest' } } } },
          responses: { '200': { description: 'Allowed' }, '202': { description: 'Pending human approval' }, '401': { description: 'Unauthorized' }, '403': { description: 'Denied / quarantined' }, '429': { description: 'Rate limited' } },
        },
      },
      '/mcp': {
        post: {
          summary: 'Stateless remote MCP Streamable HTTP endpoint',
          security: [{ bearerApiKey: [] }],
          responses: { '200': { description: 'MCP JSON-RPC response' }, '401': { description: 'Unauthorized' } },
        },
      },
      '/v1/events': {
        get: {
          summary: 'Tenant-scoped live SSE event stream (supports Last-Event-ID)',
          security: [{ sessionCookie: [] }],
          responses: { '200': { description: 'text/event-stream' }, '401': { description: 'Unauthorized' }, '429': { description: 'Connection limit reached' } },
        },
      },
      '/api/auth/register': { post: { summary: 'Register user + organization', responses: { '201': { description: 'Created' } } } },
      '/api/auth/login': { post: { summary: 'Cookie login (rate limited + lockout)', responses: { '200': { description: 'Authenticated' }, '401': { description: 'Invalid credentials' }, '423': { description: 'Account locked' } } } },
      '/api/auth/logout': { post: { summary: 'Revoke session cookie', responses: { '200': { description: 'Logged out' } } } },
      '/api/auth/me': { get: { summary: 'Current session user and active tenant', security: [{ sessionCookie: [] }], responses: { '200': { description: 'Current user' } } } },
      '/api/auth/sessions': { get: { summary: 'List active sessions for current user', security: [{ sessionCookie: [] }], responses: { '200': { description: 'Active sessions' } } } },
      '/api/auth/verify-email/request': { post: { summary: 'Issue single-use email verification token', security: [{ sessionCookie: [] }], responses: { '200': { description: 'Sent' } } } },
      '/api/auth/verify-email/confirm': { post: { summary: 'Consume email verification token', responses: { '200': { description: 'Verified' }, '400': { description: 'Invalid or expired token' } } } },
      '/api/auth/password-reset/request': { post: { summary: 'Request password reset (non-enumerating)', responses: { '200': { description: 'Generic acknowledgement' } } } },
      '/api/auth/password-reset/confirm': { post: { summary: 'Reset password & revoke all active sessions', responses: { '200': { description: 'Password updated' }, '400': { description: 'Invalid/expired token or weak password' } } } },
      '/api/tenants/{tenantId}/invitations': { post: { summary: 'Invite member (role capped at caller rank)', security: [{ sessionCookie: [] }], responses: { '201': { description: 'Invitation issued' }, '403': { description: 'Role escalation blocked' } } } },
      '/api/invitations/accept': { post: { summary: 'Accept invitation (role fixed server-side)', responses: { '200': { description: 'Joined organization' }, '400': { description: 'Invalid or expired token' } } } },
      '/api/agents': {
        get: { summary: 'List tenant agents', security: [{ sessionCookie: [] }], responses: { '200': { description: 'Agents' } } },
        post: { summary: 'Create agent', security: [{ sessionCookie: [] }], requestBody: { required: true, content: { 'application/json': { schema: { $ref: '#/components/schemas/CreateAgentRequest' } } } }, responses: { '201': { description: 'Created (token shown once)' } } },
      },
      '/api/approvals/{id}/resolve': {
        post: {
          summary: 'Approve or reject pending tool call',
          security: [{ sessionCookie: [] }],
          requestBody: { required: true, content: { 'application/json': { schema: { $ref: '#/components/schemas/ApprovalResolveRequest' } } } },
          responses: { '200': { description: 'Resolved' }, '403': { description: 'Forbidden / reviewer mismatch' } },
        },
      },
      '/api/audit/verify': { get: { summary: 'Streaming SHA-256 chain + latest Ed25519 checkpoint verification', security: [{ sessionCookie: [] }], responses: { '200': { description: 'Verification report' } } } },
      '/api/audit/checkpoints': {
        get: { summary: 'List Ed25519 signed checkpoints', security: [{ sessionCookie: [] }], responses: { '200': { description: 'Checkpoints' } } },
        post: { summary: 'Create and sign checkpoint at current chain head', security: [{ sessionCookie: [] }], responses: { '201': { description: 'Signed checkpoint' }, '503': { description: 'Signing key not configured' } } },
      },
    },
  };
}
