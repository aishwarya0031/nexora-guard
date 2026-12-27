import { z } from 'zod';
import { hasRole } from '../../tenancy.mjs';
import { DEFAULT_TENANT_ID, assertValidTenantId } from '../../tenant-db.mjs';
import { auditAdminAction, decodeRouteParam, requireAdminAuth } from '../auth-helpers.mjs';

const createTenantSchema = z.object({
  slug: z.string().trim().min(1).max(63).regex(/^[a-z0-9][a-z0-9-]{0,62}$/),
  name: z.string().trim().min(1).max(120),
  plan: z.enum(['free', 'team', 'enterprise']).optional(),
});

const updateTenantSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  plan: z.enum(['free', 'team', 'enterprise']).optional(),
  status: z.enum(['active', 'suspended']).optional(),
  settings: z.record(z.string(), z.unknown()).optional(),
});

const createWorkspaceSchema = z.object({
  slug: z.string().trim().min(1).max(63).regex(/^[a-z0-9][a-z0-9-]{0,62}$/),
  name: z.string().trim().min(1).max(120),
  description: z.string().max(500).optional(),
});

const addMemberSchema = z.object({
  email: z.string().email().max(254),
  name: z.string().trim().min(1).max(120).optional(),
  role: z.enum(['owner', 'admin', 'reviewer', 'viewer']),
});

const updateMemberRoleSchema = z.object({
  role: z.enum(['owner', 'admin', 'reviewer', 'viewer']),
});

const createUpstreamSchema = z.object({
  id: z.string().trim().min(1).max(64).regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/),
  workspaceId: z.string().uuid().nullable().optional(),
  transport: z.enum(['stdio', 'streamable_http']),
  command: z.string().trim().max(255).optional(),
  args: z.array(z.string().max(500)).max(32).optional(),
  url: z.string().url().max(2048).optional(),
  config: z.record(z.string(), z.unknown()).optional(),
});

const updateUpstreamSchema = z.object({
  status: z.enum(['active', 'disabled', 'error']).optional(),
  url: z.string().url().max(2048).optional(),
  config: z.record(z.string(), z.unknown()).optional(),
});

const upsertToolsSchema = z.object({
  tools: z
    .array(
      z.object({
        toolName: z.string().trim().min(1).max(128),
        description: z.string().max(2000).optional(),
        inputSchema: z.record(z.string(), z.unknown()).optional(),
      })
    )
    .max(500),
});

/**
 * Verifies the authenticated principal may access `targetTenantId` with at least `minRole`.
 */
async function authorizeTenant(req, reply, authenticator, config, tenantStore, rawTenantId, minRole) {
  const principal = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'viewer' });
  if (!principal) return null;
  const tenantId = assertValidTenantId(rawTenantId);

  if (principal.authMethod === 'session_cookie') {
    const membership = await tenantStore.getMembership(tenantId, principal.id);
    if (!membership) {
      reply.code(403).send({ error: 'Forbidden: cross-tenant access denied' });
      return null;
    }
    if (!hasRole(membership.role, minRole)) {
      reply.code(403).send({ error: `Forbidden: role '${membership.role}' lacks '${minRole}' permission` });
      return null;
    }
    return { ...principal, tenantId, role: membership.role };
  }

  // Bootstrap Bearer token acts as owner
  return { ...principal, tenantId, role: 'owner' };
}

/**
 * Multi-tenant organizations, workspaces, memberships, and MCP server/tool registries.
 * @param {import('fastify').FastifyInstance} app
 * @param {object} ctx
 */
export async function registerTenantRoutes(app, ctx) {
  const { config, authenticator, tenantStore, auditStore } = ctx;

  // --- Organizations ---
  app.get('/api/tenants', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'viewer',
    });
    if (!principal) return;
    if (principal.authMethod === 'session_cookie') {
      return { tenants: await tenantStore.listTenantsForUser(principal.id) };
    }
    return { tenants: await tenantStore.listAllTenants() };
  });

  app.post('/api/tenants', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'owner',
    });
    if (!principal) return;
    const parsed = createTenantSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid organization payload' });
    const tenant = await tenantStore.createTenant(parsed.data);
    if (principal.authMethod === 'session_cookie') {
      await tenantStore.addMember(tenant.id, principal.id, 'owner');
    }
    await auditAdminAction(auditStore, {
      decision: 'agent_registered',
      admin: { ...principal, tenantId: tenant.id },
      targetAgentId: principal.id,
      resource: 'tenants.create',
      summary: `Organization '${tenant.slug}' created by '${principal.id}'`,
      riskLevel: 'high',
      requestId: req.id,
      metadata: { tenantId: tenant.id, slug: tenant.slug, plan: tenant.plan },
    }).catch(() => {});
    return reply.code(201).send({ tenant });
  });

  app.get('/api/tenants/:tenantId', async (req, reply) => {
    const rawId = decodeRouteParam(String(/** @type {any} */ (req.params)?.tenantId || ''), 'tenantId');
    const principal = await authorizeTenant(req, reply, authenticator, config, tenantStore, rawId, 'viewer');
    if (!principal) return;
    const tenant = await tenantStore.getTenant(principal.tenantId);
    if (!tenant) return reply.code(404).send({ error: 'Organization not found' });
    return { tenant, role: principal.role };
  });

  app.patch('/api/tenants/:tenantId', async (req, reply) => {
    const rawId = decodeRouteParam(String(/** @type {any} */ (req.params)?.tenantId || ''), 'tenantId');
    const principal = await authorizeTenant(req, reply, authenticator, config, tenantStore, rawId, 'owner');
    if (!principal) return;
    const parsed = updateTenantSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid organization update payload' });
    const tenant = await tenantStore.updateTenant(principal.tenantId, parsed.data);
    return { tenant };
  });

  // --- Workspaces ---
  app.get('/api/tenants/:tenantId/workspaces', async (req, reply) => {
    const rawId = decodeRouteParam(String(/** @type {any} */ (req.params)?.tenantId || ''), 'tenantId');
    const principal = await authorizeTenant(req, reply, authenticator, config, tenantStore, rawId, 'viewer');
    if (!principal) return;
    return { workspaces: await tenantStore.listWorkspaces(principal.tenantId) };
  });

  app.post('/api/tenants/:tenantId/workspaces', async (req, reply) => {
    const rawId = decodeRouteParam(String(/** @type {any} */ (req.params)?.tenantId || ''), 'tenantId');
    const principal = await authorizeTenant(req, reply, authenticator, config, tenantStore, rawId, 'owner');
    if (!principal) return;
    const parsed = createWorkspaceSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid workspace payload' });
    const workspace = await tenantStore.createWorkspace(principal.tenantId, parsed.data);
    return reply.code(201).send({ workspace });
  });

  // --- Memberships ---
  app.get('/api/tenants/:tenantId/members', async (req, reply) => {
    const rawId = decodeRouteParam(String(/** @type {any} */ (req.params)?.tenantId || ''), 'tenantId');
    const principal = await authorizeTenant(req, reply, authenticator, config, tenantStore, rawId, 'viewer');
    if (!principal) return;
    return { members: await tenantStore.listMembers(principal.tenantId) };
  });

  app.post('/api/tenants/:tenantId/members', async (req, reply) => {
    const rawId = decodeRouteParam(String(/** @type {any} */ (req.params)?.tenantId || ''), 'tenantId');
    const principal = await authorizeTenant(req, reply, authenticator, config, tenantStore, rawId, 'owner');
    if (!principal) return;
    const parsed = addMemberSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid member payload' });
    let user = await tenantStore.getUserByEmail(parsed.data.email);
    if (!user) {
      user = await tenantStore.createUser({ email: parsed.data.email, name: parsed.data.name || parsed.data.email.split('@')[0] });
    }
    const membership = await tenantStore.addMember(principal.tenantId, user.id, parsed.data.role);
    return reply.code(201).send({ membership: { ...membership, email: user.email, name: user.name } });
  });

  app.patch('/api/tenants/:tenantId/members/:userId', async (req, reply) => {
    const rawId = decodeRouteParam(String(/** @type {any} */ (req.params)?.tenantId || ''), 'tenantId');
    const userId = decodeRouteParam(String(/** @type {any} */ (req.params)?.userId || ''), 'userId');
    const principal = await authorizeTenant(req, reply, authenticator, config, tenantStore, rawId, 'owner');
    if (!principal) return;
    const parsed = updateMemberRoleSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid role payload' });
    const membership = await tenantStore.updateMemberRole(principal.tenantId, userId, parsed.data.role);
    return { membership };
  });

  app.delete('/api/tenants/:tenantId/members/:userId', async (req, reply) => {
    const rawId = decodeRouteParam(String(/** @type {any} */ (req.params)?.tenantId || ''), 'tenantId');
    const userId = decodeRouteParam(String(/** @type {any} */ (req.params)?.userId || ''), 'userId');
    const principal = await authorizeTenant(req, reply, authenticator, config, tenantStore, rawId, 'owner');
    if (!principal) return;
    return tenantStore.removeMember(principal.tenantId, userId);
  });

  // --- Tenant-Scoped MCP Server & Tool Registries ---
  app.get('/api/upstreams', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'viewer' });
    if (!principal) return;
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    return { upstreams: await tenantStore.listUpstreamServers(tenantId) };
  });

  app.post('/api/upstreams', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'admin' });
    if (!principal) return;
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    const parsed = createUpstreamSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid upstream server payload' });
    const upstream = await tenantStore.registerUpstreamServer(tenantId, parsed.data);
    return reply.code(201).send({ upstream });
  });

  app.patch('/api/upstreams/:serverId', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'admin' });
    if (!principal) return;
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    const serverId = decodeRouteParam(String(/** @type {any} */ (req.params)?.serverId || ''), 'serverId');
    const parsed = updateUpstreamSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid upstream update payload' });
    const upstream = await tenantStore.updateUpstreamServer(tenantId, serverId, parsed.data);
    return { upstream };
  });

  app.delete('/api/upstreams/:serverId', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'admin' });
    if (!principal) return;
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    const serverId = decodeRouteParam(String(/** @type {any} */ (req.params)?.serverId || ''), 'serverId');
    return tenantStore.removeUpstreamServer(tenantId, serverId);
  });

  app.get('/api/upstreams/:serverId/tools', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'viewer' });
    if (!principal) return;
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    const serverId = decodeRouteParam(String(/** @type {any} */ (req.params)?.serverId || ''), 'serverId');
    return { tools: await tenantStore.listUpstreamTools(tenantId, serverId) };
  });

  app.post('/api/upstreams/:serverId/tools', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, { tenantStore, minRole: 'admin' });
    if (!principal) return;
    const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
    const serverId = decodeRouteParam(String(/** @type {any} */ (req.params)?.serverId || ''), 'serverId');
    const parsed = upsertToolsSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid tools payload' });
    const tools = await tenantStore.upsertUpstreamTools(tenantId, serverId, parsed.data.tools);
    return { tools };
  });
}
