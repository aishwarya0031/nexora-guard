import { z } from 'zod';
import { verifyPassword } from '../../tenancy.mjs';
import { InMemoryRateLimiter } from '../../rate-limiter.mjs';
import {
  SESSION_COOKIE_NAME,
  buildSessionCookie,
  parseCookieHeader,
  requireAdminAuth,
} from '../auth-helpers.mjs';

const registerBodySchema = z.object({
  email: z.string().email().max(254),
  name: z.string().trim().min(1).max(120),
  password: z.string().min(10).max(200),
  orgName: z.string().trim().min(1).max(120),
  orgSlug: z.string().trim().min(1).max(63).regex(/^[a-z0-9][a-z0-9-]{0,62}$/),
});

const loginBodySchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(1).max(200),
});

const switchTenantBodySchema = z.object({
  tenantId: z.string().uuid(),
});

/**
 * Human authentication routes (cookie sessions + CSRF + login rate limits).
 * @param {import('fastify').FastifyInstance} app
 * @param {object} ctx
 */
export async function registerAuthRoutes(app, ctx) {
  const { config, authenticator, tenantStore, rateLimiter } = ctx;
  const authLimiter = rateLimiter || new InMemoryRateLimiter();
  const secureCookie = Boolean(config.isProduction);

  const checkAuthRate = async (req, reply, bucket) => {
    const ip = String(req.ip || req.socket?.remoteAddress || 'unknown');
    const res = await authLimiter.check(`auth:${bucket}:${ip}`, { maxRequests: 20, windowSeconds: 60 });
    if (!res.allowed) {
      reply.code(429).send({ error: 'Too many authentication attempts. Please try again later.' });
      return false;
    }
    return true;
  };

  app.post('/api/auth/register', async (req, reply) => {
    if (!config.allowSelfSignup) {
      return reply.code(403).send({ error: 'Self-service registration is disabled' });
    }
    if (!(await checkAuthRate(req, reply, 'register'))) return;
    const parsed = registerBodySchema.safeParse(req.body || {});
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid registration payload' });
    }
    const { email, name, password, orgName, orgSlug } = parsed.data;
    const user = await tenantStore.createUser({ email, name, password });
    const tenant = await tenantStore.createTenant({ slug: orgSlug, name: orgName, plan: 'free' });
    await tenantStore.addMember(tenant.id, user.id, 'owner');
    const { rawToken, csrfToken, session } = await tenantStore.createSession(
      user.id,
      tenant.id,
      config.sessionTtlMs
    );

    reply.header('Set-Cookie', buildSessionCookie(rawToken, { secure: secureCookie }));
    return reply.code(201).send({
      user,
      activeTenant: { ...tenant, role: 'owner' },
      memberships: [{ ...tenant, role: 'owner' }],
      csrfToken,
      session: { id: session.id, expiresAt: session.expiresAt },
    });
  });

  app.post('/api/auth/login', async (req, reply) => {
    if (!(await checkAuthRate(req, reply, 'login'))) return;
    const parsed = loginBodySchema.safeParse(req.body || {});
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Email and password are required' });
    }
    const user = await tenantStore.getUserByEmail(parsed.data.email);
    if (!user || user.status !== 'active' || !verifyPassword(parsed.data.password, user.passwordHash)) {
      return reply.code(401).send({ error: 'Invalid email or password' });
    }
    const memberships = await tenantStore.listTenantsForUser(user.id);
    if (memberships.length === 0) {
      return reply.code(403).send({ error: 'User does not belong to any organization' });
    }
    const active = memberships[0];
    const { rawToken, csrfToken, session } = await tenantStore.createSession(
      user.id,
      active.id,
      config.sessionTtlMs
    );
    const { passwordHash: _omit, ...pubUser } = user;
    reply.header('Set-Cookie', buildSessionCookie(rawToken, { secure: secureCookie }));
    return {
      user: pubUser,
      activeTenant: active,
      memberships,
      csrfToken,
      session: { id: session.id, expiresAt: session.expiresAt },
    };
  });

  app.post('/api/auth/logout', async (req, reply) => {
    const cookies = parseCookieHeader(req.headers?.cookie);
    const rawToken = cookies[SESSION_COOKIE_NAME];
    if (rawToken) {
      await tenantStore.revokeSession(rawToken);
    }
    reply.header('Set-Cookie', buildSessionCookie('', { secure: secureCookie, maxAgeSeconds: 0 }));
    return { ok: true };
  });

  app.get('/api/auth/me', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'viewer',
      skipCsrf: true,
    });
    if (!principal) return;
    if (principal.authMethod !== 'session_cookie') {
      const tenant = await tenantStore.getTenant(principal.tenantId);
      return {
        user: { id: principal.id, role: principal.role, authMethod: principal.authMethod },
        activeTenant: tenant ? { ...tenant, role: principal.role } : null,
        memberships: await tenantStore.listAllTenants(),
      };
    }
    const memberships = await tenantStore.listTenantsForUser(principal.id);
    const active = memberships.find((m) => m.id === principal.tenantId) || null;
    return {
      user: {
        id: principal.id,
        email: principal.email,
        name: principal.name,
        role: principal.role,
        authMethod: principal.authMethod,
      },
      activeTenant: active,
      memberships,
    };
  });

  app.post('/api/auth/switch-tenant', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'viewer',
    });
    if (!principal) return;
    if (principal.authMethod !== 'session_cookie' || !principal.sessionId) {
      return reply.code(400).send({ error: 'Tenant switching is for cookie-authenticated user sessions' });
    }
    const parsed = switchTenantBodySchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Valid tenantId UUID is required' });
    const switched = await tenantStore.switchSessionTenant(principal.sessionId, parsed.data.tenantId);
    const tenant = await tenantStore.getTenant(switched.tenantId);
    return { activeTenant: tenant ? { ...tenant, role: switched.role } : null };
  });
}
