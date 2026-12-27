import { z } from 'zod';
import { hashPasswordAsync, needsPasswordRehash, verifyPasswordAsync } from '../../tenancy.mjs';
import { LoginAttemptThrottle } from '../../login-throttle.mjs';
import {
  EMAIL_VERIFY_TTL_MS,
  INVITATION_TTL_MS,
  PASSWORD_RESET_TTL_MS,
  assertCanInviteRole,
  validatePasswordPolicy,
} from '../../account-flows.mjs';
import { InMemoryRateLimiter } from '../../rate-limiter.mjs';
import { assertValidTenantId } from '../../tenant-db.mjs';
import {
  SESSION_COOKIE_NAME,
  buildSessionCookie,
  decodeRouteParam,
  parseCookieHeader,
  requireAdminAuth,
} from '../auth-helpers.mjs';

const registerBodySchema = z.object({
  email: z.string().email().max(254),
  name: z.string().trim().min(1).max(120),
  password: z.string().min(12).max(200),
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

const tokenConfirmSchema = z.object({
  token: z.string().trim().min(16).max(256),
});

const passwordResetRequestSchema = z.object({
  email: z.string().email().max(254),
});

const passwordResetConfirmSchema = z.object({
  token: z.string().trim().min(16).max(256),
  newPassword: z.string().min(12).max(200),
});

const createInviteSchema = z.object({
  email: z.string().email().max(254),
  role: z.enum(['owner', 'admin', 'reviewer', 'viewer']),
});

const acceptInviteSchema = z.object({
  token: z.string().trim().min(16).max(256),
  name: z.string().trim().min(1).max(120).optional(),
  password: z.string().min(12).max(200).optional(),
  role: z.string().optional(), // Ignored server-side; fixed by invitation token row
});

/**
 * Human authentication routes (cookie sessions, CSRF, login rate limits & lockout,
 * email verification, password reset, role-capped invitations, and session revocation).
 * @param {import('fastify').FastifyInstance} app
 * @param {object} ctx
 */
export async function registerAuthRoutes(app, ctx) {
  const { config, authenticator, tenantStore, accountFlowStore, emailSender, rateLimiter, loginThrottle } = ctx;
  const authLimiter = rateLimiter || new InMemoryRateLimiter();
  const throttle = loginThrottle || new LoginAttemptThrottle();
  const secureCookie = Boolean(config.isProduction);
  const appBaseUrl = String(config.appBaseUrl || 'http://localhost:3000').replace(/\/$/, '');

  const clientIp = (req) => String(req.ip || req.socket?.remoteAddress || 'unknown');

  const checkAuthRate = async (req, reply, bucket, maxRequests = 20) => {
    const ip = clientIp(req);
    const res = await authLimiter.check(`auth:${bucket}:${ip}`, { maxRequests, windowSeconds: 60 });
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
      return reply.code(400).send({ error: 'Invalid registration payload (password min 12 chars)' });
    }
    const { email, name, password, orgName, orgSlug } = parsed.data;
    validatePasswordPolicy(password);
    const user = await tenantStore.createUser({ email, name, password });
    if (typeof tenantStore.updateUserPasswordHash === 'function') {
      await tenantStore.updateUserPasswordHash(user.id, await hashPasswordAsync(password));
    }
    const tenant = await tenantStore.createTenant({ slug: orgSlug, name: orgName, plan: 'free' });
    await tenantStore.addMember(tenant.id, user.id, 'owner');
    const { rawToken, csrfToken, session } = await tenantStore.createSession(
      user.id,
      tenant.id,
      config.sessionTtlMs
    );

    if (accountFlowStore && emailSender) {
      const verify = await accountFlowStore.issueToken({
        purpose: 'email_verify',
        userId: user.id,
        email: user.email,
        ttlMs: EMAIL_VERIFY_TTL_MS,
      });
      Promise.resolve(
        emailSender.send({
          to: user.email,
          subject: 'Verify your NEXORA GUARD email',
          template: 'email_verify',
          text: `Verify your email: ${appBaseUrl}/verify-email?token=${encodeURIComponent(verify.rawToken)}`,
        })
      ).catch(() => {});
    }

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
    if (!(await checkAuthRate(req, reply, 'login', 15))) return;
    const parsed = loginBodySchema.safeParse(req.body || {});
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Email and password are required' });
    }
    const ip = clientIp(req);
    const user = await tenantStore.getUserByEmail(parsed.data.email);
    if (!user || user.status !== 'active') {
      return reply.code(401).send({ error: 'Invalid email or password' });
    }

    // Per-(account, IP) progressive backoff & temporary lockout:
    // prevents an attacker from locking out the legitimate user from another IP.
    const check = await throttle.check(user.id, ip);
    if (check.blocked) {
      reply.header('Retry-After', String(Math.max(1, Math.ceil(check.retryAfterMs / 1000))));
      return reply.code(423).send({
        error: check.locked
          ? 'Too many failed attempts from this IP. Please try again later.'
          : 'Too many recent failed attempts from this IP. Please wait before retrying.',
      });
    }

    const ok = await verifyPasswordAsync(parsed.data.password, user.passwordHash);
    if (!ok) {
      const fail = await throttle.recordFailure(user.id, ip);
      if (fail.shouldNotify && emailSender) {
        Promise.resolve(
          emailSender.send({
            to: user.email,
            subject: 'Security notice: repeated failed sign-in attempts',
            template: 'suspicious_login_attempts',
            text: `We noticed ${fail.failures} failed sign-in attempts on your NEXORA GUARD account. If this was not you, consider resetting your password from the sign-in page.`,
          })
        ).catch(() => {});
      }
      if (fail.locked) {
        reply.header('Retry-After', String(Math.max(1, Math.ceil(fail.backoffMs / 1000))));
        return reply.code(423).send({ error: 'Too many failed attempts from this IP. Please try again later.' });
      }
      return reply.code(401).send({ error: 'Invalid email or password' });
    }

    await throttle.clear(user.id, ip);
    if (needsPasswordRehash(user.passwordHash) && typeof tenantStore.updateUserPasswordHash === 'function') {
      const upgraded = await hashPasswordAsync(parsed.data.password);
      await tenantStore.updateUserPasswordHash(user.id, upgraded);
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

  // --- Session Revocation List ---
  app.get('/api/auth/sessions', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'viewer',
      skipCsrf: true,
    });
    if (!principal) return;
    if (principal.authMethod !== 'session_cookie') return { sessions: [] };
    return { sessions: await accountFlowStore.listSessionsForUser(principal.id) };
  });

  app.delete('/api/auth/sessions/:id', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'viewer',
    });
    if (!principal) return;
    if (principal.authMethod !== 'session_cookie') {
      return reply.code(400).send({ error: 'Only cookie sessions can be revoked here' });
    }
    const sessionId = decodeRouteParam(String(/** @type {any} */ (req.params)?.id || ''), 'sessionId');
    const ok = await accountFlowStore.revokeSessionById(principal.id, sessionId);
    if (!ok) return reply.code(404).send({ error: 'Active session not found' });
    return { revoked: true };
  });

  app.post('/api/auth/sessions/revoke-all', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'viewer',
    });
    if (!principal) return;
    if (principal.authMethod !== 'session_cookie') {
      return reply.code(400).send({ error: 'Only cookie sessions can be revoked here' });
    }
    const revokedCount = await accountFlowStore.revokeAllSessionsForUser(principal.id);
    reply.header('Set-Cookie', buildSessionCookie('', { secure: secureCookie, maxAgeSeconds: 0 }));
    return { revokedCount };
  });

  // --- Email Verification ---
  app.post('/api/auth/verify-email/request', async (req, reply) => {
    if (!(await checkAuthRate(req, reply, 'verify_req', 10))) return;
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'viewer',
    });
    if (!principal) return;
    if (principal.authMethod !== 'session_cookie' || !principal.email) {
      return reply.code(400).send({ error: 'Email verification requires a user session' });
    }
    const issued = await accountFlowStore.issueToken({
      purpose: 'email_verify',
      userId: principal.id,
      email: principal.email,
      ttlMs: EMAIL_VERIFY_TTL_MS,
    });
    await emailSender.send({
      to: principal.email,
      subject: 'Verify your NEXORA GUARD email',
      template: 'email_verify',
      text: `Verify your email: ${appBaseUrl}/verify-email?token=${encodeURIComponent(issued.rawToken)}`,
    });
    return { ok: true, message: 'Verification email dispatched if applicable.' };
  });

  app.post('/api/auth/verify-email/confirm', async (req, reply) => {
    if (!(await checkAuthRate(req, reply, 'verify_confirm', 15))) return;
    const parsed = tokenConfirmSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Valid verification token is required' });
    const consumed = await accountFlowStore.consumeToken(parsed.data.token, 'email_verify');
    if (!consumed || !consumed.userId) {
      return reply.code(400).send({ error: 'Invalid, expired, or already-used verification token' });
    }
    await accountFlowStore.markEmailVerified(consumed.userId);
    return { ok: true, verified: true };
  });

  // --- Password Reset (non-enumerating) ---
  app.post('/api/auth/password-reset/request', async (req, reply) => {
    if (!(await checkAuthRate(req, reply, 'reset_req', 10))) return;
    const parsed = passwordResetRequestSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Valid email is required' });
    const user = await tenantStore.getUserByEmail(parsed.data.email);
    if (user && user.status === 'active') {
      const issued = await accountFlowStore.issueToken({
        purpose: 'password_reset',
        userId: user.id,
        email: user.email,
        ttlMs: PASSWORD_RESET_TTL_MS,
      });
      await emailSender.send({
        to: user.email,
        subject: 'Reset your NEXORA GUARD password',
        template: 'password_reset',
        text: `Reset your password: ${appBaseUrl}/reset-password?token=${encodeURIComponent(issued.rawToken)}`,
      });
    }
    return { ok: true, message: 'If an active account exists for that email, a reset link has been sent.' };
  });

  app.post('/api/auth/password-reset/confirm', async (req, reply) => {
    if (!(await checkAuthRate(req, reply, 'reset_confirm', 15))) return;
    const parsed = passwordResetConfirmSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Valid token and strong password (min 12 chars) are required' });
    validatePasswordPolicy(parsed.data.newPassword);
    const consumed = await accountFlowStore.consumeToken(parsed.data.token, 'password_reset');
    if (!consumed || !consumed.userId) {
      return reply.code(400).send({ error: 'Invalid, expired, or already-used reset token' });
    }
    await accountFlowStore.resetPasswordAndRevokeSessions(consumed.userId, parsed.data.newPassword);
    return { ok: true, message: 'Password updated and all existing sessions revoked.' };
  });

  // --- Member Invitations (role fixed server-side, cannot invite above own rank) ---
  app.post('/api/tenants/:tenantId/invitations', async (req, reply) => {
    const principal = await requireAdminAuth(req, reply, authenticator, config, {
      tenantStore,
      minRole: 'admin',
    });
    if (!principal) return;
    const tenantId = assertValidTenantId(decodeRouteParam(String(/** @type {any} */ (req.params)?.tenantId || ''), 'tenantId'));
    const inviterRole =
      principal.authMethod === 'session_cookie'
        ? (await tenantStore.getMembership(tenantId, principal.id))?.role || null
        : 'owner';
    if (!inviterRole) {
      return reply.code(403).send({ error: 'Forbidden: cross-tenant invitation denied' });
    }
    const parsed = createInviteSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Valid email and role are required' });
    assertCanInviteRole(inviterRole, parsed.data.role);

    const issued = await accountFlowStore.issueToken({
      purpose: 'member_invite',
      tenantId,
      email: parsed.data.email,
      role: parsed.data.role,
      invitedBy: principal.id,
      ttlMs: INVITATION_TTL_MS,
    });
    await emailSender.send({
      to: issued.email,
      subject: 'You are invited to NEXORA GUARD',
      template: 'member_invite',
      text: `Accept invitation: ${appBaseUrl}/accept-invite?token=${encodeURIComponent(issued.rawToken)}`,
    });
    return reply.code(201).send({
      invitation: {
        id: issued.id,
        tenantId,
        email: issued.email,
        role: issued.role,
        expiresAt: issued.expiresAt,
      },
    });
  });

  app.post('/api/invitations/accept', async (req, reply) => {
    if (!(await checkAuthRate(req, reply, 'invite_accept', 15))) return;
    const parsed = acceptInviteSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'Valid invitation token is required' });
    const consumed = await accountFlowStore.consumeToken(parsed.data.token, 'member_invite');
    if (!consumed || !consumed.tenantId || !consumed.role) {
      return reply.code(400).send({ error: 'Invalid, expired, or already-used invitation token' });
    }
    let user = await tenantStore.getUserByEmail(consumed.email);
    if (!user) {
      if (!parsed.data.password) {
        return reply.code(400).send({ error: 'Password (min 12 chars) is required to create your account' });
      }
      validatePasswordPolicy(parsed.data.password);
      user = await tenantStore.createUser({
        email: consumed.email,
        name: parsed.data.name || consumed.email.split('@')[0],
        password: parsed.data.password,
      });
    }
    // Role comes strictly from the consumed server-side token row — NEVER req.body.role!
    await tenantStore.addMember(consumed.tenantId, user.id, consumed.role);
    return {
      ok: true,
      tenantId: consumed.tenantId,
      role: consumed.role,
      userId: user.id,
    };
  });
}
