import { z } from 'zod';
import { applyStripeWebhookEvent, verifyStripeSignature } from '../../billing.mjs';
import { DEFAULT_TENANT_ID } from '../../tenant-db.mjs';
import { requireAdminAuth } from '../auth-helpers.mjs';

const checkoutSchema = z.object({
  plan: z.enum(['team', 'enterprise']),
  successUrl: z.string().url().max(1024).optional(),
  cancelUrl: z.string().url().max(1024).optional(),
});

/**
 * Registers billing & usage metering routes (all Stripe actions behind `STRIPE_ENABLED`).
 * Never handles or stores payment card data.
 *
 * @param {import('fastify').FastifyInstance} app
 * @param {object} ctx
 */
export async function registerBillingRoutes(app, ctx) {
  const { config, authenticator, tenantStore, usageMeter, stripeClient } = ctx;
  const appBase = String(config.appBaseUrl || 'http://localhost:3000').replace(/\/$/, '');
  const positiveLimit = (val, fallback) => {
    const n = Number(val);
    return Number.isInteger(n) && n > 0 ? n : fallback;
  };

  app.get(
    '/api/billing/usage',
    {
      config: {
        rateLimit: {
          max: positiveLimit(config.billingUsageRateLimitMax, 60),
          timeWindow: '1 minute',
        },
      },
    },
    async (req, reply) => {
      const principal = await requireAdminAuth(req, reply, authenticator, config, {
        tenantStore,
        minRole: 'viewer',
        skipCsrf: true,
      });
      if (!principal) return;
      const tenantId = principal.tenantId || DEFAULT_TENANT_ID;
      const tenant = await tenantStore.getTenant(tenantId);
      const plan = tenant?.plan || 'free';
      const usage = await usageMeter.getUsage(tenantId, plan);
      const billing = typeof usageMeter.getBilling === 'function' ? await usageMeter.getBilling(tenantId) : null;
      return {
        ...usage,
        billingEnforced: Boolean(config.billingEnforced),
        stripeEnabled: Boolean(config.stripeEnabled && stripeClient?.enabled),
        billingStatus: billing?.status || 'inactive',
      };
    }
  );

  app.post(
    '/api/billing/checkout',
    {
      config: {
        rateLimit: {
          max: positiveLimit(config.billingCheckoutRateLimitMax, 10),
          timeWindow: '1 minute',
        },
      },
    },
    async (req, reply) => {
      const principal = await requireAdminAuth(req, reply, authenticator, config, {
        tenantStore,
        minRole: 'owner',
      });
      if (!principal) return;
      if (!config.stripeEnabled || !stripeClient?.enabled) {
        return reply.code(503).send({
          error: 'Stripe billing is not enabled (set STRIPE_ENABLED=true and Stripe env vars).',
        });
      }
      const parsed = checkoutSchema.safeParse(req.body || {});
      if (!parsed.success) return reply.code(400).send({ error: 'plan must be team or enterprise' });
      const session = await stripeClient.createCheckoutSession({
        tenantId: principal.tenantId || DEFAULT_TENANT_ID,
        plan: parsed.data.plan,
        successUrl: parsed.data.successUrl || `${appBase}/app/settings?billing=success`,
        cancelUrl: parsed.data.cancelUrl || `${appBase}/app/settings?billing=canceled`,
        customerEmail: principal.email,
      });
      return { checkoutUrl: session.url, sessionId: session.id };
    }
  );

  app.post(
    '/api/billing/portal',
    {
      config: {
        rateLimit: {
          max: positiveLimit(config.billingPortalRateLimitMax, 10),
          timeWindow: '1 minute',
        },
      },
    },
    async (req, reply) => {
      const principal = await requireAdminAuth(req, reply, authenticator, config, {
        tenantStore,
        minRole: 'owner',
      });
      if (!principal) return;
      if (!config.stripeEnabled || !stripeClient?.enabled) {
        return reply.code(503).send({ error: 'Stripe billing is not enabled.' });
      }
      const billing = await usageMeter.getBilling(principal.tenantId || DEFAULT_TENANT_ID);
      if (!billing?.stripeCustomerId) {
        return reply.code(404).send({ error: 'No active Stripe customer for this organization.' });
      }
      const session = await stripeClient.createPortalSession({
        customerId: billing.stripeCustomerId,
        returnUrl: `${appBase}/app/settings`,
      });
      return { portalUrl: session.url };
    }
  );

  app.post(
    '/webhooks/stripe',
    {
      config: {
        rateLimit: {
          max: positiveLimit(config.stripeWebhookRateLimitMax, 120),
          timeWindow: '1 minute',
        },
      },
    },
    async (req, reply) => {
      if (!config.stripeEnabled || !config.stripeWebhookSecret) {
        return reply.code(503).send({ error: 'Stripe webhooks are disabled.' });
      }
      const rawBody = typeof /** @type {any} */ (req).rawBody === 'string'
        ? /** @type {any} */ (req).rawBody
        : JSON.stringify(req.body || {});
      const sig = typeof req.headers['stripe-signature'] === 'string' ? req.headers['stripe-signature'] : '';
      const verified = verifyStripeSignature(rawBody, sig, config.stripeWebhookSecret);
      if (!verified.valid) {
        return reply.code(400).send({ error: `Invalid Stripe signature (${verified.reason})` });
      }
      const result = await applyStripeWebhookEvent(req.body, { usageMeter, tenantStore });
      return reply.code(200).send({ received: true, ...result });
    }
  );
}
