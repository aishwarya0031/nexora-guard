import { z } from 'zod';

const nonEmptyTrimmed = z.string().transform((v) => v.trim()).pipe(z.string().min(1));

export const mcpCallBodySchema = z.object({
  sessionId: nonEmptyTrimmed,
  serverId: nonEmptyTrimmed,
  toolName: nonEmptyTrimmed,
  agentId: z.string().optional(),
  approvalId: z.string().optional(),
  args: z.record(z.string(), z.unknown()).optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});

export const approvalResolveBodySchema = z.object({
  decision: z.enum(['approve', 'reject']),
  reviewer: z.string().optional(),
  note: z.string().max(1000).optional(),
});

export const createAgentBodySchema = z.object({
  agentId: z.string(),
  displayName: z.string(),
  description: z.string().optional(),
});

export const updateAgentBodySchema = z.object({
  displayName: z.string().optional(),
  description: z.string().optional(),
});

export const agentStatusBodySchema = z.object({
  status: z.enum(['active', 'disabled']),
});

export const createPolicyRuleBodySchema = z.object({
  agentId: z.string().nullable().optional(),
  server: z.string().optional(),
  tool: z.string().optional(),
  action: z.string().optional(),
  riskLevel: z.string().optional(),
  reason: z.string().optional(),
  priority: z.number().optional(),
  rateLimit: z.object({ maxRequests: z.number(), windowSeconds: z.number() }).nullable().optional(),
  redactOutput: z.boolean().optional(),
  scanOutputForInjection: z.boolean().optional(),
  quarantineOnHighInjection: z.boolean().optional(),
});

export const updatePolicyRuleBodySchema = z.object({
  action: z.string().optional(),
  riskLevel: z.string().optional(),
  reason: z.string().optional(),
  priority: z.number().optional(),
  enabled: z.boolean().optional(),
  rateLimit: z.object({ maxRequests: z.number(), windowSeconds: z.number() }).nullable().optional(),
  redactOutput: z.boolean().optional(),
  scanOutputForInjection: z.boolean().optional(),
  quarantineOnHighInjection: z.boolean().optional(),
});

export const evaluatePolicyBodySchema = z.object({
  agentId: z.string().optional(),
  serverId: z.string().optional(),
  toolName: z.string().optional(),
});
