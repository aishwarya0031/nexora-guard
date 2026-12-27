/**
 * Shipped starter policy templates for fast tenant onboarding.
 */

export const POLICY_TEMPLATES = Object.freeze([
  {
    id: 'read-only-agent',
    name: 'Read-Only Research Agent',
    description: 'Allows search/read/get/list tools with strict rate limiting; denies all writes, deletes, and shell commands.',
    rules: [
      { server: '*', tool: 'search*', action: 'allow', riskLevel: 'low', rateLimit: { maxRequests: 60, windowSeconds: 60 }, reason: 'Template: read-only search' },
      { server: '*', tool: 'list*', action: 'allow', riskLevel: 'low', rateLimit: { maxRequests: 60, windowSeconds: 60 }, reason: 'Template: read-only list' },
      { server: '*', tool: 'get*', action: 'allow', riskLevel: 'low', rateLimit: { maxRequests: 60, windowSeconds: 60 }, reason: 'Template: read-only get' },
      { server: '*', tool: 'delete*', action: 'deny', riskLevel: 'critical', reason: 'Template: destructive writes forbidden' },
      { server: 'shell', tool: '*', action: 'deny', riskLevel: 'critical', reason: 'Template: shell execution forbidden' },
    ],
  },
  {
    id: 'support-agent',
    name: 'Customer Support Agent',
    description: 'Allows reading tickets/notes/CRM records, requires human approval before sending emails or updating records, blocks deletes and shell.',
    rules: [
      { server: 'notes', tool: 'search*', action: 'allow', riskLevel: 'low', rateLimit: { maxRequests: 60, windowSeconds: 60 }, reason: 'Template: KB search' },
      { server: 'crm', tool: 'get_*', action: 'allow', riskLevel: 'low', rateLimit: { maxRequests: 30, windowSeconds: 60 }, reason: 'Template: CRM read' },
      { server: 'email', tool: 'send*', action: 'require_approval', riskLevel: 'high', reason: 'Template: outbound email requires review' },
      { server: 'crm', tool: 'update_*', action: 'require_approval', riskLevel: 'medium', reason: 'Template: CRM updates require review' },
      { server: 'crm', tool: 'delete_*', action: 'deny', riskLevel: 'critical', reason: 'Template: support cannot delete CRM records' },
      { server: 'shell', tool: '*', action: 'deny', riskLevel: 'critical', reason: 'Template: shell execution forbidden' },
    ],
  },
  {
    id: 'finance-agent',
    name: 'Finance Operations Agent',
    description: 'Allows read-only invoice/ledger queries; requires human approval for any payout, refund, or ledger write; blocks deletes and shell.',
    rules: [
      { server: 'billing', tool: 'list_*', action: 'allow', riskLevel: 'low', rateLimit: { maxRequests: 20, windowSeconds: 60 }, reason: 'Template: billing list' },
      { server: 'billing', tool: 'get_*', action: 'allow', riskLevel: 'low', rateLimit: { maxRequests: 20, windowSeconds: 60 }, reason: 'Template: billing read' },
      { server: 'billing', tool: 'refund_*', action: 'require_approval', riskLevel: 'critical', reason: 'Template: refunds require finance owner approval' },
      { server: 'billing', tool: 'payout_*', action: 'require_approval', riskLevel: 'critical', reason: 'Template: payouts require finance owner approval' },
      { server: '*', tool: 'delete*', action: 'deny', riskLevel: 'critical', reason: 'Template: immutable finance records' },
      { server: 'shell', tool: '*', action: 'deny', riskLevel: 'critical', reason: 'Template: shell execution forbidden' },
    ],
  },
]);
