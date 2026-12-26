import crypto from 'node:crypto';

/**
 * Recursively sorts object keys so equivalent payloads produce the exact same JSON string.
 * @param {unknown} value
 * @returns {unknown}
 */
export function canonicalize(value) {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (value && typeof value === 'object') {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      sorted[key] = canonicalize(value[key]);
    }
    return sorted;
  }
  return value;
}

/**
 * Computes a deterministic SHA-256 hash over canonical JSON.
 * Used to bind human approvals to exact tool arguments and chain audit entries.
 * @param {unknown} payload
 * @returns {string}
 */
export function sha256Canonical(payload) {
  const serialized = JSON.stringify(canonicalize(payload));
  return crypto.createHash('sha256').update(serialized).digest('hex');
}

/**
 * Matches a value against a simple glob pattern supporting trailing/full '*' wildcard.
 * @param {string} pattern
 * @param {string} value
 * @returns {boolean}
 */
function matchesPattern(pattern, value) {
  if (pattern === '*') return true;
  if (!pattern.includes('*')) return pattern === value;
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`).test(value);
}

/**
 * Returns a hash that uniquely binds an approval to actor, target server, tool, and arguments.
 */
export function computeApprovalBindingHash({ agentId, serverId, toolName, args }) {
  return sha256Canonical({
    agentId,
    serverId,
    toolName,
    args: args ?? {},
  });
}

/**
 * Policy engine implementing fail-closed permissions:
 * - explicit rule match wins (first specific match in policy order)
 * - fallback uses policy.defaultAction (recommended: 'deny')
 */
export class PolicyEngine {
  /**
   * @param {import('./types.d.ts').PolicyConfig} policy
   */
  constructor(policy) {
    if (!policy || !Array.isArray(policy.rules)) {
      throw new Error('Invalid policy configuration: missing rules array');
    }
    this.policy = policy;
  }

  /**
   * Evaluates a tool call against configured permission rules.
   * @param {Pick<import('./types.d.ts').ToolCallRequest, 'serverId' | 'toolName' | 'agentId'>} request
   */
  evaluate(request) {
    const serverId = String(request.serverId || '');
    const toolName = String(request.toolName || '');

    const rule = this.policy.rules.find(
      (candidate) =>
        matchesPattern(candidate.server, serverId) &&
        matchesPattern(candidate.tool, toolName)
    );

    if (rule) {
      return {
        action: rule.action,
        riskLevel: rule.riskLevel,
        reason: rule.reason || `Matched policy rule ${rule.server}:${rule.tool} -> ${rule.action}`,
        rateLimit: rule.rateLimit || this.policy.defaultRateLimit,
        redactOutput: rule.redactOutput !== false,
        scanOutputForInjection: rule.scanOutputForInjection !== false,
        quarantineOnHighInjection: rule.quarantineOnHighInjection === true,
        matchedRule: `${rule.server}:${rule.tool}`,
      };
    }

    return {
      action: this.policy.defaultAction || 'deny',
      riskLevel: this.policy.defaultRiskLevel || 'high',
      reason: `No rule matched ${serverId}:${toolName}; applying default action '${this.policy.defaultAction || 'deny'}'`,
      rateLimit: this.policy.defaultRateLimit,
      redactOutput: true,
      scanOutputForInjection: true,
      quarantineOnHighInjection: true,
      matchedRule: 'default',
    };
  }
}
