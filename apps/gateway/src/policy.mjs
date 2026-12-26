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

function matchesAgents(allowedAgents, agentId) {
  if (allowedAgents === undefined) return true;
  if (!Array.isArray(allowedAgents) || allowedAgents.length === 0) return false;
  if (typeof agentId !== 'string' || !agentId.trim()) return false;
  const cleanAgentId = agentId.trim();
  return allowedAgents.some((pattern) => typeof pattern === 'string' && matchesPattern(pattern, cleanAgentId));
}

/**
 * Policy engine implementing fail-closed permissions with optional agent-specific RBAC:
 * - agent-scoped rules (`rule.agents` present) take precedence over generic rules
 * - within each tier, first matching rule wins in policy order
 * - empty `agents: []` matches no agent (fail-closed)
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
    for (let i = 0; i < policy.rules.length; i += 1) {
      const rule = policy.rules[i];
      if (
        rule.agents !== undefined &&
        (!Array.isArray(rule.agents) || rule.agents.some((a) => typeof a !== 'string' || !a.trim()))
      ) {
        throw new Error(`Invalid policy rule at index ${i}: 'agents' must be an array of non-empty strings`);
      }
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
    const agentId = typeof request.agentId === 'string' ? request.agentId.trim() : '';

    const toolMatches = (candidate) =>
      matchesPattern(candidate.server, serverId) &&
      matchesPattern(candidate.tool, toolName);

    // Prefer explicit agent-scoped rules so one agent's rule cannot be shadowed by a generic rule.
    const rule =
      this.policy.rules.find(
        (candidate) =>
          candidate.agents !== undefined &&
          matchesAgents(candidate.agents, agentId) &&
          toolMatches(candidate)
      ) ||
      this.policy.rules.find(
        (candidate) =>
          candidate.agents === undefined &&
          toolMatches(candidate)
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
        matchedRule: rule.agents !== undefined ? `${rule.server}:${rule.tool}[agent]` : `${rule.server}:${rule.tool}`,
      };
    }

    return {
      action: this.policy.defaultAction || 'deny',
      riskLevel: this.policy.defaultRiskLevel || 'high',
      reason: `No rule matched ${serverId}:${toolName} for agent '${agentId || 'unknown'}'; applying default action '${this.policy.defaultAction || 'deny'}'`,
      rateLimit: this.policy.defaultRateLimit,
      redactOutput: true,
      scanOutputForInjection: true,
      quarantineOnHighInjection: true,
      matchedRule: 'default',
    };
  }
}
