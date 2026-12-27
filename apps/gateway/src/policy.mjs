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

const ACTION_STRICTNESS = { allow: 1, require_approval: 2, deny: 3 };
const RISK_ORDER = { low: 1, medium: 2, high: 3, critical: 4 };

/**
 * Returns the stricter of two rate limits (lower requests/second wins).
 * @param {{ maxRequests: number; windowSeconds: number } | undefined} a
 * @param {{ maxRequests: number; windowSeconds: number } | undefined} b
 */
function stricterRateLimit(a, b) {
  if (!a) return b;
  if (!b) return a;
  const rpsA = a.maxRequests / a.windowSeconds;
  const rpsB = b.maxRequests / b.windowSeconds;
  return rpsA <= rpsB ? a : b;
}

/**
 * Policy engine implementing fail-closed permissions with agent-specific RBAC
 * and non-overridable global security restrictions:
 * - Global `deny` rules ALWAYS win (no agent-specific rule can override them).
 * - Global `require_approval` rules cannot be weakened to `allow` by agent rules.
 * - Agent-scoped rules restrict further (`deny` > `require_approval` > `allow`)
 *   or grant access to tools that have no stricter global restriction.
 * - Output guardrails (`redactOutput`, `scanOutputForInjection`, `quarantineOnHighInjection`)
 *   combine with logical OR so agent rules can never weaken global guardrails.
 * - Rate limits take the stricter requests/second cap.
 * - Fallback uses policy.defaultAction (recommended: 'deny').
 */
export class PolicyEngine {
  /**
   * @param {import('./types.d.ts').PolicyConfig} policy
   * @param {import('./types.d.ts').PolicyRule[]} [dynamicRules]
   */
  constructor(policy, dynamicRules = []) {
    if (!policy || !Array.isArray(policy.rules)) {
      throw new Error('Invalid policy configuration: missing rules array');
    }
    this._validateRules(policy.rules);
    this._validateRules(dynamicRules);
    this.policy = policy;
    /** @type {import('./types.d.ts').PolicyRule[]} */
    this.dynamicRules = [...dynamicRules];
  }

  /** @param {import('./types.d.ts').PolicyRule[]} rules */
  _validateRules(rules) {
    for (let i = 0; i < rules.length; i += 1) {
      const rule = rules[i];
      if (
        rule.agents !== undefined &&
        (!Array.isArray(rule.agents) || rule.agents.some((a) => typeof a !== 'string' || !a.trim()))
      ) {
        throw new Error(`Invalid policy rule at index ${i}: 'agents' must be an array of non-empty strings`);
      }
    }
  }

  /**
   * Atomically replaces dynamic admin-managed policy rules (never mutating static base rules).
   * @param {import('./types.d.ts').PolicyRule[]} rules
   */
  setDynamicRules(rules) {
    if (!Array.isArray(rules)) throw new Error('dynamicRules must be an array');
    this._validateRules(rules);
    this.dynamicRules = [...rules];
  }

  /**
   * Checks whether a candidate rule attempts to weaken a stricter static/global rule.
   * @param {{ server: string; tool: string; action: 'allow' | 'require_approval' | 'deny'; tenantId?: string }} candidate
   */
  findStricterGlobalRule(candidate) {
    const serverId = String(candidate.server || '');
    const toolName = String(candidate.tool || '');
    const tenantId = candidate.tenantId ? String(candidate.tenantId) : '';
    const candidateStrictness = ACTION_STRICTNESS[candidate.action] || 0;
    const allGlobal = [...this.policy.rules, ...this.dynamicRules].filter(
      (r) =>
        (!r.tenantId || (tenantId && r.tenantId === tenantId)) &&
        r.agents === undefined &&
        matchesPattern(r.server, serverId) &&
        matchesPattern(r.tool, toolName)
    );
    // Also detect global wildcard rules matching candidate server/tool literally.
    return (
      allGlobal
        .filter((r) => (ACTION_STRICTNESS[r.action] || 0) > candidateStrictness)
        .sort((a, b) => (ACTION_STRICTNESS[b.action] || 0) - (ACTION_STRICTNESS[a.action] || 0))[0] || null
    );
  }

  /**
   * Evaluates a tool call against static + dynamic permission rules.
   * Tenant-scoped dynamic rules ONLY match requests from their owning `tenantId`.
   * @param {Pick<import('./types.d.ts').ToolCallRequest, 'serverId' | 'toolName' | 'agentId'> & { tenantId?: string }} request
   */
  evaluate(request) {
    const serverId = String(request.serverId || '');
    const toolName = String(request.toolName || '');
    const agentId = typeof request.agentId === 'string' ? request.agentId.trim() : '';
    const tenantId = typeof request.tenantId === 'string' && request.tenantId.trim() ? request.tenantId.trim() : '';

    const DEFAULT_TENANT_ID = '00000000-0000-0000-0000-000000000001';
    const isDefaultTenant = !tenantId || tenantId === DEFAULT_TENANT_ID;

    // Static global `allow` rules apply ONLY to the single-tenant default workspace
    // (backward compatibility for v1.0.0/unit tests). Non-default tenants strictly
    // default to `deny` until explicit tenant-scoped rules are created, while static
    // `deny` / `require_approval` safety floors still protect every tenant.
    const staticRules = this.policy.rules.filter(
      (candidate) => isDefaultTenant || candidate.action !== 'allow'
    );
    const dynamicTenantRules = this.dynamicRules.filter((candidate) => {
      if (!candidate.tenantId) return isDefaultTenant;
      return isDefaultTenant
        ? candidate.tenantId === DEFAULT_TENANT_ID
        : candidate.tenantId === tenantId;
    });
    const allRules = [...staticRules, ...dynamicTenantRules];
    const toolMatches = (candidate) =>
      matchesPattern(candidate.server, serverId) &&
      matchesPattern(candidate.tool, toolName);

    const matchingGlobal = allRules.filter(
      (candidate) => candidate.agents === undefined && toolMatches(candidate)
    );
    const matchingAgent = allRules.filter(
      (candidate) =>
        candidate.agents !== undefined &&
        matchesAgents(candidate.agents, agentId) &&
        toolMatches(candidate)
    );

    if (matchingGlobal.length === 0 && matchingAgent.length === 0) {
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

    // Strictest global rule (prevents agent-specific rules from overriding global deny / require_approval).
    const globalStrictest =
      matchingGlobal.length > 0
        ? [...matchingGlobal].sort(
            (a, b) => (ACTION_STRICTNESS[b.action] || 0) - (ACTION_STRICTNESS[a.action] || 0)
          )[0]
        : null;

    // Strictest matching agent-specific rule.
    const agentStrictest =
      matchingAgent.length > 0
        ? [...matchingAgent].sort(
            (a, b) => (ACTION_STRICTNESS[b.action] || 0) - (ACTION_STRICTNESS[a.action] || 0)
          )[0]
        : null;

    let winner;
    let isAgentWinner = false;
    if (globalStrictest && agentStrictest) {
      if ((ACTION_STRICTNESS[globalStrictest.action] || 0) > (ACTION_STRICTNESS[agentStrictest.action] || 0)) {
        winner = globalStrictest;
      } else {
        winner = agentStrictest;
        isAgentWinner = true;
      }
    } else if (agentStrictest) {
      winner = agentStrictest;
      isAgentWinner = true;
    } else {
      winner = /** @type {import('./types.d.ts').PolicyRule} */ (globalStrictest);
    }

    const combined = [...matchingGlobal, ...matchingAgent];
    const highestRisk = combined.reduce(
      (acc, r) => ((RISK_ORDER[r.riskLevel] || 0) > (RISK_ORDER[acc] || 0) ? r.riskLevel : acc),
      winner.riskLevel
    );
    const rateLimit = combined.reduce(
      (acc, r) => (r.rateLimit ? stricterRateLimit(acc, r.rateLimit) : acc),
      /** @type {{ maxRequests: number; windowSeconds: number } | undefined} */ (undefined)
    );

    // Guardrails combine strictly (logical OR): agent rules can never weaken global guardrails.
    const redactOutput = combined.some((r) => r.redactOutput !== false);
    const scanOutputForInjection = combined.some((r) => r.scanOutputForInjection !== false);
    const quarantineOnHighInjection = combined.some((r) => r.quarantineOnHighInjection === true);

    return {
      action: winner.action,
      riskLevel: highestRisk,
      reason: winner.reason || `Matched policy rule ${winner.server}:${winner.tool} -> ${winner.action}`,
      rateLimit: rateLimit || this.policy.defaultRateLimit,
      redactOutput,
      scanOutputForInjection,
      quarantineOnHighInjection,
      matchedRule: isAgentWinner ? `${winner.server}:${winner.tool}[agent]` : `${winner.server}:${winner.tool}`,
    };
  }
}
