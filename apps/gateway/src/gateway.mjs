import { computeApprovalBindingHash } from './policy.mjs';
import { redactSensitiveData, scanForPromptInjection } from './guardrails.mjs';
import { InMemoryRateLimiter } from './rate-limiter.mjs';
import { InMemoryAuditStore } from './audit.mjs';
import { ApprovalInbox } from './approvals.mjs';
import { SessionRecorder } from './replay.mjs';
import { DEFAULT_TENANT_ID } from './tenant-db.mjs';

/**
 * Core Security & Reliability Gateway pipeline.
 *
 * Execution order for every MCP tool call:
 *   1. Rate limit check (per agent + tool)
 *   2. Argument redaction (for safe auditing) + inbound injection check
 *   3. Policy evaluation (allow / require_approval / deny)
 *      - If require_approval and no approvalId -> queue in ApprovalInbox, return pending_approval
 *      - If require_approval with approvalId -> verify single-use + expiry + argsHash binding
 *   4. Execute upstream MCP tool call
 *   5. Outbound guardrails on tool output (prompt injection scan + PII/secret redaction)
 *   6. Optional quarantine if high-severity injection detected in tool output
 *   7. Append tamper-evident audit entry + record trace event for replay testing
 */
export class SecurityGateway {
  /** @type {WeakSet<object>} */
  #activeExecutions = new WeakSet();

  /**
   * @param {object} deps
   * @param {import('./policy.mjs').PolicyEngine} deps.policyEngine
   * @param {InMemoryRateLimiter | import('./rate-limiter.mjs').RedisRateLimiter} [deps.rateLimiter]
   * @param {InMemoryAuditStore | import('./audit.mjs').JsonlAuditStore | import('./audit.mjs').PostgresAuditStore} [deps.auditStore]
   * @param {import('./approvals.mjs').ApprovalInbox | import('./approvals.mjs').PostgresApprovalInbox} [deps.approvalInbox]
   * @param {import('./replay.mjs').SessionRecorder | import('./replay.mjs').PostgresSessionRecorder} [deps.sessionRecorder]
   * @param {(req: import('./types.d.ts').ToolCallRequest, executionTicket?: object) => Promise<unknown>} [deps.defaultUpstreamExecutor]
   * @param {((event: { tenantId: string; type: string; approval: import('./types.d.ts').ApprovalRequest }) => Promise<void> | void) | null} [deps.onApprovalEvent]
   * @param {import('./scanners/index.mjs').ContentScanner | null} [deps.contentScanner]
   */
  constructor(deps) {
    this.policyEngine = deps.policyEngine;
    this.rateLimiter = deps.rateLimiter || new InMemoryRateLimiter();
    this.auditStore = deps.auditStore || new InMemoryAuditStore();
    this.approvalInbox = deps.approvalInbox || new ApprovalInbox();
    this.sessionRecorder = deps.sessionRecorder || new SessionRecorder();
    this.onApprovalEvent = deps.onApprovalEvent || null;
    this.contentScanner = deps.contentScanner || null;
    this.defaultUpstreamExecutor =
      deps.defaultUpstreamExecutor ||
      (async (req) => ({ ok: true, simulated: true, tool: `${req.serverId}:${req.toolName}` }));

    // Lightweight tenant-scoped in-process metrics counters
    this.#tenantMetrics = new Map();
    this.metrics = this._getOrCreateTenantMetrics(DEFAULT_TENANT_ID);
  }

  /** @type {Map<string, { totalCalls: number; allowed: number; denied: number; pendingApproval: number; approvedAndExecuted: number; rateLimited: number; blockedGuardrail: number; guardrailFlags: number; totalRedactions: number; latenciesMs: number[] }>} */
  #tenantMetrics;

  /** @param {string} tenantId */
  _getOrCreateTenantMetrics(tenantId) {
    const tid = tenantId || DEFAULT_TENANT_ID;
    let m = this.#tenantMetrics.get(tid);
    if (!m) {
      m = {
        totalCalls: 0,
        allowed: 0,
        denied: 0,
        pendingApproval: 0,
        approvedAndExecuted: 0,
        rateLimited: 0,
        blockedGuardrail: 0,
        guardrailFlags: 0,
        totalRedactions: 0,
        latenciesMs: [],
      };
      this.#tenantMetrics.set(tid, m);
    }
    return m;
  }

  /**
   * @param {import('./types.d.ts').ToolCallRequest} req
   * @param {{ upstreamExecutor?: (req: import('./types.d.ts').ToolCallRequest) => Promise<unknown>; disableRecording?: boolean }} [options]
   * @returns {Promise<import('./types.d.ts').GatewayResponse>}
   */
  async handleToolCall(req, options = {}) {
    const start = performance.now();
    const tenantId = req.tenantId || DEFAULT_TENANT_ID;
    // Atomically claim or verify session ownership BEFORE rate limiting, policy evaluation,
    // upstream execution, or auditing so concurrent competing agents cannot race to write
    // audit or trace records for the same brand-new sessionId.
    if (!options.disableRecording) {
      if (typeof this.sessionRecorder.claimSessionOwner === 'function') {
        await this.sessionRecorder.claimSessionOwner(req.sessionId, req.agentId, { tenantId });
      } else if (typeof this.sessionRecorder.assertSessionOwner === 'function') {
        await this.sessionRecorder.assertSessionOwner(req.sessionId, req.agentId, { tenantId });
      }
    }

    const args = req.args ?? {};
    const argsHash = computeApprovalBindingHash({
      agentId: req.agentId,
      serverId: req.serverId,
      toolName: req.toolName,
      args,
    });

    const argsRedaction = redactSensitiveData(args, 'args');
    const metadataRedaction = redactSensitiveData(req.metadata || {}, 'args');
    const argInjectionFlags = this.contentScanner
      ? await this.contentScanner.scan(args, 'args')
      : scanForPromptInjection(args, 'args');
    /** @type {import('./types.d.ts').GuardrailFinding[]} */
    const allFlags = [...argInjectionFlags, ...argsRedaction.findings];
    const totalRedactions = { ...argsRedaction.summary.categories };
    let totalRedactionCount = argsRedaction.summary.count;

    const sanitizeFlags = (flags) =>
      flags.map((flag) =>
        flag.excerpt
          ? {
              ...flag,
              excerpt: String(redactSensitiveData(flag.excerpt, 'output').redacted).slice(0, 120),
            }
          : flag
      );

    const finalize = async (
      /** @type {import('./types.d.ts').Decision} */ decision,
      /** @type {import('./types.d.ts').RiskLevel} */ riskLevel,
      /** @type {string} */ reason,
      /** @type {{ approvalId?: string | null; output?: unknown; quarantined?: boolean; ok?: boolean; resultSummary?: string | null; recordedRedactedOutput?: unknown; agentReason?: string; stripAgentFindings?: boolean }} */ extra = {}
    ) => {
      const latencyMs = Number((performance.now() - start).toFixed(3));
      const redactions = { count: totalRedactionCount, categories: totalRedactions };
      const safeFlags = sanitizeFlags(allFlags);
      const safeAuditReason = String(redactSensitiveData(reason, 'output').redacted).slice(0, 400);
      const safeAgentReason = extra.agentReason
        ? String(redactSensitiveData(extra.agentReason, 'output').redacted).slice(0, 400)
        : safeAuditReason;

      const auditEntry = await this.auditStore.append(
        {
          sessionId: req.sessionId,
          agentId: req.agentId,
          serverId: req.serverId,
          toolName: req.toolName,
          argsHash,
          argsRedacted: argsRedaction.redacted,
          decision,
          riskLevel,
          reason: safeAuditReason,
          latencyMs,
          approvalId: extra.approvalId ?? null,
          guardrailFlags: safeFlags,
          redactions,
          resultSummary: extra.resultSummary ?? null,
          metadata: /** @type {Record<string, unknown>} */ (metadataRedaction.redacted),
        },
        { tenantId }
      );

      if (!options.disableRecording) {
        await this.sessionRecorder.recordEvent({
          tenantId,
          sessionId: req.sessionId,
          agentId: req.agentId,
          serverId: req.serverId,
          toolName: req.toolName,
          args: /** @type {Record<string, unknown>} */ (argsRedaction.redacted),
          recordedOutput: extra.recordedRedactedOutput,
          expectedDecision: decision,
          expectedGuardrailRuleIds: safeFlags.map((f) => f.ruleId),
          expectedRedactionCount: redactions.count,
          expectedRedactionCategories: redactions.categories,
          usedApprovalId: Boolean(req.approvalId),
          timestamp: auditEntry.timestamp,
          latencyMs,
          riskLevel,
          metadata: /** @type {Record<string, unknown>} */ (metadataRedaction.redacted),
        });
      }

      this._recordMetric(tenantId, decision, latencyMs, safeFlags.length, redactions.count);

      return {
        ok: extra.ok ?? (decision === 'allowed' || decision === 'approved_and_executed'),
        auditId: auditEntry.id,
        decision,
        riskLevel,
        reason: safeAgentReason,
        latencyMs,
        ...(extra.approvalId ? { approvalId: extra.approvalId } : {}),
        guardrailFlags: extra.stripAgentFindings ? [] : safeFlags,
        redactions: extra.stripAgentFindings ? { count: 0, categories: {} } : redactions,
        ...(extra.output !== undefined ? { output: extra.output } : {}),
        ...(extra.quarantined ? { quarantined: true } : {}),
      };
    };

    // Step 1: Policy lookup (gives us rule-specific rate limits & flags)
    const evaluation = this.policyEngine.evaluate(req);

    // Step 2: Rate limit check (tenant-scoped key)
    const rlKey =
      tenantId === DEFAULT_TENANT_ID
        ? `${req.agentId}:${req.serverId}:${req.toolName}`
        : `t:${tenantId}:${req.agentId}:${req.serverId}:${req.toolName}`;
    const rlResult = await this.rateLimiter.check(rlKey, evaluation.rateLimit);
    if (!rlResult.allowed) {
      return finalize(
        'rate_limited',
        'medium',
        `Rate limit exceeded (${evaluation.rateLimit.maxRequests}/${evaluation.rateLimit.windowSeconds}s). Retry after ${rlResult.retryAfterMs}ms.`,
        { ok: false, resultSummary: 'rate_limited' }
      );
    }

    // Step 3: Explicit deny
    if (evaluation.action === 'deny') {
      return finalize('denied', evaluation.riskLevel, evaluation.reason, {
        ok: false,
        resultSummary: 'blocked_by_policy',
      });
    }

    // Step 4: Block critical prompt injection smuggled into tool arguments
    const criticalArgInjection = argInjectionFlags.find(
      (f) => f.action === 'quarantine' || f.severity === 'critical'
    );
    if (criticalArgInjection) {
      return finalize(
        'blocked_guardrail',
        'critical',
        `Blocked suspicious instruction in tool arguments (${criticalArgInjection.ruleId}): ${criticalArgInjection.message}`,
        {
          ok: false,
          quarantined: true,
          agentReason: 'Request blocked by input security guardrail.',
          stripAgentFindings: true,
          resultSummary: 'blocked_arg_injection',
        }
      );
    }

    // Step 5: Human approval workflow for mutating / sensitive tools
    let approvedId = null;
    if (evaluation.action === 'require_approval') {
      if (!req.approvalId) {
        const approval = await this.approvalInbox.create(
          {
            sessionId: req.sessionId,
            agentId: req.agentId,
            serverId: req.serverId,
            toolName: req.toolName,
            argsHash,
            argsRedacted: argsRedaction.redacted,
            riskLevel: evaluation.riskLevel,
            reason: evaluation.reason,
            guardrailFlags: sanitizeFlags(allFlags),
          },
          { tenantId }
        );
        if (this.onApprovalEvent) {
          Promise.resolve(this.onApprovalEvent({ tenantId, type: 'approval.pending', approval })).catch(() => {});
        }
        return finalize(
          'pending_approval',
          evaluation.riskLevel,
          `Human approval required before executing ${req.serverId}:${req.toolName}. Queued in approval inbox as ${approval.id}.`,
          { ok: false, approvalId: approval.id, resultSummary: 'queued_for_approval' }
        );
      }

      const check = await this.approvalInbox.consumeIfValid(req.approvalId, argsHash, { tenantId });
      if (!check.valid) {
        return finalize('denied', 'high', check.reason, {
          ok: false,
          approvalId: req.approvalId,
          resultSummary: 'invalid_approval',
        });
      }
      approvedId = req.approvalId;
    }

    // Step 6: Execute upstream tool call with a short-lived, single-call authorization ticket
    const executor = options.upstreamExecutor || this.defaultUpstreamExecutor;
    const executionTicket = Object.freeze({
      sessionId: req.sessionId,
      agentId: req.agentId,
      serverId: req.serverId,
      toolName: req.toolName,
    });
    this.#activeExecutions.add(executionTicket);
    let rawOutput;
    try {
      rawOutput = await executor(req, executionTicket);
    } catch (err) {
      return finalize(
        'upstream_error',
        evaluation.riskLevel,
        `Upstream tool call failed: ${err instanceof Error ? err.message : String(err)}`,
        { ok: false, approvalId: approvedId, resultSummary: 'upstream_error' }
      );
    } finally {
      // Immediately revoke the ticket so it can never be replayed after this call exits.
      this.#activeExecutions.delete(executionTicket);
    }

    // Step 7: Outbound guardrails (scan for hidden instructions + mask PII/secrets)
    let safeOutput = rawOutput;
    let quarantined = false;

    if (evaluation.scanOutputForInjection) {
      const outputInjectionFlags = this.contentScanner
        ? await this.contentScanner.scan(rawOutput, 'output')
        : scanForPromptInjection(rawOutput, 'output');
      allFlags.push(...outputInjectionFlags);
      if (
        outputInjectionFlags.some(
          (f) => f.severity === 'critical' || (evaluation.quarantineOnHighInjection && f.action === 'quarantine')
        )
      ) {
        quarantined = true;
      }
    }

    if (evaluation.redactOutput) {
      const outputRedaction = redactSensitiveData(safeOutput, 'output');
      safeOutput = outputRedaction.redacted;
      totalRedactionCount += outputRedaction.summary.count;
      for (const [k, v] of Object.entries(outputRedaction.summary.categories)) {
        totalRedactions[k] = (totalRedactions[k] || 0) + v;
      }
      allFlags.push(...outputRedaction.findings);
    }

    // Always compute a redacted copy for session recording (never store raw secrets/PII).
    const redactedForTrace = redactSensitiveData(rawOutput, 'output').redacted;

    const decision = approvedId ? 'approved_and_executed' : 'allowed';
    if (quarantined) {
      const hasCritical = allFlags.some(
        (f) => f.location === 'output' && f.severity === 'critical'
      );
      return finalize(
        'blocked_guardrail',
        hasCritical ? 'critical' : 'high',
        'Tool output quarantined because critical prompt injection or untrusted instructions were detected.',
        {
          ok: false,
          approvalId: approvedId,
          quarantined: true,
          recordedRedactedOutput: redactedForTrace,
          // Never return tool output, sanitizedPreview, excerpts, or raw findings to the agent.
          agentReason: 'Response blocked by output security guardrail.',
          stripAgentFindings: true,
          resultSummary: 'output_quarantined_injection',
        }
      );
    }

    return finalize(
      decision,
      evaluation.riskLevel,
      approvedId
        ? `Executed with single-use human approval ${approvedId}.`
        : evaluation.reason,
      {
        ok: true,
        approvalId: approvedId,
        output: safeOutput,
        recordedRedactedOutput: redactedForTrace,
        resultSummary: 'ok',
      }
    );
  }

  /**
   * Appends a human approval/rejection resolution event to the tamper-evident audit chain.
   * @param {import('./types.d.ts').ApprovalRequest} approval
   * @param {import('./types.d.ts').AuthenticatedPrincipal} reviewerPrincipal
   */
  async recordApprovalResolution(approval, reviewerPrincipal) {
    const decision = approval.status === 'approved' ? 'approval_granted' : 'approval_rejected';
    const tenantId = reviewerPrincipal.tenantId || DEFAULT_TENANT_ID;
    return this.auditStore.append(
      {
        sessionId: approval.sessionId,
        agentId: approval.agentId,
        serverId: approval.serverId,
        toolName: approval.toolName,
        argsHash: approval.argsHash,
        argsRedacted: approval.argsRedacted,
        decision,
        riskLevel: approval.riskLevel,
        reason: `Approval ${approval.id} ${approval.status} by authenticated reviewer '${reviewerPrincipal.id}'`,
        latencyMs: 0,
        approvalId: approval.id,
        guardrailFlags: [],
        redactions: { count: 0, categories: {} },
        resultSummary: `approval_${approval.status}`,
        metadata: {
          resolvedBy: reviewerPrincipal.id,
          reviewerRole: reviewerPrincipal.role,
          authMethod: reviewerPrincipal.authMethod,
        },
      },
      { tenantId }
    );
  }

  /**
   * Checks whether an execution ticket is currently live inside an authorized
   * `handleToolCall()` invocation on this gateway instance.
   * @param {unknown} ticket
   * @returns {boolean}
   */
  hasActiveAuthorization(ticket) {
    return Boolean(ticket && typeof ticket === 'object' && this.#activeExecutions.has(ticket));
  }

  /**
   * Assigns the default upstream executor after construction (used when binding
   * ticket-verified `McpUpstreamManager.createGatewayExecutor(gateway)`).
   * @param {(req: import('./types.d.ts').ToolCallRequest, executionTicket?: object) => Promise<unknown>} executor
   */
  setDefaultUpstreamExecutor(executor) {
    if (typeof executor !== 'function') {
      throw new TypeError('defaultUpstreamExecutor must be a function');
    }
    this.defaultUpstreamExecutor = executor;
  }

  _recordMetric(tenantId, decision, latencyMs, flagCount, redactionCount) {
    const m = this._getOrCreateTenantMetrics(tenantId);
    m.totalCalls += 1;
    if (decision === 'allowed') m.allowed += 1;
    if (decision === 'denied') m.denied += 1;
    if (decision === 'pending_approval') m.pendingApproval += 1;
    if (decision === 'approved_and_executed') m.approvedAndExecuted += 1;
    if (decision === 'rate_limited') m.rateLimited += 1;
    if (decision === 'blocked_guardrail') m.blockedGuardrail += 1;
    m.guardrailFlags += flagCount;
    m.totalRedactions += redactionCount;
    m.latenciesMs.push(latencyMs);
    if (m.latenciesMs.length > 5000) {
      m.latenciesMs.shift();
    }
  }

  /** @param {string} [tenantId] */
  getMetricsSnapshot(tenantId = DEFAULT_TENANT_ID) {
    const m = this.#tenantMetrics.get(tenantId || DEFAULT_TENANT_ID);
    if (!m) {
      return {
        totalCalls: 0,
        allowed: 0,
        denied: 0,
        pendingApproval: 0,
        approvedAndExecuted: 0,
        rateLimited: 0,
        blockedGuardrail: 0,
        guardrailFlags: 0,
        totalRedactions: 0,
        latencyMs: { p50: 0, p95: 0, p99: 0 },
      };
    }
    const sorted = [...m.latenciesMs].sort((a, b) => a - b);
    const pct = (p) => {
      if (sorted.length === 0) return 0;
      const idx = Math.min(sorted.length - 1, Math.floor(p * sorted.length));
      return Number(sorted[idx].toFixed(3));
    };
    return {
      totalCalls: m.totalCalls,
      allowed: m.allowed,
      denied: m.denied,
      pendingApproval: m.pendingApproval,
      approvedAndExecuted: m.approvedAndExecuted,
      rateLimited: m.rateLimited,
      blockedGuardrail: m.blockedGuardrail,
      guardrailFlags: m.guardrailFlags,
      totalRedactions: m.totalRedactions,
      latencyMs: { p50: pct(0.5), p95: pct(0.95), p99: pct(0.99) },
    };
  }
}
