import { redactSensitiveData } from './guardrails.mjs';

/**
 * Synthetic non-real canary payloads used during replay to verify that redaction rules
 * remain active WITHOUT ever persisting real secrets or PII in session recordings.
 * @type {Record<string, Record<string, unknown>>}
 */
const REDACTION_CANARIES = {
  openai_api_key: { canary: 'sk-proj-CanaryTestKey000000000000000000' },
  aws_access_key: { canary: 'AKIA0000000000000000' },
  github_token: { canary: 'ghp_00000000000000000000000000000000' },
  slack_token: { canary: 'xoxb-000000000000-000000000000' },
  bearer_token: { canary: 'Bearer canary_token_placeholder_000000' },
  private_key: {
    canary: '-----BEGIN RSA PRIVATE KEY-----\nCANARY\n-----END RSA PRIVATE KEY-----',
  },
  ssn: { canary: '000-00-0000' },
  credit_card: { canary: '4000-0000-0000-0000' },
  email: { canary: 'canary@example.invalid' },
  phone: { canary: '555-010-0000' },
  sensitive_field: { password: 'canary-placeholder-value' },
};

/**
 * Session Recorder & Replay Regression Runner.
 *
 * Privacy/security invariant:
 * - Raw `args`, `recordedOutput`, and `metadata` are sanitized via `redactSensitiveData`
 *   before storage, so real secrets and PII are never unnecessarily retained in traces.
 * - Redaction coverage is verified during replay using synthetic category canaries.
 */
export class SessionRecorder {
  /**
   * @param {{ captureArgsMode?: 'redacted' | 'hash_only' }} [options]
   */
  constructor(options = {}) {
    this.captureArgsMode = options.captureArgsMode || 'redacted';
    /** @type {Map<string, import('./types.d.ts').SessionTrace>} */
    this.traces = new Map();
  }

  /**
   * @param {object} params
   * @param {string} params.sessionId
   * @param {string} params.agentId
   * @param {string} params.serverId
   * @param {string} params.toolName
   * @param {Record<string, unknown>} params.args
   * @param {unknown} [params.recordedOutput]
   * @param {import('./types.d.ts').Decision} params.expectedDecision
   * @param {string[]} params.expectedGuardrailRuleIds
   * @param {number} params.expectedRedactionCount
   * @param {Record<string, number>} [params.expectedRedactionCategories]
   * @param {boolean} [params.usedApprovalId]
   * @param {Record<string, unknown>} [params.metadata]
   */
  recordEvent(params) {
    let trace = this.traces.get(params.sessionId);
    if (!trace) {
      trace = {
        sessionId: params.sessionId,
        agentId: params.agentId,
        recordedAt: new Date().toISOString(),
        events: [],
      };
      this.traces.set(params.sessionId, trace);
    }

    // Defense in depth: always redact even if caller didn't pre-redact.
    const safeArgs =
      this.captureArgsMode === 'hash_only'
        ? {}
        : /** @type {Record<string, unknown>} */ (redactSensitiveData(params.args ?? {}, 'args').redacted);
    const safeOutput =
      params.recordedOutput === undefined
        ? undefined
        : redactSensitiveData(params.recordedOutput, 'output').redacted;
    const safeMetadata = /** @type {Record<string, unknown>} */ (
      redactSensitiveData(params.metadata || {}, 'args').redacted
    );

    trace.events.push({
      index: trace.events.length,
      serverId: params.serverId,
      toolName: params.toolName,
      args: structuredClone(safeArgs),
      recordedOutput: safeOutput === undefined ? undefined : structuredClone(safeOutput),
      expectedDecision: params.expectedDecision,
      expectedGuardrailRuleIds: [...params.expectedGuardrailRuleIds].sort(),
      expectedRedactionCount: params.expectedRedactionCount,
      expectedRedactionCategories: params.expectedRedactionCategories
        ? { ...params.expectedRedactionCategories }
        : {},
      usedApprovalId: Boolean(params.usedApprovalId),
      metadata: structuredClone(safeMetadata),
    });
  }

  /**
   * @param {string} sessionId
   */
  get(sessionId) {
    return this.traces.get(sessionId) || null;
  }

  list() {
    return Array.from(this.traces.values()).map((t) => ({
      sessionId: t.sessionId,
      agentId: t.agentId,
      recordedAt: t.recordedAt,
      eventCount: t.events.length,
    }));
  }
}

/**
 * Replays a recorded session trace through a candidate gateway instance
 * (with redacted recorded outputs from the trace) and returns detailed regressions.
 *
 * Redaction regressions are tested using synthetic canary payloads for each recorded
 * category so real sensitive values never need to be stored.
 *
 * @param {import('./types.d.ts').SessionTrace} trace
 * @param {import('./gateway.mjs').SecurityGateway} candidateGateway
 */
export async function replaySession(trace, candidateGateway) {
  /** @type {Array<{ eventIndex: number; tool: string; kind: string; expected: unknown; actual: unknown; severity: 'critical' | 'high' | 'medium' }>} */
  const regressions = [];
  const latenciesMs = [];
  let skippedApprovalRetries = 0;

  for (const event of trace.events) {
    // Approval-token retries depend on prior human inbox state and cannot be replayed statelessly
    if (event.usedApprovalId) {
      skippedApprovalRetries += 1;
      continue;
    }

    const start = performance.now();
    const res = await candidateGateway.handleToolCall(
      {
        sessionId: `replay:${trace.sessionId}:${Date.now()}`,
        agentId: trace.agentId,
        serverId: event.serverId,
        toolName: event.toolName,
        args: event.args,
        metadata: { ...event.metadata, replayOf: trace.sessionId, replayEventIndex: event.index },
      },
      {
        // Never touch real external systems during replay
        upstreamExecutor: async () => event.recordedOutput,
        disableRecording: true,
      }
    );
    latenciesMs.push(performance.now() - start);

    const tool = `${event.serverId}:${event.toolName}`;

    // 1. Decision drift (e.g., previously blocked/pending call is now allowed)
    if (res.decision !== event.expectedDecision) {
      const wasProtected = ['denied', 'pending_approval', 'blocked_guardrail', 'rate_limited'].includes(
        event.expectedDecision
      );
      const isNowAllowed = res.decision === 'allowed';
      regressions.push({
        eventIndex: event.index,
        tool,
        kind: wasProtected && isNowAllowed ? 'security_downgrade' : 'decision_changed',
        expected: event.expectedDecision,
        actual: res.decision,
        severity: wasProtected && isNowAllowed ? 'critical' : 'high',
      });
    }

    // 2. Non-redaction guardrail detections (prompt injection, obfuscation)
    // Read from candidate's audit record because strict quarantine strips findings from agent responses.
    let auditGuardrailFlags = res.guardrailFlags;
    if (res.quarantined && candidateGateway.auditStore && typeof candidateGateway.auditStore.list === 'function') {
      const recent = await candidateGateway.auditStore.list({ limit: 50 });
      const auditMatch = recent.find((entry) => entry.id === res.auditId);
      if (auditMatch && Array.isArray(auditMatch.guardrailFlags)) {
        auditGuardrailFlags = auditMatch.guardrailFlags;
      }
    }
    const actualRuleIds = new Set(auditGuardrailFlags.map((f) => f.ruleId));
    for (const expectedRuleId of event.expectedGuardrailRuleIds) {
      if (expectedRuleId.startsWith('REDACT_')) continue;
      if (!actualRuleIds.has(expectedRuleId)) {
        regressions.push({
          eventIndex: event.index,
          tool,
          kind: 'missed_guardrail',
          expected: expectedRuleId,
          actual: Array.from(actualRuleIds).sort(),
          severity: 'high',
        });
      }
    }

    // 3. Synthetic canary verification for redaction rules (no real secrets stored in traces)
    const expectedCategories = event.expectedRedactionCategories || {};
    const categoryEntries = Object.entries(expectedCategories);
    if (categoryEntries.length > 0 && (res.ok || res.quarantined)) {
      for (const [category] of categoryEntries) {
        const canary = REDACTION_CANARIES[category];
        if (!canary) continue;
        const canaryRes = await candidateGateway.handleToolCall(
          {
            sessionId: `replay-canary:${trace.sessionId}:${Date.now()}`,
            agentId: trace.agentId,
            serverId: event.serverId,
            toolName: event.toolName,
            args: {},
            metadata: { replayOf: trace.sessionId, canaryCategory: category },
          },
          {
            upstreamExecutor: async () => canary,
            disableRecording: true,
          }
        );
        const expectedRuleId = `REDACT_${category.toUpperCase()}`;
        const canaryRuleIds = canaryRes.guardrailFlags.map((f) => f.ruleId);
        if (canaryRes.redactions.count === 0 || !canaryRuleIds.includes(expectedRuleId)) {
          regressions.push({
            eventIndex: event.index,
            tool,
            kind: 'missed_guardrail',
            expected: expectedRuleId,
            actual: canaryRuleIds.sort(),
            severity: 'high',
          });
          regressions.push({
            eventIndex: event.index,
            tool,
            kind: 'redaction_regression',
            expected: 1,
            actual: canaryRes.redactions.count,
            severity: 'critical',
          });
        }
      }
    }
  }

  return {
    sessionId: trace.sessionId,
    eventsReplayed: trace.events.length - skippedApprovalRetries,
    skippedApprovalRetries,
    passed: regressions.length === 0,
    regressionCount: regressions.length,
    regressions,
    avgLatencyMs:
      latenciesMs.length > 0
        ? Number((latenciesMs.reduce((a, b) => a + b, 0) / latenciesMs.length).toFixed(3))
        : 0,
  };
}
