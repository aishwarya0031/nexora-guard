export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export type PolicyAction = 'allow' | 'require_approval' | 'deny';

export type Decision =
  | 'allowed'
  | 'denied'
  | 'pending_approval'
  | 'approved_and_executed'
  | 'approval_granted'
  | 'approval_rejected'
  | 'rejected'
  | 'rate_limited'
  | 'blocked_guardrail'
  | 'upstream_error'
  | 'agent_registered'
  | 'agent_updated'
  | 'agent_enabled'
  | 'agent_disabled'
  | 'agent_token_rotated'
  | 'agent_token_revoked'
  | 'policy_rule_created'
  | 'policy_rule_updated'
  | 'policy_rule_revoked';

export interface AuthenticatedPrincipal {
  id: string;
  role: 'agent' | 'admin' | 'owner' | 'reviewer' | 'viewer';
  authMethod: 'bearer_token' | 'bearer_hash' | 'bound_stdio' | 'registry_token' | 'session_cookie';
  tenantId?: string;
  email?: string;
  name?: string;
  sessionId?: string;
  csrfTokenHash?: string;
}

export interface McpUpstreamServerConfig {
  id: string;
  transport: 'stdio' | 'streamable_http';
  command?: string;
  args?: string[];
  cwd?: string;
  url?: string;
  timeoutMs?: number;
  envAllowlist?: string[];
}

export interface PolicyRule {
  tenantId?: string;
  server: string;
  tool: string;
  /** Optional allowlist of verified agent IDs/globs. Omit for shared rule; empty array denies all. */
  agents?: string[];
  action: PolicyAction;
  riskLevel: RiskLevel;
  reason?: string;
  rateLimit?: {
    maxRequests: number;
    windowSeconds: number;
  };
  redactOutput?: boolean;
  scanOutputForInjection?: boolean;
  quarantineOnHighInjection?: boolean;
}

export interface PolicyConfig {
  version: string;
  defaultAction: PolicyAction;
  defaultRiskLevel: RiskLevel;
  defaultRateLimit: {
    maxRequests: number;
    windowSeconds: number;
  };
  rules: PolicyRule[];
}

export interface ToolCallRequest {
  tenantId?: string;
  sessionId: string;
  agentId: string;
  serverId: string;
  toolName: string;
  args?: Record<string, unknown>;
  /** Optional single-use approval ID when retrying an approved action. */
  approvalId?: string;
  /** Optional metadata (e.g. model name, prompt version) for replay tracking. */
  metadata?: Record<string, unknown>;
}

export interface GuardrailFinding {
  ruleId: string;
  category: 'prompt_injection' | 'pii' | 'secret' | 'obfuscation';
  severity: RiskLevel;
  location: 'args' | 'output';
  message: string;
  excerpt?: string;
  action: 'flag' | 'redact' | 'quarantine';
}

export interface RedactionSummary {
  count: number;
  categories: Record<string, number>;
}

export interface AuditEntry {
  id: string;
  seq: number;
  timestamp: string;
  sessionId: string;
  agentId: string;
  serverId: string;
  toolName: string;
  argsHash: string;
  argsRedacted: unknown;
  decision: Decision;
  riskLevel: RiskLevel;
  reason: string;
  latencyMs: number;
  approvalId: string | null;
  guardrailFlags: GuardrailFinding[];
  redactions: RedactionSummary;
  resultSummary: string | null;
  metadata: Record<string, unknown>;
  prevHash: string;
  entryHash: string;
}

export interface ApprovalRequest {
  id: string;
  status: 'pending' | 'approved' | 'rejected' | 'expired' | 'consumed';
  createdAt: string;
  expiresAt: string;
  resolvedAt: string | null;
  resolvedBy: string | null;
  resolutionNote: string | null;
  sessionId: string;
  agentId: string;
  serverId: string;
  toolName: string;
  argsHash: string;
  argsRedacted: unknown;
  riskLevel: RiskLevel;
  reason: string;
  guardrailFlags: GuardrailFinding[];
}

export interface GatewayResponse {
  ok: boolean;
  auditId: string;
  decision: Decision;
  riskLevel: RiskLevel;
  reason: string;
  latencyMs: number;
  approvalId?: string;
  guardrailFlags: GuardrailFinding[];
  redactions: RedactionSummary;
  output?: unknown;
  quarantined?: boolean;
}

export interface TraceEvent {
  index: number;
  timestamp?: string;
  latencyMs?: number;
  riskLevel?: RiskLevel;
  serverId: string;
  toolName: string;
  args: Record<string, unknown>;
  recordedOutput?: unknown;
  expectedDecision: Decision;
  expectedGuardrailRuleIds: string[];
  expectedRedactionCount: number;
  expectedRedactionCategories?: Record<string, number>;
  usedApprovalId?: boolean;
  metadata?: Record<string, unknown>;
}

export interface SessionTrace {
  sessionId: string;
  agentId: string;
  recordedAt: string;
  label?: string;
  events: TraceEvent[];
}
