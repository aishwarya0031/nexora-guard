export interface TenantMembership {
  id: string;
  slug: string;
  name: string;
  plan: string;
  status: string;
  role: 'owner' | 'admin' | 'reviewer' | 'viewer';
}

export interface AuthUser {
  id: string;
  email?: string;
  name?: string;
  role: 'owner' | 'admin' | 'reviewer' | 'viewer';
  authMethod: string;
}

export interface AuthMeResponse {
  user: AuthUser;
  activeTenant: TenantMembership | null;
  memberships: TenantMembership[];
}

export interface MetricsSnapshot {
  totalCalls: number;
  allowed: number;
  denied: number;
  pendingApproval: number;
  approvedAndExecuted: number;
  rateLimited: number;
  blockedGuardrail: number;
  guardrailFlags: number;
  totalRedactions: number;
  latencyMs?: { p50: number; p95: number; p99: number };
}

export interface ApprovalRecord {
  id: string;
  status: string;
  createdAt: string;
  expiresAt: string;
  resolvedAt?: string | null;
  resolvedBy?: string | null;
  resolutionNote?: string | null;
  sessionId: string;
  agentId: string;
  serverId: string;
  toolName: string;
  argsHash: string;
  argsRedacted: unknown;
  riskLevel: string;
  reason: string;
  guardrailFlags: Array<{ ruleId: string; severity: string; action: string; message: string }>;
}

export interface AuditEntry {
  id: string;
  seq: number;
  timestamp: string;
  sessionId: string;
  agentId: string;
  serverId: string;
  toolName: string;
  decision: string;
  riskLevel: string;
  reason: string;
  latencyMs: number;
  approvalId: string | null;
  redactions: { count: number; categories: Record<string, number> };
  prevHash: string;
  entryHash: string;
}

export interface AgentAllowedTool {
  name: string;
  serverId: string;
  toolName: string;
  action: 'allow' | 'require_approval' | 'deny';
}

export interface AgentView {
  agentId: string;
  displayName: string;
  description: string;
  status: 'active' | 'disabled';
  hasToken: boolean;
  tokenVersion: number;
  tokenRotatedAt: string | null;
  createdAt?: string;
  updatedAt?: string;
  source?: string;
  tenantId?: string;
  allowedTools?: AgentAllowedTool[];
  recentActivity?: {
    sessionCount: number;
    lastActivityAt: string | null;
  };
}

export interface PolicyRuleRecord {
  id: string;
  agentId: string | null;
  server: string;
  tool: string;
  action: 'allow' | 'require_approval' | 'deny';
  riskLevel: string;
  reason: string;
  priority: number;
  enabled: boolean;
  rateLimit?: { maxRequests: number; windowSeconds: number } | null;
  redactOutput?: boolean;
  scanOutputForInjection?: boolean;
  quarantineOnHighInjection?: boolean;
}

export interface PolicyTemplate {
  id: string;
  name: string;
  description: string;
  rules: Array<{
    server: string;
    tool: string;
    action: string;
    riskLevel: string;
    reason: string;
    priority?: number;
  }>;
}

export interface PolicySimulationResult {
  dryRun: boolean;
  executed: boolean;
  tenantId: string;
  request: { agentId: string; serverId: string; toolName: string };
  predictedDecision: string;
  policy: { action: string; riskLevel: string; reason: string; ruleId?: string | null };
  guardrails: {
    blockedByInputGuardrail: boolean;
    injectionFindings: Array<{ ruleId: string; severity: string; action: string; message: string }>;
    redactionSummary: { count: number; categories: Record<string, number> };
    argsRedacted: unknown;
  };
}

export interface SessionSummary {
  sessionId: string;
  agentId: string;
  recordedAt: string;
  lastActivityAt?: string;
  label?: string;
  eventCount: number;
}

export interface SessionEvent {
  timestamp?: string;
  serverId: string;
  toolName: string;
  decision?: string;
  expectedDecision?: string;
  riskLevel?: string;
  latencyMs?: number;
  approvalId?: string | null;
  argsRedacted?: unknown;
  redactions?: { count: number; categories: Record<string, number> };
  redactionCount?: number;
  quarantined?: boolean;
  metadata?: Record<string, unknown>;
}

export interface ReplayRegression {
  eventIndex: number;
  tool: string;
  expectedDecision: string;
  actualDecision: string;
  severity?: string;
  reason?: string;
}

export interface ReplayResult {
  sessionId: string;
  eventsReplayed: number;
  skippedApprovalRetries: number;
  passed: boolean;
  regressionCount: number;
  regressions: ReplayRegression[];
  avgLatencyMs: number;
}

export interface DiscoveredTool {
  name: string;
  serverId: string;
  toolName: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  source?: string;
}

export interface UpstreamServerRecord {
  tenantId: string;
  id: string;
  workspaceId: string | null;
  transport: 'stdio' | 'streamable_http';
  command: string | null;
  args: string[];
  url: string | null;
  status: string;
  createdAt: string;
  updatedAt: string;
}

export interface ToolPinRecord {
  tenantId?: string;
  serverId: string;
  toolName: string;
  status: string;
  schemaHash?: string;
  pendingSchemaHash?: string | null;
  pinnedHash?: string;
  currentHash?: string;
  description?: string;
  pendingDescription?: string | null;
  previousDescription?: string | null;
  approvedBy?: string | null;
  approvedAt?: string | null;
  detectedAt?: string | null;
}

export interface CheckpointRecord {
  id: string;
  tenantId?: string;
  seq?: number;
  headHash?: string;
  signerKeyId?: string;
  seqFrom?: number;
  seqTo?: number;
  entryCount?: number;
  merkleRoot?: string;
  lastHash?: string;
  keyId?: string;
  signature?: string;
  createdAt: string;
  verification?: { valid: boolean; reason?: string };
}

export interface WebhookEndpoint {
  id: string;
  name: string;
  url: string;
  events: string[];
  enabled: boolean;
  createdAt?: string;
}

export interface WebhookDelivery {
  id: string;
  endpointId?: string;
  endpoint_id?: string;
  event?: string;
  eventType?: string;
  event_type?: string;
  status: string;
  attempts: number;
  maxAttempts?: number;
  max_attempts?: number;
  lastStatusCode?: number | null;
  last_status_code?: number | null;
  lastError?: string | null;
  last_error?: string | null;
  nextAttemptAt?: string | null;
  nextRetryAt?: string | null;
  next_retry_at?: string | null;
  deliveredAt?: string | null;
  delivered_at?: string | null;
  createdAt?: string;
  created_at?: string;
}

export interface MemberRecord {
  userId: string;
  email: string;
  name: string;
  role: 'owner' | 'admin' | 'reviewer' | 'viewer';
  joinedAt?: string;
}

export interface UserSessionRecord {
  id: string;
  tenantId: string;
  createdAt: string;
  expiresAt: string;
  lastSeenAt?: string | null;
  revokedAt?: string | null;
}

export interface StreamEventPayload {
  id: string;
  type: string;
  tenantId: string;
  ts: string;
  decision?: string;
  riskLevel?: string;
  serverId?: string;
  toolName?: string;
  agentId?: string;
  sessionId?: string;
  auditId?: string;
  approvalId?: string;
  status?: string;
  latencyMs?: number;
  redactionCount?: number;
  quarantined?: boolean;
}
