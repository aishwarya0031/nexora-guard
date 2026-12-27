export class NexoraError extends Error {
  statusCode: number;
  decision?: string;
  body: Record<string, unknown>;
  constructor(message: string, statusCode: number, decision?: string, body?: Record<string, unknown>);
}

export interface ToolCallInput {
  sessionId: string;
  serverId: string;
  toolName: string;
  args?: Record<string, unknown>;
  approvalId?: string;
  metadata?: Record<string, unknown>;
  waitForApproval?: boolean;
  pollIntervalMs?: number;
  maxWaitMs?: number;
  checkApprovalStatus?: (approvalId: string) => Promise<'pending' | 'approved' | 'rejected' | 'expired'>;
}

export interface ToolCallResult {
  status: number;
  ok: boolean;
  decision: string;
  auditId?: string;
  approvalId?: string;
  riskLevel?: string;
  reason?: string;
  output?: unknown;
  quarantined?: boolean;
  latencyMs?: number;
}

export interface NexoraClient {
  listTools(): Promise<{ mode: string; tools: Array<{ name: string; serverId: string; toolName: string; description: string }> }>;
  callTool(req: ToolCallInput): Promise<ToolCallResult>;
}

export function createClient(config: {
  baseUrl: string;
  apiKey: string;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}): NexoraClient;
