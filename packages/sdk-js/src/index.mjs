/**
 * Zero-dependency ESM client SDK for NEXORA GUARD.
 */

export class NexoraError extends Error {
  /**
   * @param {string} message
   * @param {number} statusCode
   * @param {string} [decision]
   * @param {Record<string, unknown>} [body]
   */
  constructor(message, statusCode, decision, body = {}) {
    super(message);
    this.name = 'NexoraError';
    this.statusCode = statusCode;
    this.decision = decision;
    this.body = body;
  }
}

/**
 * Creates a NEXORA GUARD client bound to a gateway URL and agent API key (`ngk_live_*`).
 *
 * @param {{ baseUrl: string; apiKey: string; fetchFn?: typeof fetch; timeoutMs?: number }} config
 */
export function createClient({ baseUrl, apiKey, fetchFn = globalThis.fetch, timeoutMs = 15_000 }) {
  if (!baseUrl || typeof baseUrl !== 'string') throw new Error('baseUrl is required');
  if (!apiKey || typeof apiKey !== 'string') throw new Error('apiKey is required');
  const root = baseUrl.replace(/\/$/, '');

  const authHeaders = {
    Authorization: `Bearer ${apiKey}`,
    'Content-Type': 'application/json',
  };

  /**
   * Lists MCP tools visible to this agent key.
   */
  async function listTools() {
    const res = await fetchFn(`${root}/api/tools`, {
      method: 'GET',
      headers: { Authorization: `Bearer ${apiKey}` },
      signal: AbortSignal.timeout(timeoutMs),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new NexoraError(data?.error || `HTTP ${res.status}`, res.status, undefined, data);
    }
    return data;
  }

  /**
   * Invokes a tool through NEXORA GUARD (`POST /v1/tool-calls`).
   *
   * When the gateway returns HTTP `202` (`pending_approval`):
   * - Returns `{ status: 202, ok: false, decision: 'pending_approval', approvalId, ... }`
   * - If `waitForApproval: true` and `onApprovalPending` callback is supplied (or `pollApprovalFn`),
   *   polls until approved/rejected/timed out and automatically retries once with `approvalId`.
   *
   * @param {{ sessionId: string; serverId: string; toolName: string; args?: Record<string, unknown>; approvalId?: string; metadata?: Record<string, unknown>; waitForApproval?: boolean; pollIntervalMs?: number; maxWaitMs?: number; checkApprovalStatus?: (approvalId: string) => Promise<'pending' | 'approved' | 'rejected' | 'expired'> }} req
   */
  async function callTool(req) {
    const invoke = async (approvalId) => {
      const res = await fetchFn(`${root}/v1/tool-calls`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          sessionId: req.sessionId,
          serverId: req.serverId,
          toolName: req.toolName,
          args: req.args ?? {},
          ...(approvalId ? { approvalId } : {}),
          ...(req.metadata ? { metadata: req.metadata } : {}),
        }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      const data = await res.json();
      return { status: res.status, data };
    };

    const first = await invoke(req.approvalId);
    if (first.status === 202 && first.data?.approvalId && req.waitForApproval && req.checkApprovalStatus) {
      const intervalMs = req.pollIntervalMs ?? 2000;
      const deadline = Date.now() + (req.maxWaitMs ?? 60_000);
      while (Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, intervalMs));
        const st = await req.checkApprovalStatus(first.data.approvalId);
        if (st === 'approved') {
          const retry = await invoke(first.data.approvalId);
          return { status: retry.status, ...retry.data };
        }
        if (st === 'rejected' || st === 'expired') {
          return { status: 403, ok: false, decision: st, approvalId: first.data.approvalId };
        }
      }
      throw new NexoraError('Timed out waiting for human approval', 408, 'pending_approval', first.data);
    }

    return { status: first.status, ...first.data };
  }

  return { listTools, callTool };
}
