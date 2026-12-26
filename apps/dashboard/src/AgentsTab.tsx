import { FormEvent, useCallback, useEffect, useRef, useState } from 'react';

interface AllowedToolSummary {
  name: string;
  serverId: string;
  toolName: string;
  action: string;
}

interface AgentView {
  agentId: string;
  displayName: string;
  description: string;
  status: 'active' | 'disabled';
  hasToken: boolean;
  tokenVersion: number;
  tokenRotatedAt: string | null;
  createdAt: string;
  updatedAt: string;
  source: 'registry' | 'env';
  allowedTools: AllowedToolSummary[];
  recentActivity: {
    sessionCount: number;
    lastActivityAt: string | null;
  };
}

interface StaticRule {
  server: string;
  tool: string;
  agents?: string[];
  action: string;
  riskLevel: string;
  reason?: string;
  rateLimit?: { maxRequests: number; windowSeconds: number };
}

interface DynamicRule {
  id: string;
  agentId: string | null;
  server: string;
  tool: string;
  action: 'allow' | 'require_approval' | 'deny';
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  reason: string;
  rateLimit: { maxRequests: number; windowSeconds: number } | null;
  enabled: boolean;
  priority: number;
  createdBy: string;
  updatedBy: string;
  createdAt: string;
  updatedAt: string;
}

interface OneTimeToken {
  agentId: string;
  token: string;
  warning: string;
  kind: 'created' | 'rotated';
}

interface AgentsTabProps {
  gatewayUrl: string;
  token: string;
  refreshNonce: number;
  unauthorizedNonce: number;
  authRejected: boolean;
  onUnauthorized: (message: string) => void;
}

function ActionBadge({ action }: { action: string }) {
  if (action === 'deny') return <span className="badge badge-critical">deny</span>;
  if (action === 'require_approval') return <span className="badge badge-medium">require_approval</span>;
  if (action === 'allow') return <span className="badge badge-low">allow</span>;
  return <span className="badge badge-neutral">{action}</span>;
}

function formatDate(val?: string | null) {
  if (!val) return '—';
  const ms = Date.parse(val);
  if (!Number.isFinite(ms)) return '—';
  return new Date(ms).toLocaleString();
}

export default function AgentsTab({
  gatewayUrl,
  token,
  refreshNonce,
  unauthorizedNonce,
  authRejected,
  onUnauthorized,
}: AgentsTabProps) {
  const [agents, setAgents] = useState<AgentView[]>([]);
  const [staticRules, setStaticRules] = useState<StaticRule[]>([]);
  const [rules, setRules] = useState<DynamicRule[]>([]);
  const [defaultAction, setDefaultAction] = useState('deny');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [busyKey, setBusyKey] = useState<string | null>(null);

  // One-time revealed credential (held strictly in memory; cleared on dismiss/unmount/401)
  const [oneTimeToken, setOneTimeToken] = useState<OneTimeToken | null>(null);
  const [copied, setCopied] = useState(false);

  // Register Agent form
  const [newAgentId, setNewAgentId] = useState('');
  const [newDisplayName, setNewDisplayName] = useState('');
  const [newDescription, setNewDescription] = useState('');

  // Policy filter & New Policy Rule form
  const [policyAgentFilter, setPolicyAgentFilter] = useState('');
  const [ruleAgentId, setRuleAgentId] = useState('');
  const [ruleServer, setRuleServer] = useState('');
  const [ruleTool, setRuleTool] = useState('');
  const [ruleAction, setRuleAction] = useState<'allow' | 'require_approval' | 'deny'>('allow');
  const [ruleRisk, setRuleRisk] = useState<'low' | 'medium' | 'high' | 'critical'>('low');
  const [ruleRateMax, setRuleRateMax] = useState('');
  const [ruleRateWin, setRuleRateWin] = useState('');
  const [ruleReason, setRuleReason] = useState('');

  // Read-only Policy Tester state
  const [testAgentId, setTestAgentId] = useState('');
  const [testServerId, setTestServerId] = useState('notes');
  const [testToolName, setTestToolName] = useState('search');
  const [testResult, setTestResult] = useState<{
    action: string;
    riskLevel: string;
    matchedRule: string;
    reason: string;
    rateLimit: { maxRequests: number; windowSeconds: number };
    redactOutput: boolean;
    scanOutputForInjection: boolean;
    quarantineOnHighInjection: boolean;
  } | null>(null);

  const reqIdRef = useRef(0);

  const clearLocalState = useCallback(() => {
    reqIdRef.current += 1;
    setAgents([]);
    setStaticRules([]);
    setRules([]);
    setOneTimeToken(null);
    setCopied(false);
    setError('');
    setLoading(false);
    setBusyKey(null);
  }, []);

  useEffect(() => {
    clearLocalState();
  }, [token, unauthorizedNonce, clearLocalState]);

  useEffect(() => {
    return () => {
      // Wipe any displayed plaintext token on unmount
      setOneTimeToken(null);
    };
  }, []);

  const fetchAll = useCallback(async () => {
    if (!token || authRejected) return;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setError('');
    try {
      const headers = { Authorization: `Bearer ${token}` };
      const [aRes, pRes] = await Promise.all([
        fetch(`${gatewayUrl}/api/agents`, { headers }),
        fetch(`${gatewayUrl}/api/policies?includeDisabled=true`, { headers }),
      ]);
      if (reqId !== reqIdRef.current) return;
      if (aRes.status === 401 || pRes.status === 401) {
        clearLocalState();
        onUnauthorized('Unauthorized: valid admin Bearer token required to manage agents and policies.');
        return;
      }
      if (!aRes.ok || !pRes.ok) {
        setError(`Failed to load agents or policies (HTTP ${aRes.status}/${pRes.status}).`);
        return;
      }
      const aData = await aRes.json();
      const pData = await pRes.json();
      if (reqId !== reqIdRef.current) return;
      setAgents(Array.isArray(aData.agents) ? aData.agents : []);
      setStaticRules(Array.isArray(pData.staticRules) ? pData.staticRules : []);
      setRules(Array.isArray(pData.rules) ? pData.rules : []);
      setDefaultAction(typeof pData.defaultAction === 'string' ? pData.defaultAction : 'deny');
    } catch (err) {
      if (reqId !== reqIdRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to load agents and policies.');
    } finally {
      if (reqId === reqIdRef.current) setLoading(false);
    }
  }, [gatewayUrl, token, authRejected, clearLocalState, onUnauthorized]);

  useEffect(() => {
    fetchAll();
  }, [fetchAll, refreshNonce]);

  async function apiPost(path: string, body: unknown, busy: string) {
    setBusyKey(busy);
    setError('');
    try {
      const res = await fetch(`${gatewayUrl}${path}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(body),
      });
      if (res.status === 401) {
        clearLocalState();
        onUnauthorized('Unauthorized: valid admin Bearer token required.');
        return null;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || `Request failed (HTTP ${res.status})`);
        return null;
      }
      return data;
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Request failed');
      return null;
    } finally {
      setBusyKey(null);
    }
  }

  async function handleCreateAgent(e: FormEvent) {
    e.preventDefault();
    const data = await apiPost(
      '/api/agents',
      {
        agentId: newAgentId.trim(),
        displayName: newDisplayName.trim(),
        description: newDescription.trim(),
      },
      'create-agent'
    );
    if (!data) return;
    setNewAgentId('');
    setNewDisplayName('');
    setNewDescription('');
    setCopied(false);
    if (data.token && data.agent?.agentId) {
      setOneTimeToken({
        agentId: data.agent.agentId,
        token: data.token,
        warning: data.warning || 'Copy this token now. It cannot be retrieved again.',
        kind: 'created',
      });
    }
    await fetchAll();
  }

  async function handleToggleStatus(agent: AgentView) {
    const next = agent.status === 'active' ? 'disabled' : 'active';
    const data = await apiPost(
      `/api/agents/${encodeURIComponent(agent.agentId)}/status`,
      { status: next },
      `status:${agent.agentId}`
    );
    if (data) await fetchAll();
  }

  async function handleRotateToken(agent: AgentView) {
    const data = await apiPost(
      `/api/agents/${encodeURIComponent(agent.agentId)}/rotate-token`,
      {},
      `rotate:${agent.agentId}`
    );
    if (!data) return;
    setCopied(false);
    if (data.token) {
      setOneTimeToken({
        agentId: agent.agentId,
        token: data.token,
        warning: data.warning || 'Copy this rotated token now. Previous token is revoked.',
        kind: 'rotated',
      });
    }
    await fetchAll();
  }

  async function handleRevokeToken(agent: AgentView) {
    const data = await apiPost(
      `/api/agents/${encodeURIComponent(agent.agentId)}/revoke-token`,
      {},
      `revoke:${agent.agentId}`
    );
    if (data) {
      if (oneTimeToken?.agentId === agent.agentId) setOneTimeToken(null);
      await fetchAll();
    }
  }

  async function handleCreateRule(e: FormEvent) {
    e.preventDefault();
    const rateLimit =
      ruleRateMax.trim() && ruleRateWin.trim()
        ? { maxRequests: Number(ruleRateMax), windowSeconds: Number(ruleRateWin) }
        : undefined;
    const data = await apiPost(
      '/api/policies/rules',
      {
        agentId: ruleAgentId.trim() || null,
        server: ruleServer.trim(),
        tool: ruleTool.trim(),
        action: ruleAction,
        riskLevel: ruleRisk,
        reason: ruleReason.trim(),
        ...(rateLimit ? { rateLimit } : {}),
      },
      'create-rule'
    );
    if (!data) return;
    setRuleServer('');
    setRuleTool('');
    setRuleReason('');
    setRuleRateMax('');
    setRuleRateWin('');
    await fetchAll();
  }

  async function handleToggleRule(rule: DynamicRule) {
    const data = await apiPost(
      `/api/policies/rules/${encodeURIComponent(rule.id)}/update`,
      { enabled: !rule.enabled },
      `rule:${rule.id}`
    );
    if (data) await fetchAll();
  }

  async function handleRevokeRule(rule: DynamicRule) {
    const data = await apiPost(
      `/api/policies/rules/${encodeURIComponent(rule.id)}/revoke`,
      {},
      `revoke-rule:${rule.id}`
    );
    if (data) await fetchAll();
  }

  async function handleTestPolicy(e: FormEvent) {
    e.preventDefault();
    const data = await apiPost(
      '/api/policies/evaluate',
      {
        agentId: testAgentId.trim(),
        serverId: testServerId.trim(),
        toolName: testToolName.trim(),
      },
      'test-policy'
    );
    if (data?.evaluation) {
      setTestResult(data.evaluation);
    }
  }

  async function copyOneTimeToken() {
    if (!oneTimeToken) return;
    try {
      await navigator.clipboard.writeText(oneTimeToken.token);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  if (!token) {
    return (
      <section className="card muted">
        Enter an admin Bearer token above to manage registered agents, credentials, and policies.
      </section>
    );
  }

  if (authRejected) {
    return (
      <section className="card muted">
        Authentication failed. Update the admin Bearer token above and click Refresh to manage agents.
      </section>
    );
  }

  const filteredRules = policyAgentFilter
    ? rules.filter((r) => r.agentId === policyAgentFilter || r.agentId === null)
    : rules;

  return (
    <section>
      {oneTimeToken && (
        <div
          className="card"
          style={{
            borderColor: 'rgba(124, 92, 255, 0.7)',
            background: 'rgba(124, 92, 255, 0.1)',
          }}
        >
          <div className="detail-header" style={{ marginBottom: 8 }}>
            <div>
              <strong>
                {oneTimeToken.kind === 'created' ? 'New Agent Credential' : 'Rotated Agent Credential'}:{' '}
                <code>{oneTimeToken.agentId}</code>
              </strong>
              <div style={{ fontSize: '0.82rem', color: '#fef08a', marginTop: 2 }}>
                {oneTimeToken.warning}
              </div>
            </div>
            <div style={{ display: 'flex', gap: 6 }}>
              <button type="button" className="btn btn-compact btn-accent" onClick={copyOneTimeToken}>
                {copied ? 'Copied' : 'Copy'}
              </button>
              <button
                type="button"
                className="btn btn-compact btn-secondary"
                onClick={() => {
                  setOneTimeToken(null);
                  setCopied(false);
                }}
              >
                Dismiss
              </button>
            </div>
          </div>
          <pre className="mono" style={{ userSelect: 'all', marginBottom: 0 }}>
            {oneTimeToken.token}
          </pre>
        </div>
      )}

      {error && <div className="card card-error">{error}</div>}

      {/* Register new agent */}
      <div className="card">
        <div style={{ marginBottom: 10 }}>
          <strong>Register New Agent</strong>{' '}
          <span className="muted" style={{ fontSize: '0.8rem' }}>
            Generates a 256-bit credential; stores SHA-256 hash only.
          </span>
        </div>
        <form className="filter-bar" onSubmit={handleCreateAgent}>
          <input
            className="input"
            type="text"
            placeholder="Agent ID (e.g. sales-agent)"
            value={newAgentId}
            onChange={(e) => setNewAgentId(e.target.value)}
            required
            style={{ minWidth: 180, flex: '1 1 180px' }}
          />
          <input
            className="input"
            type="text"
            placeholder="Display name"
            value={newDisplayName}
            onChange={(e) => setNewDisplayName(e.target.value)}
            required
            style={{ minWidth: 180, flex: '1 1 180px' }}
          />
          <input
            className="input"
            type="text"
            placeholder="Description (optional)"
            value={newDescription}
            onChange={(e) => setNewDescription(e.target.value)}
            style={{ minWidth: 220, flex: '2 1 220px' }}
          />
          <button
            type="submit"
            className="btn btn-accent"
            disabled={busyKey === 'create-agent'}
          >
            {busyKey === 'create-agent' ? 'Registering…' : 'Register Agent'}
          </button>
        </form>
      </div>

      {/* Agent registry table */}
      <div className="card">
        <div className="detail-header" style={{ marginBottom: 8 }}>
          <div>
            <strong>Agents</strong>{' '}
            <span className="muted" style={{ fontSize: '0.82rem' }}>
              ({agents.length})
            </span>
          </div>
          {loading && (
            <span className="muted" style={{ fontSize: '0.78rem' }}>
              Loading…
            </span>
          )}
        </div>

        {!loading && agents.length === 0 ? (
          <div className="muted" style={{ fontSize: '0.86rem' }}>
            No agents registered yet.
          </div>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Agent ID</th>
                  <th>Name / Source</th>
                  <th>Status</th>
                  <th>Credential</th>
                  <th>Allowed Tools</th>
                  <th>Created</th>
                  <th>Recent Activity</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {agents.map((a) => (
                  <tr key={a.agentId}>
                    <td className="mono">
                      <strong>{a.agentId}</strong>
                    </td>
                    <td>
                      <div>{a.displayName}</div>
                      {a.description && (
                        <div className="muted" style={{ fontSize: '0.74rem' }}>
                          {a.description}
                        </div>
                      )}
                      <span className="badge badge-neutral" style={{ marginTop: 3 }}>
                        {a.source}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`badge ${a.status === 'active' ? 'badge-low' : 'badge-critical'}`}
                      >
                        {a.status}
                      </span>
                    </td>
                    <td className="mono">
                      {a.hasToken ? (
                        <span>v{a.tokenVersion}</span>
                      ) : (
                        <span className="badge badge-rejected">revoked</span>
                      )}
                    </td>
                    <td style={{ fontSize: '0.76rem' }}>
                      {a.allowedTools.length === 0 ? (
                        <span className="muted">none (default-deny)</span>
                      ) : (
                        <div className="mono">
                          {a.allowedTools
                            .slice(0, 4)
                            .map((t) => `${t.name} (${t.action === 'require_approval' ? 'approval' : t.action})`)
                            .join(', ')}
                          {a.allowedTools.length > 4 ? ` +${a.allowedTools.length - 4}` : ''}
                        </div>
                      )}
                    </td>
                    <td className="mono muted">{formatDate(a.createdAt)}</td>
                    <td className="mono muted">
                      {a.recentActivity.sessionCount} sess
                      {a.recentActivity.lastActivityAt
                        ? ` · ${formatDate(a.recentActivity.lastActivityAt)}`
                        : ''}
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          className="btn btn-compact btn-secondary"
                          onClick={() => {
                            setPolicyAgentFilter(
                              policyAgentFilter === a.agentId ? '' : a.agentId
                            );
                            setRuleAgentId(a.agentId);
                          }}
                        >
                          Policies
                        </button>
                        {a.source === 'registry' && (
                          <>
                            <button
                              type="button"
                              className="btn btn-compact btn-secondary"
                              disabled={busyKey === `status:${a.agentId}`}
                              onClick={() => handleToggleStatus(a)}
                            >
                              {a.status === 'active' ? 'Disable' : 'Enable'}
                            </button>
                            <button
                              type="button"
                              className="btn btn-compact btn-tab-active"
                              disabled={busyKey === `rotate:${a.agentId}`}
                              onClick={() => handleRotateToken(a)}
                            >
                              Rotate Token
                            </button>
                            <button
                              type="button"
                              className="btn btn-compact btn-reject"
                              disabled={!a.hasToken || busyKey === `revoke:${a.agentId}`}
                              onClick={() => handleRevokeToken(a)}
                            >
                              Revoke
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Policy Administration */}
      <div className="card">
        <div className="detail-header">
          <div>
            <strong>Policy Administration</strong>{' '}
            <span className="badge badge-neutral">default: {defaultAction}</span>
            <div className="muted" style={{ fontSize: '0.78rem', marginTop: 3 }}>
              Global <code>deny</code> and <code>require_approval</code> rules always take precedence; agent-specific rules cannot weaken them or disable guardrails.
            </div>
          </div>
          {policyAgentFilter && (
            <button
              type="button"
              className="btn btn-compact btn-secondary"
              onClick={() => setPolicyAgentFilter('')}
            >
              Showing: {policyAgentFilter} ×
            </button>
          )}
        </div>

        <form className="filter-bar" onSubmit={handleCreateRule} style={{ marginBottom: 14 }}>
          <input
            className="input"
            type="text"
            placeholder="Agent ID (blank = global)"
            value={ruleAgentId}
            onChange={(e) => setRuleAgentId(e.target.value)}
            style={{ minWidth: 160, flex: '1 1 160px' }}
          />
          <input
            className="input"
            type="text"
            placeholder="Server (e.g. notes)"
            value={ruleServer}
            onChange={(e) => setRuleServer(e.target.value)}
            required
            style={{ width: 130 }}
          />
          <input
            className="input"
            type="text"
            placeholder="Tool (e.g. search or read_*)"
            value={ruleTool}
            onChange={(e) => setRuleTool(e.target.value)}
            required
            style={{ minWidth: 150, flex: '1 1 150px' }}
          />
          <select
            className="input"
            value={ruleAction}
            onChange={(e) => setRuleAction(e.target.value as 'allow' | 'require_approval' | 'deny')}
          >
            <option value="allow">allow</option>
            <option value="require_approval">require_approval</option>
            <option value="deny">deny</option>
          </select>
          <select
            className="input"
            value={ruleRisk}
            onChange={(e) =>
              setRuleRisk(e.target.value as 'low' | 'medium' | 'high' | 'critical')
            }
          >
            <option value="low">low</option>
            <option value="medium">medium</option>
            <option value="high">high</option>
            <option value="critical">critical</option>
          </select>
          <input
            className="input"
            type="number"
            min={1}
            placeholder="Max req"
            value={ruleRateMax}
            onChange={(e) => setRuleRateMax(e.target.value)}
            style={{ width: 92 }}
          />
          <input
            className="input"
            type="number"
            min={1}
            placeholder="Window s"
            value={ruleRateWin}
            onChange={(e) => setRuleRateWin(e.target.value)}
            style={{ width: 92 }}
          />
          <input
            className="input"
            type="text"
            placeholder="Reason (optional)"
            value={ruleReason}
            onChange={(e) => setRuleReason(e.target.value)}
            style={{ minWidth: 160, flex: '1 1 160px' }}
          />
          <button type="submit" className="btn btn-accent" disabled={busyKey === 'create-rule'}>
            {busyKey === 'create-rule' ? 'Saving…' : 'Add Rule'}
          </button>
        </form>

        <div className="muted" style={{ fontSize: '0.76rem', fontWeight: 600, marginBottom: 6 }}>
          DYNAMIC RULES ({filteredRules.length})
        </div>
        {filteredRules.length === 0 ? (
          <div className="muted" style={{ fontSize: '0.84rem', marginBottom: 14 }}>
            No dynamic policy rules configured yet.
          </div>
        ) : (
          <div className="table-scroll" style={{ marginBottom: 14 }}>
            <table>
              <thead>
                <tr>
                  <th>Scope</th>
                  <th>Pattern</th>
                  <th>Action</th>
                  <th>Risk</th>
                  <th>Rate Limit</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredRules.map((r) => (
                  <tr key={r.id}>
                    <td className="mono">{r.agentId || 'global'}</td>
                    <td className="mono">
                      <strong>
                        {r.server}:{r.tool}
                      </strong>
                      {r.reason && (
                        <div className="muted" style={{ fontSize: '0.72rem' }}>
                          {r.reason}
                        </div>
                      )}
                    </td>
                    <td>
                      <ActionBadge action={r.action} />
                    </td>
                    <td className="mono">{r.riskLevel}</td>
                    <td className="mono muted">
                      {r.rateLimit ? `${r.rateLimit.maxRequests}/${r.rateLimit.windowSeconds}s` : 'default'}
                    </td>
                    <td>
                      <span className={`badge ${r.enabled ? 'badge-low' : 'badge-neutral'}`}>
                        {r.enabled ? 'active' : 'revoked'}
                      </span>
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: 5 }}>
                        <button
                          type="button"
                          className="btn btn-compact btn-secondary"
                          disabled={busyKey === `rule:${r.id}`}
                          onClick={() => handleToggleRule(r)}
                        >
                          {r.enabled ? 'Disable' : 'Enable'}
                        </button>
                        {r.enabled && (
                          <button
                            type="button"
                            className="btn btn-compact btn-reject"
                            disabled={busyKey === `revoke-rule:${r.id}`}
                            onClick={() => handleRevokeRule(r)}
                          >
                            Revoke
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="muted" style={{ fontSize: '0.76rem', fontWeight: 600, marginBottom: 6 }}>
          TEST POLICY DECISION (DRY-RUN, NO TOOL EXECUTED)
        </div>
        <form className="filter-bar" onSubmit={handleTestPolicy} style={{ marginBottom: testResult ? 10 : 14 }}>
          <input
            className="input"
            type="text"
            placeholder="Agent ID (optional)"
            value={testAgentId}
            onChange={(e) => setTestAgentId(e.target.value)}
            style={{ minWidth: 160 }}
          />
          <input
            className="input"
            type="text"
            placeholder="Server ID"
            value={testServerId}
            onChange={(e) => setTestServerId(e.target.value)}
            required
            style={{ width: 130 }}
          />
          <input
            className="input"
            type="text"
            placeholder="Tool name"
            value={testToolName}
            onChange={(e) => setTestToolName(e.target.value)}
            required
            style={{ minWidth: 160 }}
          />
          <button type="submit" className="btn btn-secondary" disabled={busyKey === 'test-policy'}>
            {busyKey === 'test-policy' ? 'Evaluating…' : 'Evaluate'}
          </button>
        </form>
        {testResult && (
          <div className="replay-summary" style={{ marginBottom: 14 }}>
            <ActionBadge action={testResult.action} />{' '}
            <span className="mono" style={{ fontSize: '0.78rem' }}>
              risk={testResult.riskLevel} · rule={testResult.matchedRule} · rl={testResult.rateLimit.maxRequests}/{testResult.rateLimit.windowSeconds}s · redact={String(testResult.redactOutput)} · scan={String(testResult.scanOutputForInjection)} · quarantine={String(testResult.quarantineOnHighInjection)}
            </span>
            <div className="muted" style={{ fontSize: '0.78rem', marginTop: 4 }}>{testResult.reason}</div>
          </div>
        )}

        <div className="muted" style={{ fontSize: '0.76rem', fontWeight: 600, marginBottom: 6 }}>
          BASE GLOBAL POLICY FLOOR ({staticRules.length} read-only rules)
        </div>
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Pattern</th>
                <th>Action</th>
                <th>Risk</th>
                <th>Reason</th>
              </tr>
            </thead>
            <tbody>
              {staticRules.map((sr, i) => (
                <tr key={`${sr.server}:${sr.tool}:${i}`}>
                  <td className="mono">
                    {sr.server}:{sr.tool}
                  </td>
                  <td>
                    <ActionBadge action={sr.action} />
                  </td>
                  <td className="mono">{sr.riskLevel}</td>
                  <td className="muted" style={{ fontSize: '0.78rem' }}>
                    {sr.reason || '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
