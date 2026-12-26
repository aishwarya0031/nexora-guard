import { useCallback, useEffect, useState } from 'react';
import SessionTracesTab, { DecisionBadge } from './SessionTracesTab';
import AgentsTab from './AgentsTab';

const GATEWAY_URL = import.meta.env.VITE_GATEWAY_URL || 'http://localhost:8080';

interface Approval {
  id: string;
  status: string;
  createdAt: string;
  agentId: string;
  serverId: string;
  toolName: string;
  riskLevel: string;
  reason: string;
  argsRedacted: unknown;
}

interface AuditEntry {
  id: string;
  seq: number;
  timestamp: string;
  agentId: string;
  serverId: string;
  toolName: string;
  decision: string;
  riskLevel: string;
  latencyMs: number;
  guardrailFlags: Array<{ ruleId: string; message: string }>;
  redactions: { count: number };
}

interface UpstreamStatus {
  id: string;
  transport: string;
  connected: boolean;
  toolCount: number;
  catalogVersion: number;
  lastRefreshedAt: string | null;
}

interface DiscoveredTool {
  name: string;
  serverId: string;
  toolName: string;
  description: string;
  schemaHash: string;
}

interface RefreshDiff {
  serverId: string;
  version: number;
  added: string[];
  removed: string[];
  changed: string[];
}

interface RefreshError {
  serverId: string;
  code: string;
  error: string;
}

interface Metrics {
  totalCalls: number;
  allowed: number;
  denied: number;
  pendingApproval: number;
  blockedGuardrail: number;
  totalRedactions: number;
  latencyMs: { p50: number; p95: number; p99: number };
}

export default function App() {
  const [tab, setTab] = useState<'approvals' | 'audit' | 'sessions' | 'agents' | 'tools'>('approvals');
  const [tokenInput, setTokenInput] = useState('');
  const [activeToken, setActiveToken] = useState('');
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [tools, setTools] = useState<DiscoveredTool[]>([]);
  const [upstreams, setUpstreams] = useState<UpstreamStatus[]>([]);
  const [refreshReport, setRefreshReport] = useState<{ diffs: RefreshDiff[]; errors: RefreshError[] } | null>(null);
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [error, setError] = useState('');
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [unauthorizedNonce, setUnauthorizedNonce] = useState(0);
  const [authRejected, setAuthRejected] = useState(false);

  const headers = activeToken ? { Authorization: `Bearer ${activeToken}` } : undefined;

  const clearProtectedState = useCallback(() => {
    setMetrics(null);
    setApprovals([]);
    setAudit([]);
    setTools([]);
    setUpstreams([]);
    setRefreshReport(null);
  }, []);

  const handleUnauthorized = useCallback(
    (message: string) => {
      clearProtectedState();
      setAuthRejected(true);
      setUnauthorizedNonce((n) => n + 1);
      setError(message);
    },
    [clearProtectedState]
  );

  const refresh = useCallback(async () => {
    if (!activeToken) {
      clearProtectedState();
      setAuthRejected(false);
      setError('Enter an admin Bearer token to load metrics, approvals, audit logs, and MCP tools.');
      return;
    }
    setError('');
    try {
      const [mRes, aRes, lRes, tRes] = await Promise.all([
        fetch(`${GATEWAY_URL}/api/metrics`, { headers }),
        fetch(`${GATEWAY_URL}/api/approvals`, { headers }),
        fetch(`${GATEWAY_URL}/api/audit?limit=50`, { headers }),
        fetch(`${GATEWAY_URL}/api/tools`, { headers }),
      ]);
      if (mRes.status === 401 || aRes.status === 401 || lRes.status === 401 || tRes.status === 401) {
        handleUnauthorized(
          'Unauthorized: provide a valid admin Bearer token (GATEWAY_ADMIN_TOKENS / GATEWAY_ADMIN_TOKEN).'
        );
        return;
      }
      setAuthRejected(false);
      if (mRes.ok) setMetrics(await mRes.json());
      if (aRes.ok) setApprovals((await aRes.json()).approvals || []);
      if (lRes.ok) setAudit((await lRes.json()).entries || []);
      if (tRes.ok) {
        const data = await tRes.json();
        setTools(data.tools || []);
        setUpstreams(data.upstreams || []);
      }
      if (!mRes.ok || !aRes.ok || !lRes.ok || !tRes.ok) {
        setError('Failed to fetch one or more protected gateway endpoints.');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reach gateway');
    }
  }, [activeToken, clearProtectedState, handleUnauthorized]);

  useEffect(() => {
    setAuthRejected(false);
  }, [activeToken]);

  useEffect(() => {
    refresh();
    if (!activeToken || authRejected) return;
    const id = window.setInterval(refresh, 4000);
    return () => window.clearInterval(id);
  }, [refresh, activeToken, authRejected]);

  async function resolveApproval(id: string, decision: 'approve' | 'reject') {
    if (!activeToken) {
      setError('Admin Bearer token is required to resolve approvals.');
      return;
    }
    const res = await fetch(`${GATEWAY_URL}/api/approvals/${encodeURIComponent(id)}/resolve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(headers || {}),
      },
      body: JSON.stringify({ decision }),
    });
    if (res.status === 401) {
      handleUnauthorized('Unauthorized: valid admin Bearer token required to resolve approvals.');
      return;
    }
    if (!res.ok) {
      setError(`Failed to ${decision} ${id} (HTTP ${res.status})`);
      return;
    }
    await refresh();
  }

  async function refreshToolCatalog() {
    if (!activeToken) {
      setError('Admin Bearer token is required to refresh the MCP tool catalog.');
      return;
    }
    setError('');
    try {
      const res = await fetch(`${GATEWAY_URL}/api/tools/refresh`, {
        method: 'POST',
        headers,
      });
      if (res.status === 401) {
        handleUnauthorized('Unauthorized: valid admin Bearer token required to refresh MCP tools.');
        return;
      }
      if (!res.ok) {
        setError(`Failed to refresh MCP tool catalog (HTTP ${res.status})`);
        return;
      }
      const data = await res.json();
      setTools(data.tools || []);
      setUpstreams(data.status || []);
      setRefreshReport({ diffs: data.diffs || [], errors: data.errors || [] });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to refresh MCP tool catalog');
    }
  }

  return (
    <div className="layout">
      <header className="header">
        <div>
          <div className="brand-row">
            <span className="brand-mark" aria-hidden="true" />
            <h1 className="brand-title">NEXORA GUARD</h1>
          </div>
          <div className="brand-subtitle">
            Tool permissions, human approval inbox, guardrails, session replay, and tamper-evident audit log
          </div>
        </div>
        <form
          className="header-controls"
          onSubmit={(e) => {
            e.preventDefault();
            const nextToken = tokenInput.trim();
            setAuthRejected(false);
            if (!nextToken) {
              setActiveToken('');
              clearProtectedState();
              setError('Enter an admin Bearer token to load metrics, approvals, audit logs, and MCP tools.');
              return;
            }
            setActiveToken(nextToken);
            setRefreshNonce((n) => n + 1);
            if (nextToken === activeToken) {
              refresh();
            }
          }}
        >
          <input
            className="input"
            type="password"
            autoComplete="off"
            spellCheck={false}
            placeholder="Admin Bearer token (required)"
            value={tokenInput}
            onChange={(e) => {
              const val = e.target.value;
              setTokenInput(val);
              if (!val.trim() && activeToken) {
                setActiveToken('');
                setAuthRejected(false);
                clearProtectedState();
              }
            }}
            style={{ minWidth: 240 }}
          />
          <button type="submit" className="btn btn-secondary">
            {activeToken ? 'Refresh' : 'Connect'}
          </button>
          {(activeToken || tokenInput) && (
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => {
                setTokenInput('');
                setActiveToken('');
                setAuthRejected(false);
                clearProtectedState();
              }}
            >
              Clear
            </button>
          )}
        </form>
      </header>

      {error && <div className="card card-error">{error}</div>}

      {metrics && (
        <section className="metrics-grid">
          <div className="card">
            <div className="metric-value">{metrics.totalCalls}</div>
            <div className="metric-label">Total Calls</div>
          </div>
          <div className="card">
            <div className="metric-value">{metrics.pendingApproval}</div>
            <div className="metric-label">Queued Approvals</div>
          </div>
          <div className="card">
            <div className="metric-value">{metrics.denied}</div>
            <div className="metric-label">Policy Denied</div>
          </div>
          <div className="card">
            <div className="metric-value">{metrics.blockedGuardrail}</div>
            <div className="metric-label">Guardrail Blocked</div>
          </div>
          <div className="card">
            <div className="metric-value">{metrics.totalRedactions}</div>
            <div className="metric-label">PII / Secrets Redacted</div>
          </div>
          <div className="card">
            <div className="metric-value">{metrics.latencyMs.p95} ms</div>
            <div className="metric-label">Gateway Latency (p95)</div>
          </div>
        </section>
      )}

      <div className="tabs">
        <button
          className={`btn ${tab === 'approvals' ? 'btn-tab-active' : 'btn-secondary'}`}
          onClick={() => setTab('approvals')}
        >
          Approval Inbox ({approvals.filter((a) => a.status === 'pending').length} pending)
        </button>
        <button
          className={`btn ${tab === 'audit' ? 'btn-tab-active' : 'btn-secondary'}`}
          onClick={() => setTab('audit')}
        >
          Audit Log ({audit.length})
        </button>
        <button
          className={`btn ${tab === 'sessions' ? 'btn-tab-active' : 'btn-secondary'}`}
          onClick={() => setTab('sessions')}
        >
          Session Traces
        </button>
        <button
          className={`btn ${tab === 'agents' ? 'btn-tab-active' : 'btn-secondary'}`}
          onClick={() => setTab('agents')}
        >
          Agents
        </button>
        <button
          className={`btn ${tab === 'tools' ? 'btn-tab-active' : 'btn-secondary'}`}
          onClick={() => setTab('tools')}
        >
          MCP Tools ({tools.length})
        </button>
      </div>

      {tab === 'approvals' ? (
        <section>
          {approvals.length === 0 ? (
            <div className="card" style={{ color: '#94a3b8' }}>
              No approval requests yet. Mutating tool calls (writes/deletes) will pause here.
            </div>
          ) : (
            approvals.map((item) => (
              <div className="card" key={item.id}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
                  <div>
                    <strong>{item.serverId}:{item.toolName}</strong>{' '}
                    <span className={`badge badge-${item.riskLevel}`}>{item.riskLevel}</span>{' '}
                    <span style={{ color: '#94a3b8', fontSize: '0.8rem' }}>({item.status})</span>
                  </div>
                  <div style={{ fontSize: '0.8rem', color: '#94a3b8' }}>
                    agent: {item.agentId} · {new Date(item.createdAt).toLocaleString()}
                  </div>
                </div>
                <p style={{ margin: '8px 0 4px', fontSize: '0.9rem' }}>{item.reason}</p>
                <pre>{JSON.stringify(item.argsRedacted, null, 2)}</pre>
                {item.status === 'pending' && (
                  <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
                    <button className="btn btn-approve" onClick={() => resolveApproval(item.id, 'approve')}>
                      Approve Once
                    </button>
                    <button className="btn btn-reject" onClick={() => resolveApproval(item.id, 'reject')}>
                      Reject
                    </button>
                  </div>
                )}
              </div>
            ))
          )}
        </section>
      ) : tab === 'audit' ? (
        <section className="card" style={{ overflowX: 'auto' }}>
          <table>
            <thead>
              <tr>
                <th>Seq</th>
                <th>Time</th>
                <th>Agent</th>
                <th>Tool</th>
                <th>Decision</th>
                <th>Guardrails</th>
                <th>Latency</th>
              </tr>
            </thead>
            <tbody>
              {audit.map((entry) => (
                <tr key={entry.id}>
                  <td>#{entry.seq}</td>
                  <td>{new Date(entry.timestamp).toLocaleTimeString()}</td>
                  <td>{entry.agentId}</td>
                  <td>{entry.serverId}:{entry.toolName}</td>
                  <td>
                    <DecisionBadge decision={entry.decision} />
                  </td>
                  <td>
                    {entry.guardrailFlags.length > 0
                      ? entry.guardrailFlags.map((f) => f.ruleId).join(', ')
                      : entry.redactions.count > 0
                        ? `${entry.redactions.count} redacted`
                        : '—'}
                  </td>
                  <td>{entry.latencyMs} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ) : tab === 'sessions' ? (
        <SessionTracesTab
          gatewayUrl={GATEWAY_URL}
          token={activeToken}
          refreshNonce={refreshNonce}
          unauthorizedNonce={unauthorizedNonce}
          authRejected={authRejected}
          onUnauthorized={handleUnauthorized}
        />
      ) : tab === 'agents' ? (
        <AgentsTab
          gatewayUrl={GATEWAY_URL}
          token={activeToken}
          refreshNonce={refreshNonce}
          unauthorizedNonce={unauthorizedNonce}
          authRejected={authRejected}
          onUnauthorized={handleUnauthorized}
        />
      ) : (
        <section>
          <div className="card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
            <div>
              <strong>Connected Upstreams ({upstreams.length})</strong>
              <div style={{ fontSize: '0.85rem', color: '#94a3b8' }}>
                {upstreams.length === 0
                  ? 'No live MCP upstreams connected (gateway may be running in mock mode).'
                  : upstreams
                      .map(
                        (u) =>
                          `${u.id} (${u.transport}, ${u.connected ? 'connected' : 'disconnected'}, v${u.catalogVersion}, ${u.toolCount} tools)`
                      )
                      .join(' · ')}
              </div>
            </div>
            <button className="btn btn-secondary" onClick={refreshToolCatalog}>
              Refresh Catalog
            </button>
          </div>

          {refreshReport && (refreshReport.errors.length > 0 || refreshReport.diffs.some((d) => d.added.length || d.removed.length || d.changed.length)) && (
            <div className="card">
              <strong>Last Refresh Summary</strong>
              <pre>{JSON.stringify(refreshReport, null, 2)}</pre>
            </div>
          )}

          <div className="card" style={{ overflowX: 'auto' }}>
            {tools.length === 0 ? (
              <div style={{ color: '#94a3b8' }}>No discovered MCP tools.</div>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>Tool</th>
                    <th>Description</th>
                    <th>Schema Hash</th>
                  </tr>
                </thead>
                <tbody>
                  {tools.map((tool) => (
                    <tr key={tool.name}>
                      <td><strong>{tool.name}</strong></td>
                      <td>{tool.description || '—'}</td>
                      <td><code>{tool.schemaHash.slice(0, 12)}</code></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
