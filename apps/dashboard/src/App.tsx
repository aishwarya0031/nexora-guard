import { useCallback, useEffect, useState } from 'react';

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
  const [tab, setTab] = useState<'approvals' | 'audit'>('approvals');
  const [token, setToken] = useState('');
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [error, setError] = useState('');

  const headers = token ? { Authorization: `Bearer ${token}` } : undefined;

  const refresh = useCallback(async () => {
    setError('');
    try {
      const [mRes, aRes, lRes] = await Promise.all([
        fetch(`${GATEWAY_URL}/api/metrics`),
        fetch(`${GATEWAY_URL}/api/approvals`, { headers }),
        fetch(`${GATEWAY_URL}/api/audit?limit=50`, { headers }),
      ]);
      if (mRes.ok) setMetrics(await mRes.json());
      if (aRes.ok) setApprovals((await aRes.json()).approvals || []);
      if (lRes.ok) setAudit((await lRes.json()).entries || []);
      if (!aRes.ok || !lRes.ok) {
        setError('Protected endpoints require a valid admin Bearer token (GATEWAY_ADMIN_TOKENS / GATEWAY_ADMIN_TOKEN).');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reach gateway');
    }
  }, [token]);

  useEffect(() => {
    refresh();
    const id = window.setInterval(refresh, 4000);
    return () => window.clearInterval(id);
  }, [refresh]);

  async function resolveApproval(id: string, decision: 'approve' | 'reject') {
    const res = await fetch(`${GATEWAY_URL}/api/approvals/${id}/resolve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(headers || {}),
      },
      body: JSON.stringify({ decision }),
    });
    if (!res.ok) {
      setError(`Failed to ${decision} ${id}`);
      return;
    }
    await refresh();
  }

  return (
    <div className="layout">
      <header className="header">
        <div>
          <h1 style={{ margin: 0 }}>NEXORA GUARD</h1>
          <div style={{ color: '#94a3b8', fontSize: '0.9rem' }}>
            Tool permissions, human approval inbox, guardrails, and tamper-evident audit log
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <input
            type="password"
            placeholder="Admin Bearer token (required)"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            style={{ padding: '6px 10px', borderRadius: 6, border: '1px solid #475569', background: '#1e293b', color: '#e2e8f0' }}
          />
          <button className="btn btn-secondary" onClick={refresh}>Refresh</button>
        </div>
      </header>

      {error && (
        <div className="card" style={{ borderColor: '#b91c1c', color: '#fecaca' }}>
          {error}
        </div>
      )}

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
            <div className="metric-value">{metrics.denied + metrics.blockedGuardrail}</div>
            <div className="metric-label">Blocked / Denied</div>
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
          className={`btn ${tab === 'approvals' ? 'btn-approve' : 'btn-secondary'}`}
          onClick={() => setTab('approvals')}
        >
          Approval Inbox ({approvals.filter((a) => a.status === 'pending').length} pending)
        </button>
        <button
          className={`btn ${tab === 'audit' ? 'btn-approve' : 'btn-secondary'}`}
          onClick={() => setTab('audit')}
        >
          Audit Log ({audit.length})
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
      ) : (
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
                  <td>{entry.decision}</td>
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
      )}
    </div>
  );
}
