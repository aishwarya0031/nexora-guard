import { useCallback, useEffect, useRef, useState } from 'react';
import { DecisionBadge } from './SessionTracesTab';

interface Metrics {
  totalCalls: number;
  allowed: number;
  denied: number;
  pendingApproval: number;
  approvedAndExecuted: number;
  rateLimited: number;
  blockedGuardrail: number;
  guardrailFlags: number;
  totalRedactions: number;
  latencyMs: { p50: number; p95: number; p99: number };
}

interface HealthSummary {
  status: string;
  policyVersion: string;
  mode: string;
  environment: string;
  backends: Record<string, string>;
  upstreams: Array<{ id: string; connected: boolean; toolCount: number }>;
}

interface AuditIntegrity {
  valid: boolean;
  count?: number;
  headHash?: string;
  reason?: string;
}

interface AgentSummary {
  agentId: string;
  status: 'active' | 'disabled';
  recentActivity: { sessionCount: number; lastActivityAt: string | null };
}

interface RecentAudit {
  id: string;
  seq: number;
  timestamp: string;
  agentId: string;
  serverId: string;
  toolName: string;
  decision: string;
  riskLevel: string;
  latencyMs: number;
}

interface OverviewTabProps {
  gatewayUrl: string;
  token: string;
  refreshNonce: number;
  unauthorizedNonce: number;
  authRejected: boolean;
  onUnauthorized: (message: string) => void;
  onNavigate: (tab: 'approvals' | 'audit' | 'sessions' | 'agents' | 'tools') => void;
}

export default function OverviewTab({
  gatewayUrl,
  token,
  refreshNonce,
  unauthorizedNonce,
  authRejected,
  onUnauthorized,
  onNavigate,
}: OverviewTabProps) {
  const [health, setHealth] = useState<HealthSummary | null>(null);
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [integrity, setIntegrity] = useState<AuditIntegrity | null>(null);
  const [agents, setAgents] = useState<AgentSummary[]>([]);
  const [sessionTotal, setSessionTotal] = useState<number>(0);
  const [pendingApprovals, setPendingApprovals] = useState<number>(0);
  const [recentEvents, setRecentEvents] = useState<RecentAudit[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const reqIdRef = useRef(0);

  const clearState = useCallback(() => {
    reqIdRef.current += 1;
    setHealth(null);
    setMetrics(null);
    setIntegrity(null);
    setAgents([]);
    setSessionTotal(0);
    setPendingApprovals(0);
    setRecentEvents([]);
    setError('');
    setLoading(false);
  }, []);

  useEffect(() => {
    clearState();
  }, [token, unauthorizedNonce, clearState]);

  const loadOverview = useCallback(async () => {
    if (!token || authRejected) return;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setError('');
    try {
      const headers = { Authorization: `Bearer ${token}` };
      const [hRes, mRes, vRes, aRes, sRes, apRes, lRes] = await Promise.all([
        fetch(`${gatewayUrl}/api/health`),
        fetch(`${gatewayUrl}/api/metrics`, { headers }),
        fetch(`${gatewayUrl}/api/audit/verify`, { headers }),
        fetch(`${gatewayUrl}/api/agents`, { headers }),
        fetch(`${gatewayUrl}/api/sessions?limit=5&offset=0`, { headers }),
        fetch(`${gatewayUrl}/api/approvals?status=pending`, { headers }),
        fetch(`${gatewayUrl}/api/audit?limit=8`, { headers }),
      ]);
      if (reqId !== reqIdRef.current) return;
      if ([mRes, vRes, aRes, sRes, apRes, lRes].some((r) => r.status === 401)) {
        clearState();
        onUnauthorized('Unauthorized: valid admin Bearer token required to view overview.');
        return;
      }
      if (hRes.ok) setHealth(await hRes.json());
      if (mRes.ok) setMetrics(await mRes.json());
      if (vRes.ok) setIntegrity(await vRes.json());
      if (aRes.ok) setAgents((await aRes.json()).agents || []);
      if (sRes.ok) {
        const sData = await sRes.json();
        setSessionTotal(typeof sData.total === 'number' ? sData.total : (sData.sessions || []).length);
      }
      if (apRes.ok) setPendingApprovals(((await apRes.json()).approvals || []).length);
      if (lRes.ok) setRecentEvents((await lRes.json()).entries || []);
    } catch (err) {
      if (reqId !== reqIdRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to load overview telemetry.');
    } finally {
      if (reqId === reqIdRef.current) setLoading(false);
    }
  }, [gatewayUrl, token, authRejected, clearState, onUnauthorized]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview, refreshNonce]);

  if (!token) {
    return (
      <section className="card muted">
        Enter an admin Bearer token above and click <strong>Connect</strong> to load live security overview metrics.
      </section>
    );
  }

  if (authRejected) {
    return (
      <section className="card muted">
        Authentication failed. Update the admin Bearer token above and click Refresh.
      </section>
    );
  }

  const activeAgents = agents.filter((a) => a.status === 'active').length;
  const blockedTotal = (metrics?.denied ?? 0) + (metrics?.blockedGuardrail ?? 0) + (metrics?.rateLimited ?? 0);

  return (
    <section>
      {error && <div className="card card-error">{error}</div>}

      <div className="metrics-grid">
        <div className="card">
          <div className="metric-value">
            <span className={`badge ${health?.status === 'ok' ? 'badge-low' : 'badge-critical'}`}>
              {health?.status === 'ok' ? 'Healthy' : loading ? 'Checking…' : 'Unknown'}
            </span>
          </div>
          <div className="metric-label">Gateway Status</div>
        </div>
        <div className="card">
          <div className="metric-value">
            {activeAgents} / {agents.length}
          </div>
          <div className="metric-label">Active / Registered Agents</div>
        </div>
        <div className="card">
          <div className="metric-value">{metrics?.allowed ?? 0}</div>
          <div className="metric-label">Allowed Calls</div>
        </div>
        <div className="card">
          <div className="metric-value">{blockedTotal}</div>
          <div className="metric-label">Blocked / Denied / RL</div>
        </div>
        <div className="card">
          <div className="metric-value">{pendingApprovals}</div>
          <div className="metric-label">Pending Approvals</div>
        </div>
        <div className="card">
          <div className="metric-value">{sessionTotal}</div>
          <div className="metric-label">Persisted Sessions</div>
        </div>
      </div>

      <div className="overview-grid">
        <div className="card">
          <div className="detail-header" style={{ marginBottom: 8 }}>
            <strong>Audit Chain Integrity</strong>
            <button type="button" className="btn btn-compact btn-secondary" onClick={() => onNavigate('audit')}>
              Open Audit Log
            </button>
          </div>
          {integrity ? (
            <div>
              <span className={`badge ${integrity.valid ? 'badge-low' : 'badge-critical'}`}>
                {integrity.valid ? 'Chain Valid' : 'Integrity Broken'}
              </span>{' '}
              <span className="muted" style={{ fontSize: '0.82rem' }}>
                {integrity.count ?? 0} append-only records verified
              </span>
              {integrity.headHash && (
                <div className="mono muted" style={{ marginTop: 6, fontSize: '0.74rem', wordBreak: 'break-all' }}>
                  head: {integrity.headHash}
                </div>
              )}
              {integrity.reason && (
                <div style={{ marginTop: 6, fontSize: '0.82rem', color: '#fecaca' }}>{integrity.reason}</div>
              )}
            </div>
          ) : (
            <div className="muted" style={{ fontSize: '0.84rem' }}>
              {loading ? 'Verifying SHA-256 hash chain…' : 'Integrity status unavailable.'}
            </div>
          )}
        </div>

        <div className="card">
          <div className="detail-header" style={{ marginBottom: 8 }}>
            <strong>Runtime Backends</strong>
            <button type="button" className="btn btn-compact btn-secondary" onClick={() => onNavigate('tools')}>
              MCP Tools
            </button>
          </div>
          {health ? (
            <div className="mono" style={{ fontSize: '0.78rem', display: 'grid', gap: 4 }}>
              <div>env: {health.environment} · mode: {health.mode} · policy: v{health.policyVersion}</div>
              <div className="muted">
                {Object.entries(health.backends || {})
                  .map(([k, v]) => `${k}=${v}`)
                  .join(' · ')}
              </div>
              <div className="muted">
                upstreams: {health.upstreams.length} connected (
                {health.upstreams.reduce((sum, u) => sum + (u.toolCount || 0), 0)} tools)
              </div>
            </div>
          ) : (
            <div className="muted" style={{ fontSize: '0.84rem' }}>Loading backend status…</div>
          )}
        </div>
      </div>

      <div className="card">
        <div className="detail-header" style={{ marginBottom: 8 }}>
          <strong>Recent Security & Admin Events</strong>
          <div style={{ display: 'flex', gap: 6 }}>
            <button type="button" className="btn btn-compact btn-secondary" onClick={() => onNavigate('sessions')}>
              Session Traces
            </button>
            <button type="button" className="btn btn-compact btn-secondary" onClick={() => onNavigate('agents')}>
              Manage Agents
            </button>
          </div>
        </div>
        {recentEvents.length === 0 ? (
          <div className="muted" style={{ fontSize: '0.85rem' }}>
            {loading ? 'Loading recent events…' : 'No audit events recorded yet.'}
          </div>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Time</th>
                  <th>Agent</th>
                  <th>Target</th>
                  <th>Decision</th>
                  <th>Risk</th>
                  <th>Latency</th>
                </tr>
              </thead>
              <tbody>
                {recentEvents.map((ev) => (
                  <tr key={ev.id}>
                    <td className="mono muted">#{ev.seq}</td>
                    <td className="mono muted">{new Date(ev.timestamp).toLocaleTimeString()}</td>
                    <td className="mono">{ev.agentId}</td>
                    <td className="mono">
                      {ev.serverId}:{ev.toolName}
                    </td>
                    <td>
                      <DecisionBadge decision={ev.decision} />
                    </td>
                    <td className="mono">{ev.riskLevel}</td>
                    <td className="mono muted">{ev.latencyMs} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
