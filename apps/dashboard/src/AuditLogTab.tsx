import { FormEvent, useCallback, useEffect, useRef, useState } from 'react';
import { DecisionBadge } from './SessionTracesTab';

export interface AuditEntry {
  id: string;
  seq: number;
  timestamp: string;
  sessionId?: string;
  agentId: string;
  serverId: string;
  toolName: string;
  decision: string;
  riskLevel: string;
  reason?: string;
  latencyMs: number;
  guardrailFlags: Array<{ ruleId: string; message: string }>;
  redactions: { count: number; categories?: Record<string, number> };
  argsRedacted?: unknown;
  prevHash?: string;
  entryHash?: string;
}

interface AuditLogTabProps {
  gatewayUrl: string;
  token: string;
  refreshNonce: number;
  unauthorizedNonce: number;
  authRejected: boolean;
  onUnauthorized: (message: string) => void;
}

export default function AuditLogTab({
  gatewayUrl,
  token,
  refreshNonce,
  unauthorizedNonce,
  authRejected,
  onUnauthorized,
}: AuditLogTabProps) {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [sessionFilter, setSessionFilter] = useState('');
  const [decisionFilter, setDecisionFilter] = useState('');
  const [appliedSession, setAppliedSession] = useState('');
  const [appliedDecision, setAppliedDecision] = useState('');
  const [limit, setLimit] = useState(50);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [verifyState, setVerifyState] = useState<{ valid: boolean; count?: number; headHash?: string; reason?: string } | null>(null);
  const [verifying, setVerifying] = useState(false);

  const reqIdRef = useRef(0);

  const clearLocal = useCallback(() => {
    reqIdRef.current += 1;
    setEntries([]);
    setVerifyState(null);
    setError('');
    setExpandedId(null);
    setLoading(false);
  }, []);

  useEffect(() => {
    clearLocal();
  }, [token, unauthorizedNonce, clearLocal]);

  const fetchAudit = useCallback(async () => {
    if (!token || authRejected) return;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setError('');
    try {
      const params = new URLSearchParams({ limit: String(limit) });
      if (appliedSession) params.set('sessionId', appliedSession);
      if (appliedDecision) params.set('decision', appliedDecision);

      const res = await fetch(`${gatewayUrl}/api/audit?${params.toString()}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (reqId !== reqIdRef.current) return;
      if (res.status === 401) {
        clearLocal();
        onUnauthorized('Unauthorized: valid admin Bearer token required to inspect audit logs.');
        return;
      }
      if (!res.ok) {
        setError(`Failed to load audit log (HTTP ${res.status}).`);
        return;
      }
      const data = await res.json();
      if (reqId !== reqIdRef.current) return;
      setEntries(Array.isArray(data.entries) ? data.entries : []);
    } catch (err) {
      if (reqId !== reqIdRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to load audit log.');
    } finally {
      if (reqId === reqIdRef.current) setLoading(false);
    }
  }, [gatewayUrl, token, authRejected, limit, appliedSession, appliedDecision, clearLocal, onUnauthorized]);

  useEffect(() => {
    fetchAudit();
  }, [fetchAudit, refreshNonce]);

  async function verifyChain() {
    if (!token || authRejected) return;
    setVerifying(true);
    setError('');
    try {
      const res = await fetch(`${gatewayUrl}/api/audit/verify`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.status === 401) {
        clearLocal();
        onUnauthorized('Unauthorized: valid admin Bearer token required to verify audit chain.');
        return;
      }
      if (!res.ok) {
        setError(`Integrity verification failed (HTTP ${res.status}).`);
        return;
      }
      setVerifyState(await res.json());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Integrity verification failed.');
    } finally {
      setVerifying(false);
    }
  }

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    setAppliedSession(sessionFilter.trim());
    setAppliedDecision(decisionFilter);
  }

  if (!token) {
    return (
      <section className="card muted">
        Enter an admin Bearer token above to inspect the append-only audit log and verify chain integrity.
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

  return (
    <section>
      <div className="card">
        <div className="detail-header" style={{ marginBottom: 10 }}>
          <form className="filter-bar" onSubmit={onSubmit} style={{ flex: 1 }}>
            <input
              className="input"
              type="text"
              placeholder="Exact session ID..."
              value={sessionFilter}
              onChange={(e) => setSessionFilter(e.target.value)}
              style={{ minWidth: 180 }}
            />
            <select
              className="input"
              value={decisionFilter}
              onChange={(e) => setDecisionFilter(e.target.value)}
            >
              <option value="">All decisions</option>
              <option value="allowed">allowed</option>
              <option value="denied">denied</option>
              <option value="blocked_guardrail">blocked_guardrail</option>
              <option value="pending_approval">pending_approval</option>
              <option value="approval_granted">approval_granted</option>
              <option value="approval_rejected">approval_rejected</option>
              <option value="rate_limited">rate_limited</option>
              <option value="agent_registered">agent_registered</option>
              <option value="agent_token_rotated">agent_token_rotated</option>
              <option value="agent_token_revoked">agent_token_revoked</option>
              <option value="agent_disabled">agent_disabled</option>
              <option value="policy_rule_created">policy_rule_created</option>
              <option value="policy_rule_revoked">policy_rule_revoked</option>
            </select>
            <select className="input" value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
              <option value={25}>25 rows</option>
              <option value={50}>50 rows</option>
              <option value={100}>100 rows</option>
              <option value={200}>200 rows</option>
            </select>
            <button type="submit" className="btn btn-accent">
              Filter
            </button>
          </form>
          <button type="button" className="btn btn-secondary" disabled={verifying} onClick={verifyChain}>
            {verifying ? 'Verifying…' : 'Verify Chain'}
          </button>
        </div>

        {verifyState && (
          <div
            className={`replay-summary ${verifyState.valid ? 'replay-pass' : 'replay-fail'}`}
            style={{ marginBottom: 0 }}
          >
            <span className={`badge ${verifyState.valid ? 'badge-low' : 'badge-critical'}`}>
              {verifyState.valid ? 'Hash Chain Valid' : 'Hash Chain Tampered'}
            </span>{' '}
            <span className="muted" style={{ fontSize: '0.8rem' }}>
              {verifyState.count ?? 0} entries
              {verifyState.headHash ? ` · head ${verifyState.headHash.slice(0, 16)}…` : ''}
              {verifyState.reason ? ` · ${verifyState.reason}` : ''}
            </span>
          </div>
        )}
      </div>

      {error && <div className="card card-error">{error}</div>}

      <div className="card table-scroll">
        {loading && entries.length === 0 ? (
          <div className="muted" style={{ fontSize: '0.85rem' }}>
            Loading audit entries…
          </div>
        ) : entries.length === 0 ? (
          <div className="muted" style={{ fontSize: '0.85rem' }}>
            No audit entries match the current filter.
          </div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Seq</th>
                <th>Time</th>
                <th>Agent</th>
                <th>Tool / Action</th>
                <th>Decision</th>
                <th>Guardrails</th>
                <th>Latency</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((entry) => {
                const open = expandedId === entry.id;
                return (
                  <AuditRow
                    key={entry.id}
                    entry={entry}
                    open={open}
                    onToggle={() => setExpandedId(open ? null : entry.id)}
                  />
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}

function AuditRow({ entry, open, onToggle }: { entry: AuditEntry; open: boolean; onToggle: () => void }) {
  return (
    <>
      <tr>
        <td className="mono muted">#{entry.seq}</td>
        <td className="mono muted">{new Date(entry.timestamp).toLocaleString()}</td>
        <td className="mono">{entry.agentId}</td>
        <td className="mono">
          {entry.serverId}:{entry.toolName}
        </td>
        <td>
          <DecisionBadge decision={entry.decision} />
        </td>
        <td className="mono muted" style={{ fontSize: '0.75rem' }}>
          {entry.guardrailFlags?.length > 0
            ? entry.guardrailFlags.map((f) => f.ruleId).join(', ')
            : entry.redactions?.count > 0
              ? `${entry.redactions.count} redacted`
              : '—'}
        </td>
        <td className="mono muted">{entry.latencyMs} ms</td>
        <td>
          <button type="button" className="btn btn-compact btn-secondary" onClick={onToggle}>
            {open ? 'Hide' : 'Inspect'}
          </button>
        </td>
      </tr>
      {open && (
        <tr>
          <td colSpan={8} style={{ background: 'rgba(0,0,0,0.22)' }}>
            <div className="muted" style={{ fontSize: '0.76rem', marginBottom: 4 }}>
              {entry.reason || '—'} · session: <code>{entry.sessionId || '—'}</code> · risk:{' '}
              <strong>{entry.riskLevel}</strong>
            </div>
            {entry.entryHash && (
              <div className="mono muted" style={{ fontSize: '0.72rem', marginBottom: 6, wordBreak: 'break-all' }}>
                prev: {entry.prevHash} · hash: {entry.entryHash}
              </div>
            )}
            <pre>{JSON.stringify(entry.argsRedacted ?? {}, null, 2)}</pre>
          </td>
        </tr>
      )}
    </>
  );
}
