import { FormEvent, useCallback, useEffect, useRef, useState } from 'react';

export interface SessionSummary {
  sessionId: string;
  agentId: string;
  recordedAt: string;
  lastActivityAt?: string;
  label?: string;
  eventCount: number;
}

export interface TraceEvent {
  index: number;
  timestamp?: string;
  latencyMs?: number;
  riskLevel?: string;
  serverId: string;
  toolName: string;
  args: Record<string, unknown>;
  recordedOutput?: unknown;
  expectedDecision: string;
  expectedGuardrailRuleIds: string[];
  expectedRedactionCount: number;
  expectedRedactionCategories?: Record<string, number>;
  usedApprovalId?: boolean;
  metadata?: Record<string, unknown>;
}

export interface SessionDetail {
  sessionId: string;
  agentId: string;
  recordedAt: string;
  label?: string;
  eventCount: number;
  eventsOffset: number;
  eventsLimit: number;
  events: TraceEvent[];
}

export interface ReplayRegression {
  eventIndex: number;
  tool: string;
  kind: string;
  expected: unknown;
  actual: unknown;
  severity: 'critical' | 'high' | 'medium';
}

export interface ReplayReport {
  sessionId: string;
  eventsReplayed: number;
  skippedApprovalRetries: number;
  passed: boolean;
  regressionCount: number;
  regressions: ReplayRegression[];
  avgLatencyMs: number;
}

interface SessionTracesTabProps {
  gatewayUrl: string;
  token: string;
  refreshNonce: number;
  unauthorizedNonce: number;
  authRejected: boolean;
  onUnauthorized: (message: string) => void;
}

const SESSION_PAGE_SIZE = 15;
const EVENT_PAGE_SIZE = 25;

export function DecisionBadge({ decision }: { decision: string }) {
  if (decision === 'blocked_guardrail') {
    return <span className="badge badge-critical">Guardrail Blocked</span>;
  }
  if (decision === 'denied') {
    return <span className="badge badge-high">Denied</span>;
  }
  if (decision === 'pending_approval') {
    return <span className="badge badge-medium">Pending Approval</span>;
  }
  if (decision === 'rejected' || decision === 'approval_rejected') {
    return <span className="badge badge-rejected">Rejected</span>;
  }
  if (decision === 'rate_limited') {
    return <span className="badge badge-rate-limited">Rate Limited</span>;
  }
  if (decision === 'allowed' || decision === 'approval_granted') {
    return <span className="badge badge-low">{decision === 'allowed' ? 'Allowed' : 'Approval Granted'}</span>;
  }
  if (decision === 'approved_and_executed') {
    return <span className="badge badge-low">Approved & Executed</span>;
  }
  if (decision === 'upstream_error') {
    return <span className="badge badge-high">Upstream Error</span>;
  }
  return <span className="badge badge-neutral">{decision}</span>;
}

function RiskBadge({ riskLevel }: { riskLevel?: string }) {
  if (!riskLevel) return <span className="muted">—</span>;
  const cls =
    riskLevel === 'critical'
      ? 'badge-critical'
      : riskLevel === 'high'
        ? 'badge-high'
        : riskLevel === 'medium'
          ? 'badge-medium'
          : 'badge-low';
  return <span className={`badge ${cls}`}>{riskLevel}</span>;
}

function formatDateTime(value?: string) {
  if (!value) return '—';
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return '—';
  return new Date(ms).toLocaleString();
}

function formatValue(val: unknown) {
  if (typeof val === 'string') return val;
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

export default function SessionTracesTab({
  gatewayUrl,
  token,
  refreshNonce,
  unauthorizedNonce,
  authRejected,
  onUnauthorized,
}: SessionTracesTabProps) {
  const [sessionFilterInput, setSessionFilterInput] = useState('');
  const [agentFilterInput, setAgentFilterInput] = useState('');
  const [appliedFilters, setAppliedFilters] = useState({ sessionQuery: '', agentQuery: '' });

  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [listLoading, setListLoading] = useState(false);
  const [listError, setListError] = useState('');

  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null);
  const [detail, setDetail] = useState<SessionDetail | null>(null);
  const [eventsOffset, setEventsOffset] = useState(0);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState('');
  const [expandedEventIndex, setExpandedEventIndex] = useState<number | null>(null);

  const [replayLoading, setReplayLoading] = useState(false);
  const [replayError, setReplayError] = useState('');
  const [replayReport, setReplayReport] = useState<ReplayReport | null>(null);

  const listReqIdRef = useRef(0);
  const detailReqIdRef = useRef(0);
  const replayReqIdRef = useRef(0);

  const clearLocalState = useCallback(() => {
    listReqIdRef.current += 1;
    detailReqIdRef.current += 1;
    replayReqIdRef.current += 1;
    setSessions([]);
    setTotal(0);
    setOffset(0);
    setListLoading(false);
    setListError('');
    setSelectedSessionId(null);
    setDetail(null);
    setEventsOffset(0);
    setDetailLoading(false);
    setDetailError('');
    setReplayLoading(false);
    setReplayReport(null);
    setReplayError('');
    setExpandedEventIndex(null);
  }, []);

  // Clear all session state whenever token is cleared/changed or any tab gets 401.
  useEffect(() => {
    clearLocalState();
  }, [token, unauthorizedNonce, clearLocalState]);

  const fetchSessions = useCallback(async () => {
    if (!token || authRejected) {
      return;
    }
    const reqId = ++listReqIdRef.current;
    setListLoading(true);
    setListError('');
    try {
      const params = new URLSearchParams({
        limit: String(SESSION_PAGE_SIZE),
        offset: String(offset),
      });
      if (appliedFilters.sessionQuery) params.set('sessionQuery', appliedFilters.sessionQuery);
      if (appliedFilters.agentQuery) params.set('agentQuery', appliedFilters.agentQuery);

      const res = await fetch(`${gatewayUrl}/api/sessions?${params.toString()}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (reqId !== listReqIdRef.current) return;
      if (res.status === 401) {
        clearLocalState();
        onUnauthorized('Unauthorized: valid admin Bearer token required to inspect session traces.');
        return;
      }
      if (!res.ok) {
        setListError(`Failed to load session traces (HTTP ${res.status}).`);
        return;
      }
      const data = await res.json();
      if (reqId !== listReqIdRef.current) return;
      const rows = Array.isArray(data.sessions) ? data.sessions : [];
      setSessions(rows);
      setTotal(typeof data.total === 'number' ? data.total : offset + rows.length);
    } catch (err) {
      if (reqId !== listReqIdRef.current) return;
      setListError(err instanceof Error ? err.message : 'Failed to load session traces.');
    } finally {
      if (reqId === listReqIdRef.current) setListLoading(false);
    }
  }, [gatewayUrl, token, authRejected, offset, appliedFilters, onUnauthorized, clearLocalState]);

  const fetchSessionDetail = useCallback(
    async (sessionId: string, nextEventsOffset: number) => {
      if (!token || authRejected) return;
      const reqId = ++detailReqIdRef.current;
      setDetailLoading(true);
      setDetailError('');
      try {
        const params = new URLSearchParams({
          eventsLimit: String(EVENT_PAGE_SIZE),
          eventsOffset: String(nextEventsOffset),
        });
        const res = await fetch(
          `${gatewayUrl}/api/sessions/${encodeURIComponent(sessionId)}?${params.toString()}`,
          { headers: { Authorization: `Bearer ${token}` } }
        );
        if (reqId !== detailReqIdRef.current) return;
        if (res.status === 401) {
          clearLocalState();
          onUnauthorized('Unauthorized: valid admin Bearer token required to view session details.');
          return;
        }
        if (res.status === 404) {
          setDetail(null);
          setDetailError('Session trace not found.');
          return;
        }
        if (!res.ok) {
          setDetail(null);
          setDetailError(`Failed to load session details (HTTP ${res.status}).`);
          return;
        }
        const data: SessionDetail = await res.json();
        if (reqId !== detailReqIdRef.current) return;
        setDetail(data);
      } catch (err) {
        if (reqId !== detailReqIdRef.current) return;
        setDetail(null);
        setDetailError(err instanceof Error ? err.message : 'Failed to load session details.');
      } finally {
        if (reqId === detailReqIdRef.current) setDetailLoading(false);
      }
    },
    [gatewayUrl, token, authRejected, onUnauthorized, clearLocalState]
  );

  useEffect(() => {
    fetchSessions();
  }, [fetchSessions, refreshNonce]);

  useEffect(() => {
    if (selectedSessionId) {
      fetchSessionDetail(selectedSessionId, eventsOffset);
    }
  }, [selectedSessionId, eventsOffset, fetchSessionDetail]);

  function handleApplyFilters(e: FormEvent) {
    e.preventDefault();
    setOffset(0);
    setAppliedFilters({
      sessionQuery: sessionFilterInput.trim(),
      agentQuery: agentFilterInput.trim(),
    });
  }

  function handleClearFilters() {
    setSessionFilterInput('');
    setAgentFilterInput('');
    setOffset(0);
    setAppliedFilters({ sessionQuery: '', agentQuery: '' });
  }

  function openSession(sessionId: string) {
    replayReqIdRef.current += 1;
    setSelectedSessionId(sessionId);
    setDetail(null);
    setDetailError('');
    setEventsOffset(0);
    setExpandedEventIndex(null);
    setReplayLoading(false);
    setReplayReport(null);
    setReplayError('');
  }

  async function runReplay(sessionId: string) {
    if (!token) {
      onUnauthorized('Unauthorized: admin Bearer token required to replay sessions.');
      return;
    }
    const reqId = ++replayReqIdRef.current;
    setReplayLoading(true);
    setReplayError('');
    setReplayReport(null);
    try {
      const res = await fetch(`${gatewayUrl}/api/sessions/${encodeURIComponent(sessionId)}/replay`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (reqId !== replayReqIdRef.current) return;
      if (res.status === 401) {
        clearLocalState();
        onUnauthorized('Unauthorized: valid admin Bearer token required to run session replay.');
        return;
      }
      if (!res.ok) {
        setReplayError(`Replay failed (HTTP ${res.status}).`);
        return;
      }
      const report: ReplayReport = await res.json();
      if (reqId !== replayReqIdRef.current) return;
      setReplayReport(report);
    } catch (err) {
      if (reqId !== replayReqIdRef.current) return;
      setReplayError(err instanceof Error ? err.message : 'Replay request failed.');
    } finally {
      if (reqId === replayReqIdRef.current) setReplayLoading(false);
    }
  }

  if (!token) {
    return (
      <section className="card muted">
        Enter an admin Bearer token above to inspect persistent session traces and run replay checks.
      </section>
    );
  }

  if (authRejected) {
    return (
      <section className="card muted">
        Authentication failed. Update the admin Bearer token above and click Refresh to load session traces.
      </section>
    );
  }

  const startItem = total === 0 ? 0 : offset + 1;
  const endItem = Math.min(offset + sessions.length, total);
  const canPrev = offset > 0;
  const canNext = offset + sessions.length < total;

  const evTotal = detail?.eventCount ?? 0;
  const evStart = evTotal === 0 ? 0 : eventsOffset + 1;
  const evEnd = detail ? Math.min(eventsOffset + detail.events.length, evTotal) : 0;
  const canEvPrev = eventsOffset > 0;
  const canEvNext = detail ? eventsOffset + detail.events.length < evTotal : false;

  return (
    <section>
      <div className="card">
        <form className="filter-bar" onSubmit={handleApplyFilters}>
          <input
            className="input"
            type="text"
            placeholder="Search session ID..."
            value={sessionFilterInput}
            onChange={(e) => setSessionFilterInput(e.target.value)}
            aria-label="Filter by session ID"
            style={{ minWidth: 200, flex: '1 1 200px' }}
          />
          <input
            className="input"
            type="text"
            placeholder="Filter by agent ID..."
            value={agentFilterInput}
            onChange={(e) => setAgentFilterInput(e.target.value)}
            aria-label="Filter by agent ID"
            style={{ minWidth: 180, flex: '1 1 180px' }}
          />
          <button type="submit" className="btn btn-accent">
            Apply Filters
          </button>
          {(appliedFilters.sessionQuery || appliedFilters.agentQuery) && (
            <button type="button" className="btn btn-secondary" onClick={handleClearFilters}>
              Clear
            </button>
          )}
        </form>
      </div>

      {listError && <div className="card card-error">{listError}</div>}

      <div className="card">
        <div className="detail-header" style={{ marginBottom: 8 }}>
          <div>
            <strong>Recorded Sessions</strong>{' '}
            <span className="muted" style={{ fontSize: '0.82rem' }}>
              ({total} total)
            </span>
          </div>
          {listLoading && (
            <span className="muted" style={{ fontSize: '0.78rem' }}>
              Loading…
            </span>
          )}
        </div>

        {!listLoading && sessions.length === 0 ? (
          <div className="muted" style={{ padding: '12px 0', fontSize: '0.86rem' }}>
            {appliedFilters.sessionQuery || appliedFilters.agentQuery
              ? 'No session traces match the current filters.'
              : 'No session traces recorded yet.'}
          </div>
        ) : (
          <>
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Session ID</th>
                    <th>Agent ID</th>
                    <th>Events</th>
                    <th>Last Activity</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {sessions.map((sess) => {
                    const active = selectedSessionId === sess.sessionId;
                    return (
                      <tr
                        key={sess.sessionId}
                        className={`row-clickable ${active ? 'row-selected' : ''}`}
                        onClick={() => openSession(sess.sessionId)}
                      >
                        <td className="mono">
                          <strong>{sess.sessionId}</strong>
                        </td>
                        <td className="mono">{sess.agentId}</td>
                        <td className="mono">{sess.eventCount}</td>
                        <td className="mono muted">
                          {formatDateTime(sess.lastActivityAt || sess.recordedAt)}
                        </td>
                        <td>
                          <button
                            type="button"
                            className={`btn btn-compact ${active ? 'btn-tab-active' : 'btn-secondary'}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              openSession(sess.sessionId);
                            }}
                          >
                            {active ? 'Inspecting' : 'Inspect'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="pagination-bar">
              <span>
                Showing {startItem}–{endItem} of {total}
              </span>
              <div style={{ display: 'flex', gap: 6 }}>
                <button
                  type="button"
                  className="btn btn-compact btn-secondary"
                  disabled={!canPrev || listLoading}
                  onClick={() => setOffset(Math.max(0, offset - SESSION_PAGE_SIZE))}
                >
                  Previous
                </button>
                <button
                  type="button"
                  className="btn btn-compact btn-secondary"
                  disabled={!canNext || listLoading}
                  onClick={() => setOffset(offset + SESSION_PAGE_SIZE)}
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </div>

      {selectedSessionId && (
        <div className="card">
          <div className="detail-header">
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <strong className="mono" style={{ fontSize: '0.92rem' }}>
                  {selectedSessionId}
                </strong>
                {detail && (
                  <span className="badge badge-neutral">agent: {detail.agentId}</span>
                )}
                {detail && (
                  <span className="muted" style={{ fontSize: '0.78rem' }}>
                    {detail.eventCount} event{detail.eventCount === 1 ? '' : 's'}
                  </span>
                )}
              </div>
              {detail && (
                <div className="muted" style={{ fontSize: '0.78rem', marginTop: 3 }}>
                  Started {formatDateTime(detail.recordedAt)} · Showing redacted trace data only
                </div>
              )}
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-accent"
                disabled={replayLoading || !detail}
                onClick={() => runReplay(selectedSessionId)}
              >
                {replayLoading ? 'Replaying…' : 'Replay Session'}
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => {
                  setSelectedSessionId(null);
                  setDetail(null);
                  setReplayReport(null);
                  setReplayError('');
                }}
              >
                Close
              </button>
            </div>
          </div>

          {replayError && <div className="card card-error">{replayError}</div>}

          {replayReport && (
            <div
              className={`replay-summary ${replayReport.passed ? 'replay-pass' : 'replay-fail'}`}
            >
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 8,
                  flexWrap: 'wrap',
                  marginBottom: replayReport.regressions.length > 0 ? 10 : 0,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span
                    className={`badge ${replayReport.passed ? 'badge-low' : 'badge-critical'}`}
                  >
                    {replayReport.passed
                      ? 'Replay Passed'
                      : `${replayReport.regressionCount} Regression${replayReport.regressionCount === 1 ? '' : 's'} Detected`}
                  </span>
                  <span className="muted" style={{ fontSize: '0.8rem' }}>
                    {replayReport.eventsReplayed} replayed · {replayReport.skippedApprovalRetries}{' '}
                    approval retry skipped · avg {replayReport.avgLatencyMs} ms
                  </span>
                </div>
              </div>

              {replayReport.regressions.length > 0 && (
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Event</th>
                        <th>Tool</th>
                        <th>Finding</th>
                        <th>Severity</th>
                        <th>Expected</th>
                        <th>Actual</th>
                      </tr>
                    </thead>
                    <tbody>
                      {replayReport.regressions.map((reg, i) => (
                        <tr key={`${reg.eventIndex}-${reg.kind}-${i}`}>
                          <td className="mono">#{reg.eventIndex}</td>
                          <td className="mono">{reg.tool}</td>
                          <td className="mono">{reg.kind}</td>
                          <td>
                            <RiskBadge riskLevel={reg.severity} />
                          </td>
                          <td className="mono muted">{formatValue(reg.expected)}</td>
                          <td className="mono">{formatValue(reg.actual)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {detailError && <div className="card card-error">{detailError}</div>}

          {detailLoading && !detail ? (
            <div className="muted" style={{ padding: '12px 0', fontSize: '0.85rem' }}>
              Loading session event history…
            </div>
          ) : detail && detail.events.length === 0 ? (
            <div className="muted" style={{ padding: '12px 0', fontSize: '0.85rem' }}>
              No events recorded in this session yet.
            </div>
          ) : detail ? (
            <>
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>Timestamp</th>
                      <th>Tool</th>
                      <th>Decision</th>
                      <th>Risk</th>
                      <th>Latency</th>
                      <th>Redactions / Flags</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {detail.events.map((ev) => {
                      const isExpanded = expandedEventIndex === ev.index;
                      const catEntries = Object.entries(ev.expectedRedactionCategories || {});
                      return (
                        <EventRow
                          key={ev.index}
                          ev={ev}
                          catEntries={catEntries}
                          isExpanded={isExpanded}
                          onToggle={() =>
                            setExpandedEventIndex(isExpanded ? null : ev.index)
                          }
                        />
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <div className="pagination-bar">
                <span>
                  Events {evStart}–{evEnd} of {evTotal}
                </span>
                <div style={{ display: 'flex', gap: 6 }}>
                  <button
                    type="button"
                    className="btn btn-compact btn-secondary"
                    disabled={!canEvPrev || detailLoading}
                    onClick={() => setEventsOffset(Math.max(0, eventsOffset - EVENT_PAGE_SIZE))}
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    className="btn btn-compact btn-secondary"
                    disabled={!canEvNext || detailLoading}
                    onClick={() => setEventsOffset(eventsOffset + EVENT_PAGE_SIZE)}
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          ) : null}
        </div>
      )}
    </section>
  );
}

function EventRow({
  ev,
  catEntries,
  isExpanded,
  onToggle,
}: {
  ev: TraceEvent;
  catEntries: Array<[string, number]>;
  isExpanded: boolean;
  onToggle: () => void;
}) {
  return (
    <>
      <tr>
        <td className="mono muted">{ev.index}</td>
        <td className="mono muted">{formatDateTime(ev.timestamp)}</td>
        <td className="mono">
          <strong>
            {ev.serverId}:{ev.toolName}
          </strong>
        </td>
        <td>
          <DecisionBadge decision={ev.expectedDecision} />
        </td>
        <td>
          <RiskBadge riskLevel={ev.riskLevel} />
        </td>
        <td className="mono muted">
          {typeof ev.latencyMs === 'number' ? `${ev.latencyMs} ms` : '—'}
        </td>
        <td style={{ fontSize: '0.78rem' }}>
          {ev.expectedRedactionCount > 0 ? (
            <div>
              <strong>{ev.expectedRedactionCount} redacted</strong>
              {catEntries.length > 0 && (
                <div className="muted mono">
                  {catEntries.map(([k, v]) => `${k}:${v}`).join(', ')}
                </div>
              )}
            </div>
          ) : null}
          {ev.expectedGuardrailRuleIds.length > 0 ? (
            <div className="muted mono">{ev.expectedGuardrailRuleIds.join(', ')}</div>
          ) : ev.expectedRedactionCount === 0 ? (
            <span className="muted">—</span>
          ) : null}
        </td>
        <td>
          <button type="button" className="btn btn-compact btn-secondary" onClick={onToggle}>
            {isExpanded ? 'Hide' : 'Redacted'}
          </button>
        </td>
      </tr>
      {isExpanded && (
        <tr>
          <td colSpan={8} style={{ background: 'rgba(0,0,0,0.22)' }}>
            <div style={{ fontSize: '0.75rem' }} className="muted">
              Redacted arguments (credential keys stripped server-side)
            </div>
            <pre>{JSON.stringify(ev.args ?? {}, null, 2)}</pre>
            {ev.metadata && Object.keys(ev.metadata).length > 0 && (
              <>
                <div style={{ fontSize: '0.75rem' }} className="muted">
                  Redacted metadata
                </div>
                <pre>{JSON.stringify(ev.metadata, null, 2)}</pre>
              </>
            )}
          </td>
        </tr>
      )}
    </>
  );
}
