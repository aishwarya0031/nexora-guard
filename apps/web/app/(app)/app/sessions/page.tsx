'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { ChevronLeft, ChevronRight, History, PlayCircle } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import type { ReplayResult, SessionEvent, SessionSummary } from '@/lib/types';
import { cn, decisionTone, formatRelative, timeRangeToSince } from '@/lib/utils';
import { Badge, Button, Card, Input, Skeleton } from '@/components/ui/primitives';
import { CopyButton } from '@/components/ui/CopyButton';
import { EmptyState } from '@/components/ui/EmptyState';
import { PageHeader } from '@/components/ui/PageHeader';
import { useToast } from '@/components/Providers';
import { useAppSession } from '@/components/app/AppContext';
import { QueryError } from '@/components/app/QueryError';

export default function SessionsPage() {
  const { pushToast } = useToast();
  const { session, timeRange } = useAppSession();
  const isAdmin = ['owner', 'admin'].includes(session.user.role);
  const sinceIso = useMemo(() => timeRangeToSince(timeRange), [timeRange]);

  const [query, setQuery] = useState('');
  const [offset, setOffset] = useState(0);
  const limit = 20;
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [replayResult, setReplayResult] = useState<ReplayResult | null>(null);
  const activeTenantId = session.activeTenant?.id ?? '';

  useEffect(() => {
    setSelectedId(null);
    setReplayResult(null);
    setOffset(0);
  }, [activeTenantId]);

  const {
    data: listData,
    isLoading,
    isError: listIsError,
    error: listError,
    refetch: refetchList,
    isFetching: listFetching,
  } = useQuery({
    queryKey: ['sessions', activeTenantId, query, offset, timeRange],
    queryFn: () => {
      const qs = new URLSearchParams({ limit: String(limit), offset: String(offset) });
      if (query.trim()) qs.set('q', query.trim());
      if (sinceIso) qs.set('since', sinceIso);
      return api<{ sessions: SessionSummary[]; total: number; hasMore: boolean }>(
        `/api/sessions?${qs.toString()}`
      );
    },
  });

  const sessions = useMemo(() => listData?.sessions ?? [], [listData?.sessions]);
  // Ensure activeSessionId ALWAYS belongs to the currently loaded tenant's sessions list.
  const activeSessionId = useMemo(() => {
    if (selectedId && sessions.some((s) => s.sessionId === selectedId)) return selectedId;
    return sessions[0]?.sessionId ?? null;
  }, [selectedId, sessions]);

  const {
    data: detailData,
    isLoading: detailLoading,
    isError: detailIsError,
    error: detailError,
    refetch: refetchDetail,
    isFetching: detailFetching,
  } = useQuery({
    queryKey: ['session-detail', activeTenantId, activeSessionId],
    enabled: Boolean(activeTenantId && activeSessionId),
    queryFn: () =>
      api<{
        sessionId: string;
        agentId: string;
        recordedAt: string;
        eventCount: number;
        events: SessionEvent[];
      }>(`/api/sessions/${encodeURIComponent(activeSessionId!)}?eventsLimit=100`),
  });

  const replayMutation = useMutation({
    mutationFn: (id: string) =>
      api<ReplayResult>(`/api/sessions/${encodeURIComponent(id)}/replay`, {
        method: 'POST',
        body: JSON.stringify({}),
      }),
    onSuccess: (res) => {
      setReplayResult(res);
      pushToast(
        res.passed ? 'Replay passed with 0 regressions' : `Replay flagged ${res.regressionCount} regression(s)`,
        res.passed ? 'allow' : 'block'
      );
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Replay failed', 'block');
    },
  });

  return (
    <div className="space-y-5">
      <PageHeader
        title="Sessions & Replay"
        description="Paginated redacted session traces with verdict timeline and policy replay."
        actions={
          <div className="w-full sm:w-72">
            <Input
              aria-label="Search sessions"
              placeholder="Search session or agent ID..."
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setOffset(0);
              }}
            />
          </div>
        }
      />

      {isLoading ? (
        <Skeleton className="h-80 w-full rounded-card" />
      ) : listIsError ? (
        <QueryError
          title="Failed to load session traces"
          error={listError}
          onRetry={() => refetchList()}
          isRetrying={listFetching}
        />
      ) : sessions.length === 0 ? (
        <EmptyState
          icon={<History className="h-5 w-5" />}
          title="No session traces found"
          description={
            query.trim()
              ? 'No sessions match your search query in this time window.'
              : 'Recorded agent sessions and their event timelines appear here automatically.'
          }
          action={
            query.trim() ? (
              <Button variant="secondary" size="sm" onClick={() => { setQuery(''); setOffset(0); }}>
                Clear search
              </Button>
            ) : undefined
          }
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-start">
          <Card className="p-0 overflow-hidden flex flex-col">
            <ul aria-label="Session list" className="divide-y divide-line-subtle flex-1 max-h-[560px] overflow-y-auto">
              {sessions.map((s) => (
                <li key={s.sessionId}>
                  <button
                    type="button"
                    aria-current={activeSessionId === s.sessionId ? 'true' : undefined}
                    onClick={() => {
                      setSelectedId(s.sessionId);
                      setReplayResult(null);
                    }}
                    className={cn(
                      'min-h-[64px] w-full text-left px-3.5 py-3 transition-colors space-y-1 border-l-2',
                      activeSessionId === s.sessionId
                        ? 'bg-raised border-l-allow'
                        : 'hover:bg-raised/50 border-l-transparent'
                    )}
                  >
                    <div className="font-mono text-xs text-ink truncate">{s.sessionId}</div>
                    <div className="flex items-center justify-between text-[11px] font-mono text-muted">
                      <span className="truncate">{s.agentId}</span>
                      <span className="shrink-0 tabular-nums">{s.eventCount} events</span>
                    </div>
                    <div className="text-[10px] font-mono text-muted/80">
                      {formatRelative(s.lastActivityAt || s.recordedAt)}
                    </div>
                  </button>
                </li>
              ))}
            </ul>
            <div className="border-t border-line-subtle px-3 py-2 flex items-center justify-between text-xs text-muted">
              <span className="font-mono tabular-nums">
                {offset + 1}–{Math.min(offset + sessions.length, listData?.total ?? offset + sessions.length)} /{' '}
                {listData?.total ?? sessions.length}
              </span>
              <div className="flex gap-1">
                <Button
                  size="sm"
                  variant="ghost"
                  aria-label="Previous page"
                  disabled={offset === 0}
                  onClick={() => setOffset(Math.max(0, offset - limit))}
                >
                  <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  aria-label="Next page"
                  disabled={!listData?.hasMore}
                  onClick={() => setOffset(offset + limit)}
                >
                  <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              </div>
            </div>
          </Card>

          <Card className="lg:col-span-2 space-y-4">
            {detailLoading ? (
              <Skeleton className="h-64 w-full rounded-card" />
            ) : detailIsError ? (
              <QueryError
                title="Failed to load session details"
                error={detailError}
                onRetry={() => refetchDetail()}
                isRetrying={detailFetching}
              />
            ) : !detailData ? (
              <EmptyState
                icon={<History className="h-5 w-5" />}
                title="Select a session"
                description="Choose a session from the list to inspect its verdict timeline."
              />
            ) : (
              <>
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-line-subtle pb-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="font-mono text-sm font-semibold text-ink break-all">
                        {detailData.sessionId}
                      </h2>
                      <CopyButton
                        value={detailData.sessionId}
                        label="Copy"
                        copiedLabel="Copied"
                        variant="ghost"
                        size="sm"
                        className="h-7 px-2 text-[11px]"
                        onCopied={() => pushToast('Session ID copied', 'allow')}
                      />
                    </div>
                    <p className="mt-1 font-mono text-xs text-muted">
                      agent: {detailData.agentId} · {detailData.eventCount} events
                    </p>
                  </div>
                  {isAdmin && (
                    <Button
                      size="sm"
                      loading={replayMutation.isPending}
                      disabled={replayMutation.isPending}
                      onClick={() => replayMutation.mutate(detailData.sessionId)}
                    >
                      <PlayCircle className="h-3.5 w-3.5" aria-hidden="true" /> Replay session
                    </Button>
                  )}
                </div>

                {replayResult && (
                  <div
                    role="status"
                    className={cn(
                      'rounded-control border p-3 text-xs space-y-2',
                      replayResult.passed
                        ? 'border-allow/40 bg-allow/10'
                        : 'border-block/40 bg-block/10'
                    )}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className={cn('font-semibold', replayResult.passed ? 'text-allow' : 'text-block')}>
                        {replayResult.passed
                          ? 'Replay passed — zero regressions detected'
                          : `${replayResult.regressionCount} regression(s) detected`}
                      </span>
                      <span className="font-mono tabular-nums text-muted">
                        {replayResult.eventsReplayed} replayed · avg {replayResult.avgLatencyMs}ms
                      </span>
                    </div>
                    {replayResult.regressions.length > 0 && (
                      <ul className="space-y-1 font-mono text-[11px]">
                        {replayResult.regressions.map((r, i) => (
                          <li key={i} className="text-ink">
                            #{r.eventIndex} {r.tool}: expected{' '}
                            <span className="text-allow">{r.expectedDecision}</span> → got{' '}
                            <span className="text-block">{r.actualDecision}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}

                {detailData.events.length === 0 ? (
                  <EmptyState
                    icon={<History className="h-4 w-4" />}
                    title="No events recorded"
                    description="This session has no persisted events yet."
                  />
                ) : (
                  <ol
                    aria-label="Session event timeline"
                    className="relative space-y-2.5 pl-4 max-h-[480px] overflow-y-auto pr-1"
                  >
                    {detailData.events.map((evt, idx) => {
                      const dec = evt.decision || evt.expectedDecision || 'recorded';
                      const tone = decisionTone(dec);
                      const railClass =
                        tone === 'allow'
                          ? 'border-l-allow'
                          : tone === 'review'
                            ? 'border-l-review'
                            : tone === 'block'
                              ? 'border-l-block'
                              : 'border-l-line';
                      const dotClass =
                        tone === 'allow'
                          ? 'bg-allow'
                          : tone === 'review'
                            ? 'bg-review'
                            : tone === 'block'
                              ? 'bg-block'
                              : 'bg-muted';
                      return (
                        <li key={idx} className="relative">
                          <span
                            aria-hidden="true"
                            className={cn(
                              'absolute -left-4 top-3.5 h-2.5 w-2.5 rounded-full ring-2 ring-panel',
                              dotClass
                            )}
                          />
                          <details
                            className={cn(
                              'rounded-control border border-line-subtle border-l-2 bg-bg px-3 py-2.5 text-xs',
                              railClass
                            )}
                          >
                            <summary className="cursor-pointer flex flex-wrap items-center justify-between gap-2">
                              <span className="font-mono text-ink">
                                <span className="text-muted mr-2 tabular-nums">#{idx + 1}</span>
                                {evt.serverId}.{evt.toolName}
                              </span>
                              <span className="flex items-center gap-2">
                                <Badge tone={tone}>{dec}</Badge>
                                {typeof evt.latencyMs === 'number' && (
                                  <span className="font-mono tabular-nums text-[11px] text-muted">
                                    {evt.latencyMs}ms
                                  </span>
                                )}
                              </span>
                            </summary>
                            <div className="mt-2 border-t border-line-subtle pt-2 space-y-1.5">
                              <div className="text-[11px] text-muted font-mono">
                                redactions: {evt.redactions?.count ?? evt.redactionCount ?? 0}
                                {evt.riskLevel ? ` · risk: ${evt.riskLevel}` : ''}
                                {evt.timestamp ? ` · ${formatRelative(evt.timestamp)}` : ''}
                              </div>
                              <pre className="rounded-control bg-panel border border-line-subtle p-2 font-mono text-[11px] text-ink overflow-x-auto">
                                {JSON.stringify(evt.argsRedacted ?? {}, null, 2)}
                              </pre>
                            </div>
                          </details>
                        </li>
                      );
                    })}
                  </ol>
                )}
              </>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}
