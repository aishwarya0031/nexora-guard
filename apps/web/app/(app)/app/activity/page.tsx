'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, Pause, X } from 'lucide-react';
import { api } from '@/lib/api';
import type { AuditEntry } from '@/lib/types';
import { cn, decisionTone, formatRelative, timeRangeToSince } from '@/lib/utils';
import { Badge, Button, Card, Input, Skeleton } from '@/components/ui/primitives';
import { CopyButton } from '@/components/ui/CopyButton';
import { Drawer } from '@/components/ui/Drawer';
import { EmptyState } from '@/components/ui/EmptyState';
import { PageHeader } from '@/components/ui/PageHeader';
import { useToast } from '@/components/Providers';
import { useAppSession } from '@/components/app/AppContext';
import { QueryError } from '@/components/app/QueryError';

export default function ActivityPage() {
  const { pushToast } = useToast();
  const { session, liveEvents, streamStatus, timeRange } = useAppSession();
  const activeTenantId = session.activeTenant?.id ?? '';
  const sinceIso = useMemo(() => timeRangeToSince(timeRange), [timeRange]);
  const [decisionFilter, setDecisionFilter] = useState('');
  const [search, setSearch] = useState('');
  const [selectedEvent, setSelectedEvent] = useState<AuditEntry | null>(null);
  const [isTableHovered, setIsTableHovered] = useState(false);
  const [frozenEntries, setFrozenEntries] = useState<AuditEntry[] | null>(null);
  const [newRowIds, setNewRowIds] = useState<Set<string>>(() => new Set());
  const seenIdsRef = useRef<Set<string>>(new Set());
  const hasLoadedOnceRef = useRef(false);

  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['audit', activeTenantId, 200, decisionFilter, timeRange],
    queryFn: () => {
      const qs = new URLSearchParams({ limit: '200' });
      if (decisionFilter) qs.set('decision', decisionFilter);
      if (sinceIso) qs.set('since', sinceIso);
      return api<{ entries: AuditEntry[] }>(`/api/audit?${qs.toString()}`);
    },
    refetchInterval: 15_000,
  });

  // Reset seen/frozen state cleanly on tenant or filter changes.
  useEffect(() => {
    setFrozenEntries(null);
    setNewRowIds(new Set());
    seenIdsRef.current = new Set();
    hasLoadedOnceRef.current = false;
  }, [activeTenantId, decisionFilter, timeRange]);

  // Freeze table rows while hovering so incoming polls do not shift rows under the cursor.
  useEffect(() => {
    const incoming = data?.entries;
    if (!incoming) return;
    if (isTableHovered) {
      setFrozenEntries((prev) => prev ?? incoming);
      return;
    }
    setFrozenEntries(null);
    if (!hasLoadedOnceRef.current) {
      seenIdsRef.current = new Set(incoming.map((e) => e.id));
      hasLoadedOnceRef.current = true;
      return;
    }
    const arrived = incoming.filter((e) => !seenIdsRef.current.has(e.id)).map((e) => e.id);
    if (arrived.length > 0) {
      arrived.forEach((id) => seenIdsRef.current.add(id));
      setNewRowIds(new Set(arrived));
      const t = window.setTimeout(() => setNewRowIds(new Set()), 900);
      return () => window.clearTimeout(t);
    }
  }, [data?.entries, isTableHovered]);

  const effectiveEntries = useMemo(
    () => frozenEntries ?? data?.entries ?? [],
    [frozenEntries, data?.entries]
  );
  const pausedUpdateCount =
    isTableHovered && frozenEntries && data?.entries
      ? Math.max(0, data.entries.length - frozenEntries.length) +
        data.entries.filter((e) => !frozenEntries.some((f) => f.id === e.id)).length
      : 0;

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = effectiveEntries;
    if (!q) return list;
    return list.filter(
      (e) =>
        e.agentId?.toLowerCase().includes(q) ||
        e.toolName?.toLowerCase().includes(q) ||
        e.serverId?.toLowerCase().includes(q) ||
        e.sessionId?.toLowerCase().includes(q)
    );
  }, [effectiveEntries, search]);

  const hasFilters = Boolean(search.trim() || decisionFilter);
  const streamLabel =
    streamStatus === 'live' ? 'Live' : streamStatus === 'connecting' ? 'Connecting' : 'Reconnecting';
  const streamTone =
    streamStatus === 'live' ? 'allow' : streamStatus === 'connecting' ? 'review' : 'block';

  function clearFilters() {
    setSearch('');
    setDecisionFilter('');
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Live Activity"
        description="Real-time decision stream plus the latest 200 persisted audit events."
        actions={
          <Badge tone={streamTone}>
            <span className="inline-flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className={cn(
                  'h-1.5 w-1.5 rounded-full',
                  streamStatus === 'live' && 'bg-allow',
                  streamStatus === 'connecting' && 'bg-review animate-pulse motion-reduce:animate-none',
                  streamStatus === 'reconnecting' && 'bg-block animate-pulse motion-reduce:animate-none'
                )}
              />
              {streamLabel} · {liveEvents.length} buffered
            </span>
          </Badge>
        }
      />

      <Card className="flex flex-wrap gap-3 items-center">
        <div className="flex-1 min-w-[200px]">
          <Input
            aria-label="Filter by agent, tool, or session"
            placeholder="Filter by agent, tool, server, or session..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <select
          aria-label="Filter by decision"
          value={decisionFilter}
          onChange={(e) => setDecisionFilter(e.target.value)}
          className="min-h-[38px] rounded-control border border-line-control bg-bg px-3 py-2 text-sm text-ink focus:border-ink focus:outline-none"
        >
          <option value="">All decisions</option>
          <option value="allowed">allowed</option>
          <option value="denied">denied</option>
          <option value="pending_approval">pending_approval</option>
          <option value="approved_and_executed">approved_and_executed</option>
          <option value="blocked_guardrail">blocked_guardrail</option>
          <option value="rate_limited">rate_limited</option>
        </select>
        {hasFilters && (
          <Button variant="ghost" size="sm" onClick={clearFilters} className="min-h-[38px]">
            <X className="h-3.5 w-3.5" aria-hidden="true" />
            Clear filters
          </Button>
        )}
      </Card>

      {isLoading ? (
        <Skeleton className="h-72 w-full rounded-card" />
      ) : isError ? (
        <QueryError
          title="Failed to load activity"
          error={error}
          onRetry={() => refetch()}
          isRetrying={isFetching}
        />
      ) : rows.length === 0 ? (
        <EmptyState
          icon={<Activity className="h-5 w-5" />}
          title={hasFilters ? 'No matching events found' : 'No activity recorded yet'}
          description={
            hasFilters
              ? 'Try clearing or adjusting your search query and decision filter.'
              : 'Tool-call decisions and guardrail events appear here as agents interact with the gateway.'
          }
          action={
            hasFilters ? (
              <Button variant="secondary" size="sm" onClick={clearFilters}>
                Clear filters
              </Button>
            ) : undefined
          }
        />
      ) : (
        <Card className="p-0 overflow-hidden">
          {isTableHovered && pausedUpdateCount > 0 && (
            <div
              role="status"
              className="flex items-center gap-2 border-b border-line-subtle bg-raised px-3 py-1.5 text-[11px] text-muted"
            >
              <Pause className="h-3 w-3 shrink-0 text-review" aria-hidden="true" />
              <span>Updates paused while hovering — move cursor off table to apply new rows.</span>
            </div>
          )}
          <div
            className="overflow-x-auto max-h-[640px] overflow-y-auto"
            onMouseEnter={() => setIsTableHovered(true)}
            onMouseLeave={() => setIsTableHovered(false)}
          >
            <table className="w-full text-xs">
              <thead className="sticky top-0 z-10 border-b border-line bg-panel text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2.5 text-left font-medium">When</th>
                  <th scope="col" className="px-3 py-2.5 text-left font-medium">Agent</th>
                  <th scope="col" className="px-3 py-2.5 text-left font-medium">Tool</th>
                  <th scope="col" className="px-3 py-2.5 text-left font-medium">Decision</th>
                  <th scope="col" className="px-3 py-2.5 text-left font-medium">Risk</th>
                  <th scope="col" className="px-3 py-2.5 text-right font-medium">Latency</th>
                  <th scope="col" className="px-3 py-2.5 text-right font-medium">Redactions</th>
                  <th scope="col" className="px-3 py-2.5 text-right font-medium">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle">
                {rows.map((e) => {
                  const isFresh = newRowIds.has(e.id);
                  const tone = decisionTone(e.decision);
                  return (
                  <tr
                    key={e.id}
                    onClick={() => setSelectedEvent(e)}
                    className={cn(
                      'cursor-pointer transition-colors hover:bg-raised/60',
                      isFresh && 'motion-safe:animate-row-enter',
                      isFresh && tone === 'allow' && 'bg-allow/10',
                      isFresh && tone === 'review' && 'bg-review/10',
                      isFresh && tone === 'block' && 'bg-block/10'
                    )}
                  >
                    <td className="px-3 py-2.5 font-mono text-muted whitespace-nowrap">
                      {formatRelative(e.timestamp)}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-ink whitespace-nowrap">{e.agentId}</td>
                    <td className="px-3 py-2.5 font-mono text-ink whitespace-nowrap">
                      {e.serverId}.{e.toolName}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <Badge tone={decisionTone(e.decision)}>{e.decision}</Badge>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-muted whitespace-nowrap">{e.riskLevel}</td>
                    <td className="px-3 py-2.5 font-mono tabular-nums text-right text-muted whitespace-nowrap">
                      {e.latencyMs?.toFixed(1)}ms
                    </td>
                    <td className="px-3 py-2.5 font-mono tabular-nums text-right text-muted whitespace-nowrap">
                      {e.redactions?.count ?? 0}
                    </td>
                    <td className="px-3 py-2.5 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={(ev) => {
                          ev.stopPropagation();
                          setSelectedEvent(e);
                        }}
                        className="rounded-control px-2 py-1 text-[11px] font-medium text-allow hover:bg-allow/10"
                        aria-label={`Inspect event ${e.seq} for ${e.serverId}.${e.toolName}`}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      <Drawer
        open={Boolean(selectedEvent)}
        onClose={() => setSelectedEvent(null)}
        title={selectedEvent ? `${selectedEvent.serverId}.${selectedEvent.toolName}` : 'Event detail'}
        description={selectedEvent ? `Redacted audit record #${selectedEvent.seq}` : undefined}
        size="md"
      >
        {selectedEvent && (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={decisionTone(selectedEvent.decision)}>{selectedEvent.decision}</Badge>
              <Badge tone={selectedEvent.riskLevel === 'critical' || selectedEvent.riskLevel === 'high' ? 'block' : 'muted'}>
                {selectedEvent.riskLevel}
              </Badge>
              <span className="font-mono text-muted">
                {new Date(selectedEvent.timestamp).toLocaleString()}
              </span>
            </div>

            <dl className="grid grid-cols-2 gap-3">
              <div className="col-span-2 rounded-control border border-line-subtle bg-bg p-3">
                <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">Reason</dt>
                <dd className="mt-1 text-ink">{selectedEvent.reason || '—'}</dd>
              </div>
              <div className="rounded-control border border-line-subtle bg-bg p-3">
                <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">Agent</dt>
                <dd className="mt-1 font-mono text-ink break-all">{selectedEvent.agentId}</dd>
              </div>
              <div className="rounded-control border border-line-subtle bg-bg p-3">
                <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">Latency</dt>
                <dd className="mt-1 font-mono tabular-nums text-ink">{selectedEvent.latencyMs?.toFixed(1)}ms</dd>
              </div>
              <div className="col-span-2 rounded-control border border-line-subtle bg-bg p-3">
                <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">Session</dt>
                <dd className="mt-1 flex flex-wrap items-center justify-between gap-2">
                  <span className="min-w-0 flex-1 font-mono text-ink break-all">{selectedEvent.sessionId}</span>
                  <CopyButton
                    value={selectedEvent.sessionId}
                    label="Copy session"
                    copiedLabel="Copied"
                    variant="ghost"
                    size="sm"
                    className="h-7 shrink-0 px-2 text-[11px]"
                    onCopied={() => pushToast('Session ID copied', 'allow')}
                  />
                </dd>
              </div>
              <div className="col-span-2 rounded-control border border-line-subtle bg-bg p-3">
                <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">Redactions (redacted summary only)</dt>
                <dd className="mt-1 font-mono text-ink">
                  {selectedEvent.redactions?.count ?? 0} total
                  {selectedEvent.redactions?.categories && Object.keys(selectedEvent.redactions.categories).length > 0 && (
                    <span className="ml-2 text-muted">
                      ({Object.entries(selectedEvent.redactions.categories).map(([k, v]) => `${k}: ${v}`).join(', ')})
                    </span>
                  )}
                </dd>
              </div>
              <div className="col-span-2 rounded-control border border-line-subtle bg-bg p-3">
                <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">Entry hash</dt>
                <dd className="mt-1 flex flex-wrap items-center justify-between gap-2">
                  <span className="min-w-0 flex-1 font-mono text-ink break-all">{selectedEvent.entryHash}</span>
                  <CopyButton
                    value={selectedEvent.entryHash}
                    label="Copy hash"
                    copiedLabel="Copied"
                    variant="ghost"
                    size="sm"
                    className="h-7 shrink-0 px-2 text-[11px]"
                    onCopied={() => pushToast('Entry hash copied', 'allow')}
                  />
                </dd>
              </div>
            </dl>
          </div>
        )}
      </Drawer>
    </div>
  );
}
