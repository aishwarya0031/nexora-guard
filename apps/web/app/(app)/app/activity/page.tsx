'use client';

import React, { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import type { AuditEntry } from '@/lib/types';
import { decisionTone, formatRelative, timeRangeToSince } from '@/lib/utils';
import { Badge, Card, Input, Skeleton } from '@/components/ui/primitives';
import { useAppSession } from '@/components/app/AppContext';

export default function ActivityPage() {
  const { session, liveEvents, streamStatus, timeRange } = useAppSession();
  const activeTenantId = session.activeTenant?.id ?? '';
  const sinceIso = useMemo(() => timeRangeToSince(timeRange), [timeRange]);
  const [decisionFilter, setDecisionFilter] = useState('');
  const [search, setSearch] = useState('');

  const { data, isLoading, error } = useQuery({
    queryKey: ['audit', activeTenantId, 200, decisionFilter, timeRange],
    queryFn: () => {
      const qs = new URLSearchParams({ limit: '200' });
      if (decisionFilter) qs.set('decision', decisionFilter);
      if (sinceIso) qs.set('since', sinceIso);
      return api<{ entries: AuditEntry[] }>(`/api/audit?${qs.toString()}`);
    },
    refetchInterval: 15_000,
  });

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = data?.entries ?? [];
    if (!q) return list;
    return list.filter(
      (e) =>
        e.agentId?.toLowerCase().includes(q) ||
        e.toolName?.toLowerCase().includes(q) ||
        e.serverId?.toLowerCase().includes(q) ||
        e.sessionId?.toLowerCase().includes(q)
    );
  }, [data, search]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Live Activity</h1>
          <p className="mt-1 text-sm text-muted">
            Real-time decision stream plus the latest 200 persisted audit events.
          </p>
        </div>
        <Badge tone={streamStatus === 'live' ? 'allow' : 'review'}>
          SSE {streamStatus} · {liveEvents.length} buffered
        </Badge>
      </div>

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
          className="rounded-md border border-line bg-bg px-3 py-2 text-sm text-ink focus:border-allow focus:outline-none"
        >
          <option value="">All decisions</option>
          <option value="allowed">allowed</option>
          <option value="denied">denied</option>
          <option value="pending_approval">pending_approval</option>
          <option value="approved_and_executed">approved_and_executed</option>
          <option value="blocked_guardrail">blocked_guardrail</option>
          <option value="rate_limited">rate_limited</option>
        </select>
      </Card>

      {isLoading ? (
        <Skeleton className="h-72 w-full" />
      ) : error ? (
        <Card className="p-6 text-sm text-block border-block/40">
          Failed to load activity: {error instanceof Error ? error.message : 'Unknown error'}
        </Card>
      ) : (
        <Card className="p-0 overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="border-b border-line bg-bg/60 text-muted">
                <tr>
                  <th className="px-3 py-2.5 text-left font-medium">When</th>
                  <th className="px-3 py-2.5 text-left font-medium">Agent</th>
                  <th className="px-3 py-2.5 text-left font-medium">Tool</th>
                  <th className="px-3 py-2.5 text-left font-medium">Decision</th>
                  <th className="px-3 py-2.5 text-left font-medium">Risk</th>
                  <th className="px-3 py-2.5 text-right font-medium">Latency</th>
                  <th className="px-3 py-2.5 text-right font-medium">Redactions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {rows.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-3 py-10 text-center text-muted">
                      No matching events found.
                    </td>
                  </tr>
                ) : (
                  rows.map((e) => (
                    <tr key={e.id} className="hover:bg-bg/40">
                      <td className="px-3 py-2 font-mono text-muted whitespace-nowrap">
                        {formatRelative(e.timestamp)}
                      </td>
                      <td className="px-3 py-2 font-mono text-ink whitespace-nowrap">{e.agentId}</td>
                      <td className="px-3 py-2 font-mono text-ink whitespace-nowrap">
                        {e.serverId}.{e.toolName}
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap">
                        <Badge tone={decisionTone(e.decision)}>{e.decision}</Badge>
                      </td>
                      <td className="px-3 py-2 font-mono text-muted whitespace-nowrap">{e.riskLevel}</td>
                      <td className="px-3 py-2 font-mono text-right text-muted whitespace-nowrap">
                        {e.latencyMs?.toFixed(1)}ms
                      </td>
                      <td className="px-3 py-2 font-mono text-right text-muted whitespace-nowrap">
                        {e.redactions?.count ?? 0}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
