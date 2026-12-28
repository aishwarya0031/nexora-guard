'use client';

import React, { useMemo } from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, CheckCircle2, Clock, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api } from '@/lib/api';
import type { ApprovalRecord, AuditEntry, MetricsSnapshot } from '@/lib/types';
import { cn, decisionTone, formatRelative, isAdminAuditDecision, timeRangeToSince } from '@/lib/utils';
import { Badge, Card, Skeleton } from '@/components/ui/primitives';
import { useAppSession } from '@/components/app/AppContext';
import { QueryError } from '@/components/app/QueryError';

export default function OverviewPage() {
  const { session, liveEvents, streamStatus, timeRange } = useAppSession();
  const activeTenantId = session.activeTenant?.id ?? '';
  const sinceIso = useMemo(() => timeRangeToSince(timeRange), [timeRange]);

  const {
    data: metrics,
    isLoading: metricsLoading,
    isError: metricsIsError,
    error: metricsError,
    refetch: refetchMetrics,
    isFetching: metricsFetching,
  } = useQuery({
    queryKey: ['metrics', activeTenantId, timeRange],
    queryFn: () => {
      const qs = sinceIso ? `?since=${encodeURIComponent(sinceIso)}` : '';
      return api<MetricsSnapshot>(`/api/metrics${qs}`);
    },
    refetchInterval: 15_000,
  });

  const {
    data: auditData,
    isLoading: auditLoading,
    isError: auditIsError,
    error: auditError,
    refetch: refetchAudit,
    isFetching: auditFetching,
  } = useQuery({
    queryKey: ['audit', activeTenantId, 100, timeRange],
    queryFn: () => {
      const qs = new URLSearchParams({ limit: '100' });
      if (sinceIso) qs.set('since', sinceIso);
      return api<{ entries: AuditEntry[] }>(`/api/audit?${qs.toString()}`);
    },
    refetchInterval: 20_000,
  });

  const {
    data: approvalsData,
    isLoading: approvalsLoading,
    isError: approvalsIsError,
    error: approvalsError,
    refetch: refetchApprovals,
    isFetching: approvalsFetching,
  } = useQuery({
    queryKey: ['approvals', activeTenantId, 'pending'],
    queryFn: () => api<{ approvals: ApprovalRecord[] }>('/api/approvals?status=pending'),
  });

  const entries = useMemo(() => auditData?.entries ?? [], [auditData]);

  const breakdownData = useMemo(
    () => [
      { name: 'Allowed', value: (metrics?.allowed ?? 0) + (metrics?.approvedAndExecuted ?? 0), fill: '#2DE2B1' },
      { name: 'Pending', value: metrics?.pendingApproval ?? 0, fill: '#F5B544' },
      { name: 'Denied', value: metrics?.denied ?? 0, fill: '#FF5C6C' },
      { name: 'Quarantined', value: metrics?.blockedGuardrail ?? 0, fill: '#FF5C6C' },
      { name: 'Rate limit', value: metrics?.rateLimited ?? 0, fill: '#F5B544' },
    ],
    [metrics]
  );

  // Risk heatmap: agentId × serverId.toolName
  const heatmap = useMemo(() => {
    const agents = new Set<string>();
    const tools = new Set<string>();
    const counts = new Map<string, { total: number; blocked: number; review: number }>();
    for (const e of entries) {
      if (!e.agentId || !e.toolName) continue;
      if (e.serverId === 'gateway-admin' || isAdminAuditDecision(e.decision)) continue;
      const toolKey = `${e.serverId}.${e.toolName}`;
      agents.add(e.agentId);
      tools.add(toolKey);
      const k = `${e.agentId}::${toolKey}`;
      const cur = counts.get(k) ?? { total: 0, blocked: 0, review: 0 };
      cur.total += 1;
      const tone = decisionTone(e.decision);
      if (tone === 'block') cur.blocked += 1;
      if (tone === 'review') cur.review += 1;
      counts.set(k, cur);
    }
    return {
      agents: Array.from(agents).slice(0, 6),
      tools: Array.from(tools).slice(0, 6),
      counts,
    };
  }, [entries]);

  const pendingCount = approvalsData?.approvals?.length ?? 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Security Overview</h1>
          <p className="mt-1 text-sm text-muted">
            Live tool-call enforcement metrics, latency percentiles, and tenant-scoped decisions.
          </p>
        </div>
        <Badge tone={streamStatus === 'live' ? 'allow' : streamStatus === 'connecting' ? 'review' : 'block'}>
          SSE {streamStatus}
        </Badge>
      </div>

      {/* KPI cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {metricsLoading && !metricsIsError ? (
          <>
            <Skeleton className="h-28" />
            <Skeleton className="h-28" />
            <Skeleton className="h-28" />
            <Skeleton className="h-28" />
          </>
        ) : metricsIsError ? (
          <div className="sm:col-span-2 lg:col-span-4">
            <QueryError
              title="Failed to load gateway metrics"
              error={metricsError}
              onRetry={() => refetchMetrics()}
              isRetrying={metricsFetching}
            />
          </div>
        ) : (
          <>
            <Card className="space-y-2">
              <div className="flex items-center justify-between text-xs text-muted">
                <span>Total tool calls</span>
                <ShieldCheck className="h-4 w-4 text-allow" />
              </div>
              <div className="font-mono text-2xl font-semibold">{metrics?.totalCalls ?? 0}</div>
              <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-muted font-mono">
                <span className="text-allow">allow {(metrics?.allowed ?? 0) + (metrics?.approvedAndExecuted ?? 0)}</span>
                <span className="text-block">deny {metrics?.denied ?? 0}</span>
                {(metrics?.blockedGuardrail ?? 0) > 0 && (
                  <span className="text-block">quarantined {metrics?.blockedGuardrail}</span>
                )}
              </div>
            </Card>
            <Card className="space-y-2">
              <div className="flex items-center justify-between text-xs text-muted">
                <span>Pending approvals</span>
                <Clock className="h-4 w-4 text-review" />
              </div>
              {approvalsIsError ? (
                <QueryError
                  compact
                  title="Unavailable"
                  error={approvalsError}
                  onRetry={() => refetchApprovals()}
                  isRetrying={approvalsFetching}
                />
              ) : (
                <>
                  <div className="font-mono text-2xl font-semibold text-review">
                    {approvalsLoading ? '…' : pendingCount}
                  </div>
                  <Link href="/app/approvals" className="inline-flex items-center gap-1 text-xs text-review hover:underline">
                    Review inbox <ArrowRight className="h-3 w-3" />
                  </Link>
                </>
              )}
            </Card>
            <Card className="space-y-2">
              <div className="flex items-center justify-between text-xs text-muted">
                <span>Blocked / quarantined</span>
                <ShieldAlert className="h-4 w-4 text-block" />
              </div>
              <div className="font-mono text-2xl font-semibold text-block">
                {(metrics?.blockedGuardrail ?? 0) + (metrics?.denied ?? 0)}
              </div>
              <div className="text-xs text-muted font-mono">
                {metrics?.totalRedactions ?? 0}{' '}
                {(metrics?.totalRedactions ?? 0) === 1 ? 'redaction' : 'redactions'} applied
              </div>
            </Card>
            <Card className="space-y-2">
              <div className="flex items-center justify-between text-xs text-muted">
                <span>Gateway latency</span>
                <CheckCircle2 className="h-4 w-4 text-muted" />
              </div>
              <div className="font-mono text-2xl font-semibold">
                {metrics?.latencyMs?.p50?.toFixed(1) ?? '0.0'}
                <span className="text-xs font-normal text-muted ml-1">ms p50</span>
              </div>
              <div className="text-xs text-muted font-mono">
                p95 {metrics?.latencyMs?.p95?.toFixed(1) ?? '0.0'}ms · p99{' '}
                {metrics?.latencyMs?.p99?.toFixed(1) ?? '0.0'}ms
              </div>
            </Card>
          </>
        )}
      </div>

      {/* Decision chart + Live feed */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card className="lg:col-span-2 flex flex-col">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-sm font-semibold">Decision breakdown (tenant-scoped)</h2>
            <span className="font-mono text-[11px] text-muted">
              /api/metrics · {timeRange}
            </span>
          </div>
          <div className="h-64 w-full">
            {metricsIsError ? (
              <div className="flex h-full items-center justify-center">
                <QueryError
                  title="Decision breakdown unavailable"
                  error={metricsError}
                  onRetry={() => refetchMetrics()}
                  isRetrying={metricsFetching}
                  className="w-full"
                />
              </div>
            ) : metricsLoading ? (
              <Skeleton className="h-full w-full" />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={breakdownData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid stroke="#2B3A4A" strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="name" stroke="#8FA3B5" tick={{ fontSize: 11 }} />
                  <YAxis stroke="#8FA3B5" tick={{ fontSize: 11 }} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0B1118',
                      borderColor: '#2B3A4A',
                      borderRadius: '6px',
                      fontSize: '12px',
                      color: '#EAF2F8',
                    }}
                  />
                  <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                    {breakdownData.map((entry, idx) => (
                      <Cell key={idx} fill={entry.fill} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </Card>

        <Card className="flex flex-col">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold">Live stream</h2>
            <Link href="/app/activity" className="text-xs text-allow hover:underline">
              View all
            </Link>
          </div>
          {liveEvents.length === 0 ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center py-10 text-xs text-muted">
              <p>Waiting for live events on <code className="font-mono">/v1/events</code>.</p>
              <p className="mt-1">Tool calls and approval updates appear here immediately.</p>
            </div>
          ) : (
            <ul className="space-y-2 max-h-64 overflow-y-auto pr-1">
              {liveEvents.slice(0, 10).map((evt, i) => {
                const label = evt.decision || evt.status || evt.type;
                return (
                  <li
                    key={`${evt.id}-${i}`}
                    className="rounded-md border border-line/70 bg-bg px-2.5 py-2 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono truncate text-ink">
                        {evt.serverId && evt.toolName ? `${evt.serverId}.${evt.toolName}` : evt.type}
                      </span>
                      <Badge tone={decisionTone(label)}>{label}</Badge>
                    </div>
                    <div className="mt-1 flex justify-between font-mono text-[10px] text-muted">
                      <span>{evt.agentId || 'system'}</span>
                      <span>{formatRelative(evt.ts)}</span>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </Card>
      </div>

      {/* Risk Heatmap */}
      <Card>
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold">Agent × Tool Risk Heatmap</h2>
            <p className="text-xs text-muted">Computed from the latest 100 audit entries.</p>
          </div>
          <Link href="/app/audit" className="text-xs text-allow hover:underline">
            Inspect audit log
          </Link>
        </div>
        {auditLoading ? (
          <Skeleton className="h-36 w-full" />
        ) : auditIsError ? (
          <QueryError
            title="Failed to load audit entries for heatmap"
            error={auditError}
            onRetry={() => refetchAudit()}
            isRetrying={auditFetching}
          />
        ) : heatmap.agents.length === 0 || heatmap.tools.length === 0 ? (
          <p className="text-xs text-muted py-8 text-center">No recent audit entries to plot yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs border-separate border-spacing-1">
              <thead>
                <tr>
                  <th className="text-left font-mono text-muted font-normal px-2 py-1">Agent</th>
                  {heatmap.tools.map((tool) => (
                    <th key={tool} className="text-left font-mono text-muted font-normal px-2 py-1 whitespace-nowrap">
                      {tool}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {heatmap.agents.map((agent) => (
                  <tr key={agent}>
                    <td className="font-mono text-ink px-2 py-1.5 whitespace-nowrap">{agent}</td>
                    {heatmap.tools.map((tool) => {
                      const cell = heatmap.counts.get(`${agent}::${tool}`);
                      if (!cell) {
                        return (
                          <td key={tool} className="rounded bg-bg/60 border border-line/40 px-2 py-1.5 text-center text-muted/40 font-mono">
                            ·
                          </td>
                        );
                      }
                      const tone =
                        cell.blocked > 0
                          ? 'bg-block/20 border-block/40 text-block'
                          : cell.review > 0
                            ? 'bg-review/20 border-review/40 text-review'
                            : 'bg-allow/15 border-allow/40 text-allow';
                      return (
                        <td
                          key={tool}
                          className={cn('rounded border px-2 py-1.5 text-center font-mono', tone)}
                          title={`${cell.total} calls, ${cell.blocked} blocked, ${cell.review} pending`}
                        >
                          {cell.total}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
