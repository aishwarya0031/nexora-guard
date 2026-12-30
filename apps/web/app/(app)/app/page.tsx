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
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { api } from '@/lib/api';
import type { ApprovalRecord, AuditEntry, MetricsSnapshot } from '@/lib/types';
import { cn, decisionTone, formatRelative, isAdminAuditDecision, timeRangeToSince } from '@/lib/utils';
import { Badge, Card, Skeleton } from '@/components/ui/primitives';
import { EmptyState } from '@/components/ui/EmptyState';
import { PageHeader } from '@/components/ui/PageHeader';
import { StatCard } from '@/components/ui/StatCard';
import { useAppSession, type TimeRangeKey } from '@/components/app/AppContext';
import { QueryError } from '@/components/app/QueryError';

const TIME_RANGE_LABEL: Record<TimeRangeKey, string> = {
  '15m': 'Last 15m',
  '1h': 'Last 1h',
  '24h': 'Last 24h',
  '7d': 'Last 7d',
  all: 'All time',
};

const HEATMAP_CAP = 6;

interface DecisionRow {
  key: string;
  name: string;
  value: number;
  pct: number;
  fill: string;
  dotClass: string;
  textClass: string;
}

export default function OverviewPage() {
  const { session, liveEvents, streamStatus, timeRange } = useAppSession();
  const activeTenantId = session.activeTenant?.id ?? '';
  const sinceIso = useMemo(() => timeRangeToSince(timeRange), [timeRange]);
  const windowLabel = TIME_RANGE_LABEL[timeRange];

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

  const breakdownRows = useMemo<DecisionRow[]>(() => {
    const allowed = (metrics?.allowed ?? 0) + (metrics?.approvedAndExecuted ?? 0);
    const pending = metrics?.pendingApproval ?? 0;
    const denied = metrics?.denied ?? 0;
    const quarantined = metrics?.blockedGuardrail ?? 0;
    const rateLimited = metrics?.rateLimited ?? 0;
    const sum = allowed + pending + denied + quarantined + rateLimited;
    const pctOf = (v: number) => (sum > 0 ? Math.round((v / sum) * 1000) / 10 : 0);

    return [
      {
        key: 'allowed',
        name: 'Allowed',
        value: allowed,
        pct: pctOf(allowed),
        fill: '#2DE2B1',
        dotClass: 'bg-allow',
        textClass: 'text-allow',
      },
      {
        key: 'pending',
        name: 'Pending approval',
        value: pending,
        pct: pctOf(pending),
        fill: '#F5B544',
        dotClass: 'bg-review',
        textClass: 'text-review',
      },
      {
        key: 'denied',
        name: 'Denied',
        value: denied,
        pct: pctOf(denied),
        fill: '#FF5C6C',
        dotClass: 'bg-block',
        textClass: 'text-block',
      },
      {
        key: 'quarantined',
        name: 'Quarantined',
        value: quarantined,
        pct: pctOf(quarantined),
        fill: '#FF5C6C',
        dotClass: 'bg-block',
        textClass: 'text-block',
      },
      {
        key: 'rate_limit',
        name: 'Rate limited',
        value: rateLimited,
        pct: pctOf(rateLimited),
        fill: '#F5B544',
        dotClass: 'bg-review',
        textClass: 'text-review',
      },
    ];
  }, [metrics]);

  const breakdownTotal = useMemo(
    () => breakdownRows.reduce((acc, row) => acc + row.value, 0),
    [breakdownRows]
  );

  // Risk heatmap: agentId × serverId.toolName, sorted by descending call volume and capped at 6 × 6.
  const heatmap = useMemo(() => {
    const agentTotals = new Map<string, number>();
    const toolTotals = new Map<string, number>();
    const counts = new Map<string, { total: number; blocked: number; review: number }>();

    for (const e of entries) {
      if (!e.agentId || !e.toolName) continue;
      if (e.serverId === 'gateway-admin' || isAdminAuditDecision(e.decision)) continue;
      const toolKey = `${e.serverId}.${e.toolName}`;
      agentTotals.set(e.agentId, (agentTotals.get(e.agentId) ?? 0) + 1);
      toolTotals.set(toolKey, (toolTotals.get(toolKey) ?? 0) + 1);
      const k = `${e.agentId}::${toolKey}`;
      const cur = counts.get(k) ?? { total: 0, blocked: 0, review: 0 };
      cur.total += 1;
      const tone = decisionTone(e.decision);
      if (tone === 'block') cur.blocked += 1;
      if (tone === 'review') cur.review += 1;
      counts.set(k, cur);
    }

    const sortedAgents = Array.from(agentTotals.entries())
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([name]) => name);
    const sortedTools = Array.from(toolTotals.entries())
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([name]) => name);

    return {
      agents: sortedAgents.slice(0, HEATMAP_CAP),
      tools: sortedTools.slice(0, HEATMAP_CAP),
      totalAgents: sortedAgents.length,
      totalTools: sortedTools.length,
      scannedEntries: entries.length,
      counts,
    };
  }, [entries]);

  const pendingCount = approvalsData?.approvals?.length ?? 0;
  const quarantinedCount = metrics?.blockedGuardrail ?? 0;
  const rateLimitedCount = metrics?.rateLimited ?? 0;

  const attentionItems = useMemo(() => {
    const items: Array<{
      id: string;
      tone: 'review' | 'block';
      label: string;
      href: string;
      cta: string;
    }> = [];
    if (!approvalsLoading && !approvalsIsError && pendingCount > 0) {
      items.push({
        id: 'pending-approvals',
        tone: 'review',
        label: `${pendingCount} pending ${pendingCount === 1 ? 'approval' : 'approvals'} awaiting review`,
        href: '/app/approvals',
        cta: 'Review inbox',
      });
    }
    if (!metricsLoading && !metricsIsError && quarantinedCount > 0) {
      items.push({
        id: 'quarantined',
        tone: 'block',
        label: `${quarantinedCount} quarantined ${quarantinedCount === 1 ? 'response' : 'responses'} blocked by output guardrails`,
        href: '/app/activity',
        cta: 'Inspect activity',
      });
    }
    if (!metricsLoading && !metricsIsError && rateLimitedCount > 0) {
      items.push({
        id: 'rate-limited',
        tone: 'review',
        label: `${rateLimitedCount} rate-limited ${rateLimitedCount === 1 ? 'call' : 'calls'} in ${windowLabel.toLowerCase()}`,
        href: '/app/activity',
        cta: 'Inspect limits',
      });
    }
    return items;
  }, [
    approvalsIsError,
    approvalsLoading,
    metricsIsError,
    metricsLoading,
    pendingCount,
    quarantinedCount,
    rateLimitedCount,
    windowLabel,
  ]);

  const hasBlockAttention = attentionItems.some((item) => item.tone === 'block');
  const hasAttentionError = metricsIsError || approvalsIsError;
  const attentionErrorNote =
    metricsIsError && approvalsIsError
      ? 'Alert counts are unavailable because metrics and approvals could not be loaded.'
      : metricsIsError
        ? 'Some alert counts are unavailable because metrics could not be loaded.'
        : approvalsIsError
          ? 'Pending approval counts are unavailable because approvals could not be loaded.'
          : null;

  const streamLabel =
    streamStatus === 'live' ? 'Live' : streamStatus === 'connecting' ? 'Connecting' : 'Reconnecting';
  const streamTone =
    streamStatus === 'live' ? 'allow' : streamStatus === 'connecting' ? 'review' : 'block';

  const heatmapCapped = heatmap.totalAgents > HEATMAP_CAP || heatmap.totalTools > HEATMAP_CAP;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Overview"
        description="Tool-call enforcement metrics, latency percentiles, and tenant-scoped decisions."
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
              {streamLabel}
            </span>
          </Badge>
        }
      />

      {/* Needs attention strip */}
      <section aria-label="Needs attention">
        {(metricsLoading || approvalsLoading) && !hasAttentionError ? (
          <Skeleton className="h-14 w-full rounded-card" />
        ) : attentionItems.length > 0 ? (
          <div
            className={cn(
              'rounded-card border px-4 py-3',
              hasBlockAttention
                ? 'border-block/40 bg-block/10'
                : 'border-review/40 bg-review/10'
            )}
          >
            <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-2.5 min-w-0">
                <AlertTriangle
                  className={cn(
                    'mt-0.5 h-4 w-4 shrink-0',
                    hasBlockAttention ? 'text-block' : 'text-review'
                  )}
                  aria-hidden="true"
                />
                <div className="min-w-0">
                  <div className="text-xs font-semibold uppercase tracking-[0.08em] text-ink">
                    Needs attention
                  </div>
                  <ul className="mt-1 space-y-1 text-xs text-ink/90">
                    {attentionItems.map((item) => (
                      <li key={item.id} className="flex flex-wrap items-center gap-x-3 gap-y-1">
                        <span>{item.label}</span>
                        <Link
                          href={item.href}
                          className={cn(
                            'inline-flex min-h-[44px] sm:min-h-[28px] items-center gap-1 font-medium underline underline-offset-2 hover:opacity-85',
                            item.tone === 'block' ? 'text-block' : 'text-review'
                          )}
                        >
                          {item.cta}
                          <ArrowRight className="h-3 w-3" aria-hidden="true" />
                        </Link>
                      </li>
                    ))}
                  </ul>
                  {attentionErrorNote && (
                    <p className="mt-1.5 text-[11px] text-muted">{attentionErrorNote}</p>
                  )}
                </div>
              </div>
            </div>
          </div>
        ) : hasAttentionError ? (
          <div className="flex items-center gap-2.5 rounded-card border border-line bg-panel px-4 py-3 text-xs text-muted">
            <AlertTriangle className="h-4 w-4 shrink-0 text-review" aria-hidden="true" />
            <span>{attentionErrorNote}</span>
          </div>
        ) : (
          <div className="flex items-center gap-2.5 rounded-card border border-line-subtle bg-panel px-4 py-3 text-xs text-muted">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-allow" aria-hidden="true" />
            <span>
              All clear — no pending approvals, quarantined responses, or rate limits in {windowLabel.toLowerCase()}.
            </span>
          </div>
        )}
      </section>

      {/* KPI cards */}
      <section aria-label="Key metrics" className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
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
            <StatCard
              label="Total tool calls"
              value={metrics?.totalCalls ?? 0}
              icon={<ShieldCheck className="h-4 w-4 text-allow" />}
              footer={
                <div className="flex flex-wrap gap-x-3 gap-y-0.5 font-mono">
                  <span className="text-allow">
                    allow {(metrics?.allowed ?? 0) + (metrics?.approvedAndExecuted ?? 0)}
                  </span>
                  <span className="text-block">deny {metrics?.denied ?? 0}</span>
                  {(metrics?.blockedGuardrail ?? 0) > 0 && (
                    <span className="text-block">quarantined {metrics?.blockedGuardrail}</span>
                  )}
                </div>
              }
            />

            <StatCard
              label="Pending approvals"
              tone={pendingCount > 0 ? 'review' : 'default'}
              value={
                approvalsIsError ? (
                  <span className="text-sm font-normal text-block">Unavailable</span>
                ) : approvalsLoading ? (
                  '…'
                ) : (
                  pendingCount
                )
              }
              icon={<Clock className="h-4 w-4 text-review" />}
              footer={
                approvalsIsError ? (
                  <QueryError
                    compact
                    title="Approvals unavailable"
                    error={approvalsError}
                    onRetry={() => refetchApprovals()}
                    isRetrying={approvalsFetching}
                  />
                ) : (
                  <Link
                    href="/app/approvals"
                    className="inline-flex items-center gap-1 text-review hover:underline"
                  >
                    Review inbox <ArrowRight className="h-3 w-3" aria-hidden="true" />
                  </Link>
                )
              }
            />

            <StatCard
              label="Blocked / quarantined"
              tone={(metrics?.blockedGuardrail ?? 0) + (metrics?.denied ?? 0) > 0 ? 'block' : 'default'}
              value={(metrics?.blockedGuardrail ?? 0) + (metrics?.denied ?? 0)}
              icon={<ShieldAlert className="h-4 w-4 text-block" />}
              footer={
                <span className="font-mono">
                  {metrics?.totalRedactions ?? 0}{' '}
                  {(metrics?.totalRedactions ?? 0) === 1 ? 'redaction' : 'redactions'} applied
                </span>
              }
            />

            <StatCard
              label="Gateway latency"
              value={
                <>
                  {metrics?.latencyMs?.p50?.toFixed(1) ?? '0.0'}
                  <span className="ml-1 text-xs font-normal text-muted">ms p50</span>
                </>
              }
              icon={<Activity className="h-4 w-4 text-muted" />}
              footer={
                <span className="font-mono">
                  p95 {metrics?.latencyMs?.p95?.toFixed(1) ?? '0.0'}ms · p99{' '}
                  {metrics?.latencyMs?.p99?.toFixed(1) ?? '0.0'}ms
                </span>
              }
            />
          </>
        )}
      </section>

      {/* Accessible decision breakdown + Live stream */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card className="lg:col-span-2 flex flex-col">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="font-display text-sm font-semibold text-ink">Decision breakdown</h2>
              <p className="mt-0.5 text-xs text-muted">Tenant-scoped tool-call outcomes.</p>
            </div>
            <span className="font-mono text-[11px] text-muted">{windowLabel}</span>
          </div>

          {metricsIsError ? (
            <div className="flex flex-1 items-center justify-center">
              <QueryError
                title="Decision breakdown unavailable"
                error={metricsError}
                onRetry={() => refetchMetrics()}
                isRetrying={metricsFetching}
                className="w-full"
              />
            </div>
          ) : metricsLoading ? (
            <Skeleton className="h-64 w-full" />
          ) : breakdownTotal === 0 ? (
            <EmptyState
              icon={<Activity className="h-4 w-4" />}
              title="No tool calls in this window"
              description={`Once agents send requests through the gateway, decisions for ${windowLabel.toLowerCase()} appear here.`}
            />
          ) : (
            <div className="space-y-4">
              <div className="h-48 w-full" aria-hidden="true">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={breakdownRows}
                    layout="vertical"
                    margin={{ top: 4, right: 20, left: 8, bottom: 0 }}
                  >
                    <CartesianGrid stroke="#1C2835" strokeDasharray="3 3" horizontal={false} />
                    <XAxis
                      type="number"
                      stroke="#8FA3B5"
                      tick={{ fontSize: 11 }}
                      allowDecimals={false}
                    />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={118}
                      stroke="#8FA3B5"
                      tick={{ fontSize: 11 }}
                    />
                    <Tooltip
                      cursor={{ fill: 'rgba(19, 28, 38, 0.7)' }}
                      contentStyle={{
                        backgroundColor: '#0D141C',
                        borderColor: '#56708A',
                        borderRadius: '6px',
                        fontSize: '12px',
                        color: '#EAF2F8',
                      }}
                    />
                    <Bar dataKey="value" radius={[0, 4, 4, 0]} minPointSize={3}>
                      {breakdownRows.map((entry) => (
                        <Cell key={entry.key} fill={entry.fill} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>

              <div className="overflow-x-auto border-t border-line-subtle pt-3">
                <table className="w-full text-xs">
                  <caption className="sr-only">
                    Decision breakdown counts and percentages for {windowLabel}
                  </caption>
                  <thead>
                    <tr className="border-b border-line-subtle text-left font-mono text-[10px] uppercase tracking-[0.08em] text-muted">
                      <th scope="col" className="pb-2 pr-3 font-medium">Outcome</th>
                      <th scope="col" className="pb-2 px-3 text-right font-medium">Count</th>
                      <th scope="col" className="pb-2 pl-3 text-right font-medium">Share</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line-subtle/60">
                    {breakdownRows.map((row) => (
                      <tr key={row.key}>
                        <th scope="row" className="py-1.5 pr-3 text-left font-normal text-ink">
                          <span className="inline-flex items-center gap-2">
                            <span
                              aria-hidden="true"
                              className={cn('h-2 w-2 shrink-0 rounded-full', row.dotClass)}
                            />
                            {row.name}
                          </span>
                        </th>
                        <td
                          className={cn(
                            'py-1.5 px-3 text-right font-mono tabular-nums',
                            row.value > 0 ? row.textClass : 'text-muted'
                          )}
                        >
                          {row.value}
                        </td>
                        <td className="py-1.5 pl-3 text-right font-mono tabular-nums text-muted">
                          {row.pct.toFixed(1)}%
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </Card>

        <Card className="flex flex-col">
          <div className="mb-3 flex items-center justify-between gap-2">
            <h2 className="font-display text-sm font-semibold text-ink">Live stream</h2>
            <Link href="/app/activity" className="text-xs text-allow hover:underline">
              View all
            </Link>
          </div>
          {liveEvents.length === 0 ? (
            <EmptyState
              className="flex-1 py-8"
              icon={<Activity className="h-4 w-4" />}
              title="Waiting for live events"
              description="Tool calls and approval updates appear here as they happen."
            />
          ) : (
            <ul className="space-y-2 max-h-80 overflow-y-auto pr-1">
              {liveEvents.slice(0, 10).map((evt, i) => {
                const label = evt.decision || evt.status || evt.type;
                return (
                  <li
                    key={`${evt.id}-${i}`}
                    className="rounded-control border border-line/70 bg-bg px-2.5 py-2 text-xs"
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
        <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <h2 className="font-display text-sm font-semibold text-ink">Agent × Tool Risk Heatmap</h2>
            <p className="text-xs text-muted">
              {auditLoading || auditIsError
                ? 'Computed from up to the latest 100 audit entries (admin actions excluded).'
                : `Computed from the latest ${heatmap.scannedEntries} audit ${heatmap.scannedEntries === 1 ? 'entry' : 'entries'} (admin actions excluded).`}
              {!auditLoading && !auditIsError && heatmapCapped && (
                <span className="ml-1 text-ink">
                  Showing top {HEATMAP_CAP} of {heatmap.totalAgents} agents and top {HEATMAP_CAP} of{' '}
                  {heatmap.totalTools} tools by call volume.
                </span>
              )}
              {!auditLoading && !auditIsError && !heatmapCapped && heatmap.totalAgents > 0 && heatmap.totalTools > 0 && (
                <span className="ml-1">Capped at {HEATMAP_CAP} × {HEATMAP_CAP}.</span>
              )}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-[11px] text-muted">
            <span className="inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="h-2.5 w-2.5 rounded-sm border border-allow/40 bg-allow/15" />
              Allowed
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="h-2.5 w-2.5 rounded-sm border border-review/40 bg-review/20" />
              Review
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="h-2.5 w-2.5 rounded-sm border border-block/40 bg-block/20" />
              Blocked
            </span>
            <Link href="/app/audit" className="text-xs text-allow hover:underline">
              Inspect audit log
            </Link>
          </div>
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
          <EmptyState
            icon={<ShieldCheck className="h-4 w-4" />}
            title="No tool-call activity to plot"
            description="Recent non-admin tool calls will populate this matrix automatically."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs border-separate border-spacing-1">
              <caption className="sr-only">
                Agent by tool call volume and risk status from the latest {heatmap.scannedEntries} audit entries, capped at {HEATMAP_CAP} agents by {HEATMAP_CAP} tools
              </caption>
              <thead>
                <tr>
                  <th scope="col" className="text-left font-mono text-muted font-normal px-2 py-1">
                    Agent
                  </th>
                  {heatmap.tools.map((tool) => (
                    <th
                      key={tool}
                      scope="col"
                      className="text-left font-mono text-muted font-normal px-2 py-1 whitespace-nowrap"
                    >
                      {tool}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {heatmap.agents.map((agent) => (
                  <tr key={agent}>
                    <th
                      scope="row"
                      className="text-left font-mono font-normal text-ink px-2 py-1.5 whitespace-nowrap"
                    >
                      {agent}
                    </th>
                    {heatmap.tools.map((tool) => {
                      const cell = heatmap.counts.get(`${agent}::${tool}`);
                      if (!cell) {
                        return (
                          <td
                            key={tool}
                            aria-label={`No calls for ${agent} on ${tool}`}
                            className="rounded bg-bg/60 border border-line/40 px-2 py-1.5 text-center text-muted/40 font-mono"
                          >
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
                      const summary = `${cell.total} ${cell.total === 1 ? 'call' : 'calls'}, ${cell.blocked} blocked, ${cell.review} pending review`;
                      return (
                        <td
                          key={tool}
                          className={cn('rounded border px-2 py-1.5 text-center font-mono tabular-nums', tone)}
                          title={summary}
                          aria-label={`${agent} on ${tool}: ${summary}`}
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
