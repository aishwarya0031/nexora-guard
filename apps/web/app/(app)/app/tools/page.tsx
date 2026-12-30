'use client';

import React, { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, CheckCircle2, Plus, RefreshCw, Wrench } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import type { DiscoveredTool, ToolPinRecord, UpstreamServerRecord } from '@/lib/types';
import { Badge, Button, Card, Input, Skeleton } from '@/components/ui/primitives';
import { EmptyState } from '@/components/ui/EmptyState';
import { PageHeader } from '@/components/ui/PageHeader';
import { useToast } from '@/components/Providers';
import { useAppSession } from '@/components/app/AppContext';
import { QueryError } from '@/components/app/QueryError';

export default function ToolsPage() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();
  const { session } = useAppSession();
  const isAdmin = ['owner', 'admin'].includes(session.user.role);

  const [serverId, setServerId] = useState('');
  const [url, setUrl] = useState('');

  const {
    data: toolsData,
    isLoading: toolsLoading,
    isError: toolsIsError,
    error: toolsError,
    refetch: refetchTools,
    isFetching: toolsFetching,
  } = useQuery({
    queryKey: ['tools'],
    queryFn: () =>
      api<{
        mode: string;
        upstreams: Array<{ id: string; connected?: boolean; transport?: string; toolCount?: number }>;
        tools: DiscoveredTool[];
      }>('/api/tools'),
  });

  const {
    data: upstreamsData,
    isError: upstreamsIsError,
    error: upstreamsError,
    refetch: refetchUpstreams,
    isFetching: upstreamsFetching,
  } = useQuery({
    queryKey: ['upstreams'],
    queryFn: () => api<{ upstreams: UpstreamServerRecord[] }>('/api/upstreams'),
  });

  const {
    data: pinsData,
    isLoading: pinsLoading,
    isError: pinsIsError,
    error: pinsError,
    refetch: refetchPins,
    isFetching: pinsFetching,
  } = useQuery({
    queryKey: ['tool-pins'],
    queryFn: () => api<{ pins: ToolPinRecord[] }>('/api/tools/pins'),
  });

  const refreshMutation = useMutation({
    mutationFn: () => api('/api/tools/refresh', { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['tools'] });
      queryClient.invalidateQueries({ queryKey: ['tool-pins'] });
      pushToast('Tool catalog refreshed', 'allow');
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Refresh failed', 'block');
    },
  });

  const registerUpstream = useMutation({
    mutationFn: () =>
      api('/api/upstreams', {
        method: 'POST',
        body: JSON.stringify({
          id: serverId.trim(),
          transport: 'streamable_http',
          url: url.trim(),
        }),
      }),
    onSuccess: () => {
      setServerId('');
      setUrl('');
      queryClient.invalidateQueries({ queryKey: ['upstreams'] });
      queryClient.invalidateQueries({ queryKey: ['tools'] });
      pushToast('Upstream server registered', 'allow');
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to register upstream', 'block');
    },
  });

  const approvePin = useMutation({
    mutationFn: ({ sId, toolName }: { sId: string; toolName: string }) =>
      api(`/api/tools/pins/${encodeURIComponent(sId)}/${encodeURIComponent(toolName)}/approve`, {
        method: 'POST',
        body: JSON.stringify({}),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['tool-pins'] });
      pushToast('Tool pin approved', 'allow');
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to approve pin', 'block');
    },
  });

  const pins = useMemo(() => pinsData?.pins ?? [], [pinsData?.pins]);
  const needsReviewPins = useMemo(
    () => pins.filter((p) => p.status === 'needs_review' || p.status === 'blocked'),
    [pins]
  );
  const stablePins = useMemo(
    () => pins.filter((p) => p.status !== 'needs_review' && p.status !== 'blocked'),
    [pins]
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title="MCP Tools & Pinning"
        description="Upstream MCP registries, live tool discovery, and rug-pull description pinning."
        actions={
          isAdmin && (
            <Button
              variant="secondary"
              loading={refreshMutation.isPending}
              disabled={refreshMutation.isPending}
              onClick={() => refreshMutation.mutate()}
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${refreshMutation.isPending ? 'animate-spin motion-reduce:animate-none' : ''}`}
                aria-hidden="true"
              />
              Refresh catalog
            </Button>
          )
        }
      />

      {/* Drift / Needs review section surfaced FIRST */}
      {!pinsLoading && !pinsIsError && needsReviewPins.length > 0 && (
        <section aria-label="Tools needing review" className="space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.08em] text-review">
            <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>Needs review ({needsReviewPins.length}) — tool description drift detected</span>
          </div>
          <div className="space-y-3">
            {needsReviewPins.map((p) => (
              <Card
                key={`${p.serverId}:${p.toolName}`}
                className="border-review/40 bg-review/5 space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="font-mono text-sm font-semibold text-ink">
                      {p.serverId}.{p.toolName}
                    </h2>
                    <Badge tone={p.status === 'blocked' ? 'block' : 'review'}>{p.status}</Badge>
                  </div>
                  {isAdmin && (
                    <Button
                      size="sm"
                      variant="primary"
                      loading={
                        approvePin.isPending &&
                        approvePin.variables?.sId === p.serverId &&
                        approvePin.variables?.toolName === p.toolName
                      }
                      disabled={approvePin.isPending}
                      onClick={() => approvePin.mutate({ sId: p.serverId, toolName: p.toolName })}
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" /> Approve change
                    </Button>
                  )}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  <div className="rounded-control border border-line-subtle bg-bg p-3">
                    <div className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">
                      Pinned (previous) description
                    </div>
                    <p className="mt-1.5 text-ink whitespace-pre-wrap break-words">
                      {p.description || p.previousDescription || '—'}
                    </p>
                  </div>
                  <div className="rounded-control border border-review/40 bg-review/10 p-3">
                    <div className="font-mono text-[10px] uppercase tracking-[0.08em] text-review">
                      Pending (new) description
                    </div>
                    <p className="mt-1.5 text-ink whitespace-pre-wrap break-words">
                      {p.pendingDescription || 'Schema or metadata drift detected — verify upstream tool.'}
                    </p>
                  </div>
                </div>
              </Card>
            ))}
          </div>
        </section>
      )}

      {/* Register upstream */}
      {isAdmin && (
        <Card>
          <h2 className="text-sm font-semibold mb-3">Register tenant Streamable HTTP upstream</h2>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              registerUpstream.mutate();
            }}
            className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end"
          >
            <div>
              <label htmlFor="up-id" className="block text-xs text-muted mb-1">Server ID</label>
              <Input
                id="up-id"
                required
                placeholder="crm-mcp"
                value={serverId}
                onChange={(e) => setServerId(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
            <div>
              <label htmlFor="up-url" className="block text-xs text-muted mb-1">HTTPS MCP URL</label>
              <Input
                id="up-url"
                type="url"
                required
                placeholder="https://mcp.example.com/mcp"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
            <Button
              type="submit"
              loading={registerUpstream.isPending}
              disabled={registerUpstream.isPending}
            >
              <Plus className="h-4 w-4" aria-hidden="true" /> Register upstream
            </Button>
          </form>
        </Card>
      )}

      {/* Tenant upstreams */}
      {upstreamsIsError ? (
        <QueryError
          title="Failed to load tenant upstreams"
          error={upstreamsError}
          onRetry={() => refetchUpstreams()}
          isRetrying={upstreamsFetching}
        />
      ) : upstreamsData?.upstreams?.length ? (
        <Card className="p-0 overflow-hidden">
          <div className="border-b border-line-subtle px-4 py-2.5 text-xs font-semibold">
            Registered tenant upstreams ({upstreamsData.upstreams.length})
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="border-b border-line bg-panel text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 text-left font-medium">ID</th>
                  <th scope="col" className="px-3 py-2 text-left font-medium">Transport</th>
                  <th scope="col" className="px-3 py-2 text-left font-medium">Endpoint</th>
                  <th scope="col" className="px-3 py-2 text-left font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle">
                {upstreamsData.upstreams.map((u) => (
                  <tr key={u.id} className="hover:bg-raised/40">
                    <td className="px-3 py-2.5 font-mono">{u.id}</td>
                    <td className="px-3 py-2.5 font-mono text-muted">{u.transport}</td>
                    <td className="px-3 py-2.5 font-mono text-muted truncate max-w-xs">{u.url || u.command || '—'}</td>
                    <td className="px-3 py-2.5">
                      <Badge tone={u.status === 'active' ? 'allow' : 'block'}>{u.status}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      ) : null}

      {/* Stable Tool Pins */}
      {pinsLoading ? (
        <Skeleton className="h-40 w-full rounded-card" />
      ) : pinsIsError ? (
        <QueryError
          title="Failed to load tool pins"
          error={pinsError}
          onRetry={() => refetchPins()}
          isRetrying={pinsFetching}
        />
      ) : stablePins.length === 0 && needsReviewPins.length === 0 ? (
        <EmptyState
          icon={<Wrench className="h-5 w-5" />}
          title="No tool pins recorded yet"
          description="Pins are created automatically when the gateway inspects upstream MCP tool definitions."
        />
      ) : stablePins.length > 0 ? (
        <Card className="p-0 overflow-hidden">
          <div className="border-b border-line-subtle px-4 py-2.5 text-xs font-semibold">
            Verified tool pins ({stablePins.length})
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="border-b border-line bg-panel text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 text-left font-medium">Tool</th>
                  <th scope="col" className="px-3 py-2 text-left font-medium">Status</th>
                  <th scope="col" className="px-3 py-2 text-left font-medium">Pinned description</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle">
                {stablePins.map((p) => (
                  <tr key={`${p.serverId}:${p.toolName}`} className="hover:bg-raised/40">
                    <td className="px-3 py-2.5 font-mono">{p.serverId}.{p.toolName}</td>
                    <td className="px-3 py-2.5">
                      <Badge tone="allow">{p.status}</Badge>
                    </td>
                    <td className="px-3 py-2.5 text-muted max-w-md">
                      <div className="truncate">{p.description || '—'}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      ) : null}

      {/* Discovered Tools */}
      {toolsLoading ? (
        <Skeleton className="h-56 w-full rounded-card" />
      ) : toolsIsError ? (
        <QueryError
          title="Failed to load discovered MCP tools"
          error={toolsError}
          onRetry={() => refetchTools()}
          isRetrying={toolsFetching}
        />
      ) : !toolsData?.tools?.length ? (
        <EmptyState
          icon={<Wrench className="h-5 w-5" />}
          title="No MCP tools discovered yet"
          description="Register an upstream server and refresh the catalog to discover available tools."
        />
      ) : (
        <Card className="p-0 overflow-hidden">
          <div className="border-b border-line-subtle px-4 py-2.5 text-xs font-semibold">
            Discovered tools ({toolsData.tools.length})
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="border-b border-line bg-panel text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 text-left font-medium">Tool</th>
                  <th scope="col" className="px-3 py-2 text-left font-medium">Server</th>
                  <th scope="col" className="px-3 py-2 text-left font-medium">Description</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle">
                {toolsData.tools.map((t) => (
                  <tr key={`${t.serverId}:${t.toolName}`} className="hover:bg-raised/40">
                    <td className="px-3 py-2.5 font-mono text-ink">{t.toolName}</td>
                    <td className="px-3 py-2.5 font-mono text-muted">{t.serverId}</td>
                    <td className="px-3 py-2.5 text-muted">{t.description || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
