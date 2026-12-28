'use client';

import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, Plus, RefreshCw } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import type { DiscoveredTool, ToolPinRecord, UpstreamServerRecord } from '@/lib/types';
import { Badge, Button, Card, Input, Skeleton } from '@/components/ui/primitives';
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

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">MCP Tools & Pinning</h1>
          <p className="mt-1 text-sm text-muted">
            Upstream MCP registries, live tool discovery, and rug-pull description pinning.
          </p>
        </div>
        {isAdmin && (
          <Button
            variant="secondary"
            disabled={refreshMutation.isPending}
            onClick={() => refreshMutation.mutate()}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshMutation.isPending ? 'animate-spin' : ''}`} />
            Refresh catalog
          </Button>
        )}
      </div>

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
              <Input id="up-id" required placeholder="crm-mcp" value={serverId} onChange={(e) => setServerId(e.target.value)} className="font-mono text-xs" />
            </div>
            <div>
              <label htmlFor="up-url" className="block text-xs text-muted mb-1">HTTPS MCP URL</label>
              <Input id="up-url" type="url" required placeholder="https://mcp.example.com/mcp" value={url} onChange={(e) => setUrl(e.target.value)} className="font-mono text-xs" />
            </div>
            <Button type="submit" disabled={registerUpstream.isPending}>
              <Plus className="h-4 w-4" /> Register upstream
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
          <div className="border-b border-line px-4 py-2.5 text-xs font-semibold">
            Registered tenant upstreams ({upstreamsData.upstreams.length})
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="border-b border-line bg-bg/60 text-muted">
                <tr>
                  <th className="px-3 py-2 text-left font-medium">ID</th>
                  <th className="px-3 py-2 text-left font-medium">Transport</th>
                  <th className="px-3 py-2 text-left font-medium">Endpoint</th>
                  <th className="px-3 py-2 text-left font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {upstreamsData.upstreams.map((u) => (
                  <tr key={u.id}>
                    <td className="px-3 py-2 font-mono">{u.id}</td>
                    <td className="px-3 py-2 font-mono text-muted">{u.transport}</td>
                    <td className="px-3 py-2 font-mono text-muted truncate max-w-xs">{u.url || u.command || '—'}</td>
                    <td className="px-3 py-2">
                      <Badge tone={u.status === 'active' ? 'allow' : 'block'}>{u.status}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      ) : null}

      {/* Tool Pins */}
      {pinsLoading ? (
        <Skeleton className="h-40 w-full" />
      ) : pinsIsError ? (
        <QueryError
          title="Failed to load tool pins"
          error={pinsError}
          onRetry={() => refetchPins()}
          isRetrying={pinsFetching}
        />
      ) : (
        <Card className="p-0 overflow-hidden">
          <div className="border-b border-line px-4 py-2.5 text-xs font-semibold">
            Tool pins ({pinsData?.pins?.length ?? 0})
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="border-b border-line bg-bg/60 text-muted">
                <tr>
                  <th className="px-3 py-2 text-left font-medium">Tool</th>
                  <th className="px-3 py-2 text-left font-medium">Status</th>
                  <th className="px-3 py-2 text-left font-medium">Description</th>
                  {isAdmin && <th className="px-3 py-2 text-right font-medium">Action</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {!pinsData?.pins?.length ? (
                  <tr>
                    <td colSpan={isAdmin ? 4 : 3} className="px-3 py-8 text-center text-muted">
                      No tool pins recorded yet.
                    </td>
                  </tr>
                ) : (
                  pinsData.pins.map((p) => (
                    <tr key={`${p.serverId}:${p.toolName}`}>
                      <td className="px-3 py-2 font-mono">{p.serverId}.{p.toolName}</td>
                      <td className="px-3 py-2">
                        <Badge tone={p.status === 'pinned' || p.status === 'approved' ? 'allow' : p.status === 'blocked' ? 'block' : 'review'}>
                          {p.status}
                        </Badge>
                      </td>
                      <td className="px-3 py-2 text-muted max-w-md">
                        <div className="truncate">{p.description || '—'}</div>
                        {p.status === 'needs_review' && p.pendingDescription && (
                          <div className="mt-1 rounded border border-review/40 bg-review/10 px-2 py-1 text-[11px] text-review">
                            Pending change: {p.pendingDescription}
                          </div>
                        )}
                      </td>
                      {isAdmin && (
                        <td className="px-3 py-2 text-right">
                          {(p.status === 'needs_review' || p.status === 'blocked') && (
                            <Button
                              size="sm"
                              variant="primary"
                              onClick={() => approvePin.mutate({ sId: p.serverId, toolName: p.toolName })}
                            >
                              <CheckCircle2 className="h-3.5 w-3.5" /> Approve
                            </Button>
                          )}
                        </td>
                      )}
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {/* Discovered Tools */}
      {toolsLoading ? (
        <Skeleton className="h-56 w-full" />
      ) : toolsIsError ? (
        <QueryError
          title="Failed to load discovered MCP tools"
          error={toolsError}
          onRetry={() => refetchTools()}
          isRetrying={toolsFetching}
        />
      ) : (
        <Card className="p-0 overflow-hidden">
          <div className="border-b border-line px-4 py-2.5 text-xs font-semibold">
            Discovered tools ({toolsData?.tools?.length ?? 0})
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="border-b border-line bg-bg/60 text-muted">
                <tr>
                  <th className="px-3 py-2 text-left font-medium">Tool</th>
                  <th className="px-3 py-2 text-left font-medium">Server</th>
                  <th className="px-3 py-2 text-left font-medium">Description</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {!toolsData?.tools?.length ? (
                  <tr>
                    <td colSpan={3} className="px-3 py-8 text-center text-muted">
                      No MCP tools discovered yet.
                    </td>
                  </tr>
                ) : (
                  toolsData.tools.map((t) => (
                    <tr key={`${t.serverId}:${t.toolName}`}>
                      <td className="px-3 py-2 font-mono text-ink">{t.toolName}</td>
                      <td className="px-3 py-2 font-mono text-muted">{t.serverId}</td>
                      <td className="px-3 py-2 text-muted">{t.description || '—'}</td>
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
