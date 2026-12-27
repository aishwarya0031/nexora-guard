'use client';

import React, { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Copy, KeyRound, Plus, Power, ShieldOff } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import type { AgentView } from '@/lib/types';
import { formatRelative } from '@/lib/utils';
import { Badge, Button, Card, Input, Skeleton } from '@/components/ui/primitives';
import { useToast } from '@/components/Providers';
import { useAppSession } from '@/components/app/AppContext';

export default function AgentsPage() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();
  const { session } = useAppSession();
  const isAdmin = ['owner', 'admin'].includes(session.user.role);

  const [agentId, setAgentId] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [description, setDescription] = useState('');
  const [revealedToken, setRevealedToken] = useState<{ agentId: string; token: string; warning: string } | null>(null);
  const [confirmAction, setConfirmAction] = useState<{
    agentId: string;
    kind: 'disable' | 'revoke';
  } | null>(null);

  useEffect(() => {
    if (!confirmAction) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setConfirmAction(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [confirmAction]);

  const { data, isLoading, error } = useQuery({
    queryKey: ['agents'],
    queryFn: () => api<{ agents: AgentView[] }>('/api/agents'),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      api<{ agent: AgentView; token: string; warning: string }>('/api/agents', {
        method: 'POST',
        body: JSON.stringify({
          agentId: agentId.trim(),
          displayName: displayName.trim(),
          description: description.trim() || undefined,
        }),
      }),
    onSuccess: (res) => {
      setAgentId('');
      setDisplayName('');
      setDescription('');
      setRevealedToken({ agentId: res.agent.agentId, token: res.token, warning: res.warning });
      queryClient.invalidateQueries({ queryKey: ['agents'] });
      pushToast(`Registered ${res.agent.agentId}`, 'allow');
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to create agent', 'block');
    },
  });

  const statusMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: 'active' | 'disabled' }) =>
      api(`/api/agents/${encodeURIComponent(id)}/status`, {
        method: 'POST',
        body: JSON.stringify({ status }),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['agents'] });
      pushToast('Agent status updated', 'allow');
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to update status', 'block');
    },
  });

  const rotateMutation = useMutation({
    mutationFn: (id: string) =>
      api<{ agent: AgentView; token: string; warning: string }>(
        `/api/agents/${encodeURIComponent(id)}/rotate-token`,
        { method: 'POST', body: JSON.stringify({}) }
      ),
    onSuccess: (res) => {
      setRevealedToken({ agentId: res.agent.agentId, token: res.token, warning: res.warning });
      queryClient.invalidateQueries({ queryKey: ['agents'] });
      pushToast(`Rotated credential for ${res.agent.agentId}`, 'review');
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to rotate credential', 'block');
    },
  });

  const revokeMutation = useMutation({
    mutationFn: (id: string) =>
      api(`/api/agents/${encodeURIComponent(id)}/revoke-token`, {
        method: 'POST',
        body: JSON.stringify({}),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['agents'] });
      pushToast('Credential revoked', 'block');
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to revoke credential', 'block');
    },
  });

  const agents = data?.agents ?? [];

  async function copyToken(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      pushToast('Copied credential to clipboard', 'allow');
    } catch {
      pushToast('Copy manually from the box', 'review');
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Agents</h1>
        <p className="mt-1 text-sm text-muted">
          Manage independent agent identities, scoped tool permissions, and hashed API keys (shown once).
        </p>
      </div>

      {revealedToken && (
        <Card className="border-review/50 bg-review/10 space-y-2">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-review">
                One-time credential for <span className="font-mono">{revealedToken.agentId}</span>
              </h2>
              <p className="text-xs text-muted">{revealedToken.warning}</p>
            </div>
            <Button variant="ghost" size="sm" onClick={() => setRevealedToken(null)}>
              Dismiss
            </Button>
          </div>
          <div className="flex items-center gap-2">
            <code className="flex-1 rounded border border-review/40 bg-bg px-3 py-2 font-mono text-xs text-ink break-all">
              {revealedToken.token}
            </code>
            <Button variant="review" size="sm" onClick={() => copyToken(revealedToken.token)}>
              <Copy className="h-3.5 w-3.5" /> Copy
            </Button>
          </div>
        </Card>
      )}

      {isAdmin && (
        <Card>
          <h2 className="text-sm font-semibold mb-3">Register new agent</h2>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              createMutation.mutate();
            }}
            className="grid grid-cols-1 sm:grid-cols-4 gap-3 items-end"
          >
            <div>
              <label htmlFor="agent-id" className="block text-xs text-muted mb-1">
                Agent ID
              </label>
              <Input
                id="agent-id"
                required
                placeholder="support-agent"
                value={agentId}
                onChange={(e) => setAgentId(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
            <div>
              <label htmlFor="agent-name" className="block text-xs text-muted mb-1">
                Display name
              </label>
              <Input
                id="agent-name"
                required
                placeholder="Support Triage Agent"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="agent-desc" className="block text-xs text-muted mb-1">
                Description
              </label>
              <Input
                id="agent-desc"
                placeholder="Optional scope summary"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>
            <Button type="submit" disabled={createMutation.isPending}>
              <Plus className="h-4 w-4" /> Register agent
            </Button>
          </form>
        </Card>
      )}

      {isLoading ? (
        <Skeleton className="h-64 w-full" />
      ) : error ? (
        <Card className="p-6 text-sm text-block border-block/40">
          Failed to load agents: {error instanceof Error ? error.message : 'Unknown error'}
        </Card>
      ) : (
        <Card className="p-0 overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="border-b border-line bg-bg/60 text-muted">
                <tr>
                  <th className="px-3 py-2.5 text-left font-medium">Agent</th>
                  <th className="px-3 py-2.5 text-left font-medium">Status</th>
                  <th className="px-3 py-2.5 text-left font-medium">Key</th>
                  <th className="px-3 py-2.5 text-left font-medium">Allowed tools</th>
                  <th className="px-3 py-2.5 text-left font-medium">Recent activity</th>
                  {isAdmin && <th className="px-3 py-2.5 text-right font-medium">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {agents.length === 0 ? (
                  <tr>
                    <td colSpan={isAdmin ? 6 : 5} className="px-3 py-10 text-center text-muted">
                      No agents registered yet.
                    </td>
                  </tr>
                ) : (
                  agents.map((a) => (
                    <tr key={a.agentId} className="hover:bg-bg/40">
                      <td className="px-3 py-3">
                        <div className="font-mono font-medium text-ink">{a.agentId}</div>
                        <div className="text-muted">{a.displayName}</div>
                        {a.source === 'env' && (
                          <span className="font-mono text-[10px] text-muted">env-configured</span>
                        )}
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap">
                        <Badge tone={a.status === 'active' ? 'allow' : 'block'}>{a.status}</Badge>
                      </td>
                      <td className="px-3 py-3 font-mono text-muted whitespace-nowrap">
                        {a.hasToken ? `v${a.tokenVersion}` : 'revoked'}
                        {a.tokenRotatedAt && (
                          <div className="text-[10px]">{formatRelative(a.tokenRotatedAt)}</div>
                        )}
                      </td>
                      <td className="px-3 py-3">
                        {a.allowedTools && a.allowedTools.length > 0 ? (
                          <div className="flex flex-wrap gap-1 max-w-xs">
                            {a.allowedTools.slice(0, 4).map((t) => (
                              <Badge
                                key={t.name}
                                tone={t.action === 'allow' ? 'allow' : 'review'}
                              >
                                {t.name}
                              </Badge>
                            ))}
                            {a.allowedTools.length > 4 && (
                              <span className="text-[10px] text-muted">
                                +{a.allowedTools.length - 4}
                              </span>
                            )}
                          </div>
                        ) : (
                          <span className="text-muted">default-deny</span>
                        )}
                      </td>
                      <td className="px-3 py-3 font-mono text-muted whitespace-nowrap">
                        <div>{a.recentActivity?.sessionCount ?? 0} sessions</div>
                        <div className="text-[10px]">
                          {formatRelative(a.recentActivity?.lastActivityAt)}
                        </div>
                      </td>
                      {isAdmin && (
                        <td className="px-3 py-3 text-right whitespace-nowrap">
                          {a.source === 'env' ? (
                            <span className="text-muted text-[11px]">read-only</span>
                          ) : (
                            <div className="inline-flex gap-1.5">
                              <Button
                                size="sm"
                                variant="secondary"
                                title={a.status === 'active' ? 'Disable agent' : 'Enable agent'}
                                onClick={() => {
                                  if (a.status === 'active') {
                                    setConfirmAction({ agentId: a.agentId, kind: 'disable' });
                                  } else {
                                    statusMutation.mutate({ id: a.agentId, status: 'active' });
                                  }
                                }}
                              >
                                <Power className="h-3.5 w-3.5" />
                                {a.status === 'active' ? 'Disable' : 'Enable'}
                              </Button>
                              <Button
                                size="sm"
                                variant="review"
                                onClick={() => rotateMutation.mutate(a.agentId)}
                              >
                                <KeyRound className="h-3.5 w-3.5" /> Rotate
                              </Button>
                              <Button
                                size="sm"
                                variant="danger"
                                disabled={!a.hasToken}
                                onClick={() => setConfirmAction({ agentId: a.agentId, kind: 'revoke' })}
                              >
                                <ShieldOff className="h-3.5 w-3.5" /> Revoke
                              </Button>
                            </div>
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

      {confirmAction && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 px-4"
          onClick={() => setConfirmAction(null)}
        >
          <div
            role="alertdialog"
            aria-modal="true"
            aria-labelledby="confirm-agent-title"
            className="w-full max-w-md rounded-lg border border-block/40 bg-panel p-5 space-y-4 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <h2 id="confirm-agent-title" className="text-base font-semibold text-ink">
              {confirmAction.kind === 'revoke'
                ? `Revoke credential for ${confirmAction.agentId}?`
                : `Disable agent ${confirmAction.agentId}?`}
            </h2>
            <p className="text-sm text-muted">
              {confirmAction.kind === 'revoke'
                ? 'This immediately invalidates the active API key. Running agents will receive HTTP 401 until you rotate a new key.'
                : 'This immediately blocks all tool calls from this agent until an admin re-enables it.'}
            </p>
            <div className="flex justify-end gap-2">
              <Button variant="secondary" size="sm" onClick={() => setConfirmAction(null)}>
                Cancel
              </Button>
              <Button
                variant="danger"
                size="sm"
                onClick={() => {
                  const target = confirmAction;
                  setConfirmAction(null);
                  if (target.kind === 'revoke') {
                    revokeMutation.mutate(target.agentId);
                  } else {
                    statusMutation.mutate({ id: target.agentId, status: 'disabled' });
                  }
                }}
              >
                {confirmAction.kind === 'revoke' ? 'Confirm revoke' : 'Confirm disable'}
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
