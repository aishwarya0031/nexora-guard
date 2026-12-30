'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Bot, KeyRound, MoreHorizontal, Plus, Power, Search, ShieldOff } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import type { AgentView } from '@/lib/types';
import { formatRelative } from '@/lib/utils';
import { Badge, Button, Card, Input, Skeleton } from '@/components/ui/primitives';
import { ConfirmDialog, Dialog } from '@/components/ui/Dialog';
import { CopyButton } from '@/components/ui/CopyButton';
import { EmptyState } from '@/components/ui/EmptyState';
import { Menu } from '@/components/ui/Menu';
import { PageHeader } from '@/components/ui/PageHeader';
import { useToast } from '@/components/Providers';
import { useAppSession } from '@/components/app/AppContext';
import { QueryError } from '@/components/app/QueryError';

export default function AgentsPage() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();
  const { session } = useAppSession();
  const isAdmin = ['owner', 'admin'].includes(session.user.role);

  const [agentId, setAgentId] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [description, setDescription] = useState('');
  const [search, setSearch] = useState('');
  const [revealedToken, setRevealedToken] = useState<{
    agentId: string;
    token: string;
    warning: string;
  } | null>(null);
  const [confirmAction, setConfirmAction] = useState<{
    agentId: string;
    kind: 'disable' | 'revoke' | 'rotate';
  } | null>(null);

  // Never keep one-time plaintext credentials in component state after unmount.
  useEffect(() => {
    return () => {
      setRevealedToken(null);
    };
  }, []);

  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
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
      setConfirmAction(null);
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
      setConfirmAction(null);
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
      setConfirmAction(null);
      queryClient.invalidateQueries({ queryKey: ['agents'] });
      pushToast('Credential revoked', 'block');
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to revoke credential', 'block');
    },
  });

  const agents = useMemo(() => data?.agents ?? [], [data?.agents]);
  const filteredAgents = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return agents;
    return agents.filter(
      (a) =>
        a.agentId.toLowerCase().includes(q) ||
        a.displayName.toLowerCase().includes(q) ||
        (a.description ?? '').toLowerCase().includes(q)
    );
  }, [agents, search]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Agents"
        description="Manage independent agent identities, scoped tool permissions, and hashed API keys (shown once)."
        actions={
          <div className="relative w-full sm:w-64">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted"
              aria-hidden="true"
            />
            <Input
              aria-label="Search agents"
              placeholder="Search agents..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="pl-8"
            />
          </div>
        }
      />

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
            <Button type="submit" loading={createMutation.isPending} disabled={createMutation.isPending}>
              <Plus className="h-4 w-4" aria-hidden="true" /> Register agent
            </Button>
          </form>
        </Card>
      )}

      {isLoading ? (
        <Skeleton className="h-64 w-full rounded-card" />
      ) : isError ? (
        <QueryError
          title="Failed to load agents"
          error={error}
          onRetry={() => refetch()}
          isRetrying={isFetching}
        />
      ) : filteredAgents.length === 0 ? (
        <EmptyState
          icon={<Bot className="h-5 w-5" />}
          title={search.trim() ? 'No matching agents' : 'No agents registered yet'}
          description={
            search.trim()
              ? 'Adjust or clear your search query to see registered agents.'
              : 'Register an agent identity above to issue a scoped one-time API key.'
          }
          action={
            search.trim() ? (
              <Button variant="secondary" size="sm" onClick={() => setSearch('')}>
                Clear search
              </Button>
            ) : undefined
          }
        />
      ) : (
        <Card className="p-0 overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="sticky top-0 z-10 border-b border-line bg-panel text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2.5 text-left font-medium">Agent</th>
                  <th scope="col" className="px-3 py-2.5 text-left font-medium">Status</th>
                  <th scope="col" className="px-3 py-2.5 text-left font-medium">Key</th>
                  <th scope="col" className="px-3 py-2.5 text-left font-medium">Allowed tools</th>
                  <th scope="col" className="px-3 py-2.5 text-left font-medium">Recent activity</th>
                  {isAdmin && <th scope="col" className="px-3 py-2.5 text-right font-medium">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle">
                {filteredAgents.map((a) => (
                  <tr key={a.agentId} className="hover:bg-raised/40 transition-colors">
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
                      <div className="tabular-nums">{a.recentActivity?.sessionCount ?? 0} sessions</div>
                      <div className="text-[10px]">
                        {formatRelative(a.recentActivity?.lastActivityAt)}
                      </div>
                    </td>
                    {isAdmin && (
                      <td className="px-3 py-3 text-right whitespace-nowrap">
                        {a.source === 'env' ? (
                          <span className="text-muted text-[11px]">read-only</span>
                        ) : (
                          <Menu
                            triggerLabel={`Actions for ${a.agentId}`}
                            trigger={<MoreHorizontal className="h-4 w-4" aria-hidden="true" />}
                            items={[
                              {
                                id: 'toggle-status',
                                label: (
                                  <span className="inline-flex items-center gap-2">
                                    <Power className="h-3.5 w-3.5" aria-hidden="true" />
                                    {a.status === 'active' ? 'Disable agent' : 'Enable agent'}
                                  </span>
                                ),
                                onSelect: () => {
                                  if (a.status === 'active') {
                                    setConfirmAction({ agentId: a.agentId, kind: 'disable' });
                                  } else {
                                    statusMutation.mutate({ id: a.agentId, status: 'active' });
                                  }
                                },
                              },
                              {
                                id: 'rotate',
                                label: (
                                  <span className="inline-flex items-center gap-2 text-review">
                                    <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                                    Rotate API key
                                  </span>
                                ),
                                onSelect: () => setConfirmAction({ agentId: a.agentId, kind: 'rotate' }),
                              },
                              {
                                id: 'revoke',
                                disabled: !a.hasToken,
                                tone: 'danger',
                                icon: <ShieldOff className="h-3.5 w-3.5" />,
                                label: 'Revoke credential',
                                onSelect: () => setConfirmAction({ agentId: a.agentId, kind: 'revoke' }),
                              },
                            ]}
                          />
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {/* One-time API key reveal modal (never persisted to storage or URL) */}
      <Dialog
        open={Boolean(revealedToken)}
        onClose={() => setRevealedToken(null)}
        title={revealedToken ? `One-time API key for ${revealedToken.agentId}` : 'One-time API key'}
        description={
          revealedToken?.warning ||
          'Save this credential now. It is shown only once and cleared immediately when closed.'
        }
        size="md"
      >
        {revealedToken && (
          <div className="space-y-4">
            <div className="rounded-control border border-review/40 bg-review/10 p-3 text-xs text-review">
              This plaintext key will not be displayed again and is never stored in browser storage or the URL.
            </div>
            <code className="block rounded-control border border-line bg-bg px-3 py-2.5 font-mono text-xs text-ink break-all select-all">
              {revealedToken.token}
            </code>
            <div className="flex flex-wrap justify-end gap-2 pt-1">
              <CopyButton
                value={revealedToken.token}
                label="Copy key"
                copiedLabel="Key copied"
                variant="review"
                size="sm"
                onCopied={() => pushToast('Copied credential to clipboard', 'allow')}
                onCopyError={() => pushToast('Copy manually from the box', 'review')}
              />
              <Button variant="primary" size="sm" onClick={() => setRevealedToken(null)}>
                I saved this key
              </Button>
            </div>
          </div>
        )}
      </Dialog>

      <ConfirmDialog
        open={Boolean(confirmAction)}
        onClose={() => setConfirmAction(null)}
        onConfirm={() => {
          if (!confirmAction) return;
          if (confirmAction.kind === 'revoke') {
            revokeMutation.mutate(confirmAction.agentId);
          } else if (confirmAction.kind === 'rotate') {
            rotateMutation.mutate(confirmAction.agentId);
          } else {
            statusMutation.mutate({ id: confirmAction.agentId, status: 'disabled' });
          }
        }}
        pending={
          confirmAction?.kind === 'revoke'
            ? revokeMutation.isPending
            : confirmAction?.kind === 'rotate'
              ? rotateMutation.isPending
              : statusMutation.isPending
        }
        tone={confirmAction?.kind === 'rotate' ? 'review' : 'danger'}
        title={
          confirmAction?.kind === 'revoke'
            ? `Revoke credential for ${confirmAction.agentId}?`
            : confirmAction?.kind === 'rotate'
              ? `Rotate API key for ${confirmAction.agentId}?`
              : `Disable agent ${confirmAction?.agentId ?? ''}?`
        }
        description={
          confirmAction?.kind === 'revoke'
            ? 'This immediately invalidates the active API key. Running agents will receive HTTP 401 until you rotate a new key.'
            : confirmAction?.kind === 'rotate'
              ? 'This immediately invalidates the existing API key and generates a new one-time key. Any running client using the old key will fail with HTTP 401.'
              : 'This immediately blocks all tool calls from this agent until an admin re-enables it.'
        }
        confirmLabel={
          confirmAction?.kind === 'revoke'
            ? 'Confirm revoke'
            : confirmAction?.kind === 'rotate'
              ? 'Confirm rotate'
              : 'Confirm disable'
        }
      />
    </div>
  );
}
