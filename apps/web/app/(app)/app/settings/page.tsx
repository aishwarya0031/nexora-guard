'use client';

import React, { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, Mail, Plus, RotateCw, Trash2, Users, Webhook, X } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import type { MemberRecord, UserSessionRecord, WebhookDelivery, WebhookEndpoint } from '@/lib/types';
import { formatRelative } from '@/lib/utils';
import { Badge, Button, Card, Input } from '@/components/ui/primitives';
import { PageHeader } from '@/components/ui/PageHeader';
import { Tabs } from '@/components/ui/Tabs';
import { EmptyState } from '@/components/ui/EmptyState';
import { ConfirmDialog } from '@/components/ui/Dialog';
import { CopyButton } from '@/components/ui/CopyButton';
import { useToast } from '@/components/Providers';
import { useAppSession } from '@/components/app/AppContext';
import { QueryError } from '@/components/app/QueryError';

export default function SettingsPage() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();
  const { session } = useAppSession();
  const tenantId = session.activeTenant?.id ?? '';
  const isAdmin = ['owner', 'admin'].includes(session.user.role);

  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<'admin' | 'reviewer' | 'viewer'>('reviewer');
  const [hookName, setHookName] = useState('');
  const [hookUrl, setHookUrl] = useState('');
  const [revealedSecret, setRevealedSecret] = useState<string | null>(null);
  const [confirmDeleteHook, setConfirmDeleteHook] = useState<WebhookEndpoint | null>(null);
  const [confirmRevokeAll, setConfirmRevokeAll] = useState(false);

  // Never keep one-time signing secrets around after unmount.
  useEffect(() => {
    return () => {
      setRevealedSecret(null);
    };
  }, []);

  const {
    data: membersData,
    isError: membersIsError,
    error: membersError,
    refetch: refetchMembers,
    isFetching: membersFetching,
  } = useQuery({
    queryKey: ['members', tenantId],
    enabled: Boolean(tenantId),
    queryFn: () => api<{ members: MemberRecord[] }>(`/api/tenants/${tenantId}/members`),
  });

  const {
    data: hooksData,
    isError: hooksIsError,
    error: hooksError,
    refetch: refetchHooks,
    isFetching: hooksFetching,
  } = useQuery({
    queryKey: ['webhooks', tenantId],
    enabled: Boolean(tenantId),
    queryFn: () => api<{ endpoints: WebhookEndpoint[] }>('/api/webhooks'),
  });

  const {
    data: deliveriesData,
    isError: deliveriesIsError,
    error: deliveriesError,
    refetch: refetchDeliveries,
    isFetching: deliveriesFetching,
  } = useQuery({
    queryKey: ['webhook-deliveries', tenantId],
    enabled: Boolean(tenantId),
    queryFn: () => api<{ deliveries: WebhookDelivery[] }>('/api/webhooks/deliveries'),
    refetchInterval: 5_000,
    refetchOnMount: 'always',
  });

  const {
    data: userSessionsData,
    isError: userSessionsIsError,
    error: userSessionsError,
    refetch: refetchUserSessions,
    isFetching: userSessionsFetching,
  } = useQuery({
    queryKey: ['user-sessions'],
    queryFn: () => api<{ sessions: UserSessionRecord[] }>('/api/auth/sessions'),
  });

  const inviteMutation = useMutation({
    mutationFn: () =>
      api(`/api/tenants/${tenantId}/invitations`, {
        method: 'POST',
        body: JSON.stringify({ email: inviteEmail.trim(), role: inviteRole }),
      }),
    onSuccess: () => {
      setInviteEmail('');
      pushToast('Invitation created and queued via email driver', 'allow');
    },
    onError: (err) => pushToast(err instanceof ApiError ? err.message : 'Invitation failed', 'block'),
  });

  const createHook = useMutation({
    mutationFn: () =>
      api<{ endpoint?: WebhookEndpoint; signingSecret?: string }>('/api/webhooks', {
        method: 'POST',
        body: JSON.stringify({
          name: hookName.trim(),
          url: hookUrl.trim(),
          events: ['approval.pending', 'approval.approved', 'approval.rejected'],
        }),
      }),
    onSuccess: (res) => {
      setHookName('');
      setHookUrl('');
      if (res.signingSecret) setRevealedSecret(res.signingSecret);
      queryClient.invalidateQueries({ queryKey: ['webhooks'] });
      pushToast('Webhook endpoint created', 'allow');
    },
    onError: (err) => pushToast(err instanceof ApiError ? err.message : 'Webhook failed', 'block'),
  });

  const deleteHook = useMutation({
    mutationFn: (id: string) => api(`/api/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => {
      setConfirmDeleteHook(null);
      queryClient.invalidateQueries({ queryKey: ['webhooks'] });
      pushToast('Webhook deleted', 'review');
    },
    onError: (err) => pushToast(err instanceof ApiError ? err.message : 'Delete failed', 'block'),
  });

  const retryDelivery = useMutation({
    mutationFn: (id: string) =>
      api(`/api/webhooks/deliveries/${encodeURIComponent(id)}/retry`, {
        method: 'POST',
        body: JSON.stringify({}),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['webhook-deliveries'] });
      pushToast('Delivery re-queued', 'allow');
    },
    onError: (err) => pushToast(err instanceof ApiError ? err.message : 'Retry failed', 'block'),
  });

  const revokeSession = useMutation({
    mutationFn: (id: string) => api(`/api/auth/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['user-sessions'] });
      pushToast('Session revoked', 'review');
    },
    onError: (err) => pushToast(err instanceof ApiError ? err.message : 'Failed to revoke session', 'block'),
  });

  const revokeAll = useMutation({
    mutationFn: () => api('/api/auth/sessions/revoke-all', { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: () => {
      setConfirmRevokeAll(false);
      window.location.assign('/login');
    },
    onError: (err) => pushToast(err instanceof ApiError ? err.message : 'Failed to revoke sessions', 'block'),
  });

  const resendVerify = useMutation({
    mutationFn: () => api('/api/auth/verify-email/request', { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: () => pushToast('Verification email dispatched if applicable', 'allow'),
    onError: (err) => pushToast(err instanceof ApiError ? err.message : 'Failed to send email', 'block'),
  });

  const members = membersData?.members ?? [];
  const endpoints = hooksData?.endpoints ?? [];
  const deliveries = deliveriesData?.deliveries ?? [];
  const userSessions = userSessionsData?.sessions ?? [];

  const membersTab = (
    <Card className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-ink">
            Organization members{membersIsError || !membersData ? '' : ` (${members.length})`}
          </h2>
          <p className="mt-0.5 text-xs text-muted">
            Invitations are role-capped server-side and cannot grant privileges above your own role.
          </p>
        </div>
      </div>

      {isAdmin && tenantId && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            inviteMutation.mutate();
          }}
          className="grid grid-cols-1 sm:grid-cols-4 gap-3 items-end rounded-md border border-line/70 bg-bg p-3"
        >
          <div className="sm:col-span-2">
            <label htmlFor="inv-email" className="block text-xs text-muted mb-1">
              Invite email
            </label>
            <Input
              id="inv-email"
              type="email"
              required
              value={inviteEmail}
              onChange={(e) => setInviteEmail(e.target.value)}
              placeholder="teammate@company.com"
            />
          </div>
          <div>
            <label htmlFor="inv-role" className="block text-xs text-muted mb-1">
              Role (capped at yours)
            </label>
            <select
              id="inv-role"
              value={inviteRole}
              onChange={(e) => setInviteRole(e.target.value as 'admin' | 'reviewer' | 'viewer')}
              className="w-full rounded-control border border-line-control bg-panel px-2.5 py-2 text-xs text-ink focus:border-ink focus:outline-none"
            >
              <option value="viewer">viewer</option>
              <option value="reviewer">reviewer</option>
              <option value="admin">admin</option>
            </select>
          </div>
          <Button type="submit" loading={inviteMutation.isPending} className="min-h-[40px]">
            <Plus className="h-4 w-4" aria-hidden="true" /> Send invite
          </Button>
        </form>
      )}

      {membersIsError ? (
        <QueryError
          compact
          title="Failed to load organization members"
          error={membersError}
          onRetry={() => refetchMembers()}
          isRetrying={membersFetching}
        />
      ) : membersData && members.length === 0 ? (
        <EmptyState
          icon={<Users className="h-5 w-5" />}
          title="No members found"
          description="Members added to this workspace will appear here."
        />
      ) : (
        <div className="overflow-x-auto max-h-[480px]">
          <table className="w-full text-xs">
            <thead className="sticky top-0 z-10 border-b border-line bg-panel text-muted">
              <tr>
                <th className="py-2 pr-3 text-left font-medium">Name</th>
                <th className="py-2 pr-3 text-left font-medium">Email</th>
                <th className="py-2 text-left font-medium">Role</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {members.map((m) => (
                <tr key={m.userId}>
                  <td className="py-2.5 pr-3 text-ink font-medium">{m.name}</td>
                  <td className="py-2.5 pr-3 font-mono text-muted">{m.email}</td>
                  <td className="py-2.5">
                    <Badge tone="allow">{m.role}</Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );

  const webhooksTab = (
    <Card className="space-y-4">
      <div>
        <h2 className="text-sm font-semibold text-ink">Approval webhooks</h2>
        <p className="mt-0.5 text-xs text-muted">
          Receive HMAC-signed notifications for pending, approved, and rejected requests.
        </p>
      </div>

      {revealedSecret && (
        <div
          role="region"
          aria-label="One-time webhook signing secret"
          className="rounded-md border border-review/40 bg-review/10 p-3 space-y-2 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-semibold text-review">
              Save signing secret now (shown once, cleared when you leave this page):
            </div>
            <button
              type="button"
              onClick={() => setRevealedSecret(null)}
              aria-label="Dismiss signing secret"
              className="inline-flex h-7 w-7 items-center justify-center rounded-control text-review hover:bg-review/20"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <code className="flex-1 min-w-[200px] rounded bg-bg border border-line px-2 py-1.5 font-mono break-all text-ink select-all">
              {revealedSecret}
            </code>
            <CopyButton
              value={revealedSecret}
              variant="review"
              size="sm"
              onCopied={() => pushToast('Copied signing secret', 'allow')}
              onCopyError={() => pushToast('Copy manually from the box', 'review')}
            />
          </div>
        </div>
      )}

      {isAdmin && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            createHook.mutate();
          }}
          className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end rounded-md border border-line/70 bg-bg p-3"
        >
          <div>
            <label htmlFor="wh-name" className="block text-xs text-muted mb-1">
              Name
            </label>
            <Input
              id="wh-name"
              required
              placeholder="Slack Approvals"
              value={hookName}
              onChange={(e) => setHookName(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="wh-url" className="block text-xs text-muted mb-1">
              Endpoint URL
            </label>
            <Input
              id="wh-url"
              type="url"
              required
              placeholder="https://hooks.example.com/nexora"
              value={hookUrl}
              onChange={(e) => setHookUrl(e.target.value)}
              className="font-mono text-xs"
            />
          </div>
          <Button type="submit" loading={createHook.isPending} className="min-h-[40px]">
            <Plus className="h-4 w-4" aria-hidden="true" /> Add webhook
          </Button>
        </form>
      )}

      {hooksIsError ? (
        <QueryError
          compact
          title="Failed to load webhook endpoints"
          error={hooksError}
          onRetry={() => refetchHooks()}
          isRetrying={hooksFetching}
        />
      ) : hooksData && endpoints.length === 0 ? (
        <EmptyState
          icon={<Webhook className="h-5 w-5" />}
          title="No webhook endpoints configured"
          description={
            isAdmin
              ? 'Add an HTTPS endpoint above to receive signed approval notifications.'
              : 'Ask a workspace administrator to configure webhook endpoints.'
          }
        />
      ) : (
        <div className="space-y-2">
          {endpoints.map((ep) => (
            <div
              key={ep.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line/70 bg-bg px-3 py-2.5 text-xs"
            >
              <div className="min-w-0">
                <div className="font-medium text-ink">{ep.name}</div>
                <div className="font-mono text-muted break-all">{ep.url}</div>
              </div>
              {isAdmin && (
                <Button
                  size="sm"
                  variant="danger"
                  aria-label={`Delete webhook ${ep.name}`}
                  onClick={() => setConfirmDeleteHook(ep)}
                  className="min-h-[36px] min-w-[36px]"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              )}
            </div>
          ))}
        </div>
      )}

      <div className="border-t border-line pt-4 space-y-2">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-muted">
          Recent deliveries
        </h3>
        {deliveriesIsError ? (
          <QueryError
            compact
            title="Failed to load webhook deliveries"
            error={deliveriesError}
            onRetry={() => refetchDeliveries()}
            isRetrying={deliveriesFetching}
          />
        ) : deliveries.length === 0 ? (
          <p className="text-xs text-muted">No webhook deliveries recorded yet.</p>
        ) : (
          <div className="overflow-x-auto max-h-[380px]">
            <table className="w-full text-xs">
              <thead className="sticky top-0 z-10 border-b border-line bg-panel text-muted">
                <tr>
                  <th className="py-2 pr-3 text-left font-medium">Event</th>
                  <th className="py-2 pr-3 text-left font-medium">Status</th>
                  <th className="py-2 pr-3 text-left font-medium">HTTP</th>
                  <th className="py-2 pr-3 text-left font-medium">Attempts</th>
                  <th className="py-2 pr-3 text-left font-medium">When</th>
                  {isAdmin && <th className="py-2 text-right font-medium">Retry</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {deliveries.slice(0, 15).map((d) => {
                  const evtName = d.eventType ?? d.event_type ?? d.event ?? '—';
                  const createdTs = d.createdAt ?? d.created_at;
                  const statusCode = d.lastStatusCode ?? d.last_status_code;
                  const canRetry =
                    d.status === 'dead_letter' ||
                    d.status === 'retrying' ||
                    d.status === 'failed';
                  return (
                    <tr key={d.id}>
                      <td className="py-2.5 pr-3 font-mono text-ink">{evtName}</td>
                      <td className="py-2.5 pr-3">
                        <Badge
                          tone={
                            d.status === 'delivered'
                              ? 'allow'
                              : d.status === 'dead_letter' || d.status === 'failed'
                                ? 'block'
                                : 'review'
                          }
                        >
                          {d.status}
                        </Badge>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-muted">{statusCode ?? '—'}</td>
                      <td className="py-2.5 pr-3 font-mono text-muted">{d.attempts}</td>
                      <td className="py-2.5 pr-3 font-mono text-muted whitespace-nowrap">
                        {formatRelative(createdTs)}
                      </td>
                      {isAdmin && (
                        <td className="py-2.5 text-right">
                          {canRetry && (
                            <Button
                              size="sm"
                              variant="secondary"
                              aria-label={`Retry delivery ${evtName}`}
                              onClick={() => retryDelivery.mutate(d.id)}
                            >
                              <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />
                            </Button>
                          )}
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </Card>
  );

  const sessionsTab = (
    <Card className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-ink">Your active sessions</h2>
          <p className="mt-0.5 text-xs text-muted">
            Revoke individual HttpOnly cookie sessions or sign out everywhere immediately.
          </p>
        </div>
        <Button size="sm" variant="danger" onClick={() => setConfirmRevokeAll(true)}>
          Revoke all & sign out
        </Button>
      </div>
      <div className="space-y-2">
        {userSessionsIsError ? (
          <QueryError
            compact
            title="Failed to load active sessions"
            error={userSessionsError}
            onRetry={() => refetchUserSessions()}
            isRetrying={userSessionsFetching}
          />
        ) : userSessionsData && userSessions.length === 0 ? (
          <EmptyState
            icon={<KeyRound className="h-5 w-5" />}
            title="No active cookie sessions"
            description="No browser cookie sessions are listed for this principal."
          />
        ) : (
          userSessions.map((s) => (
            <div
              key={s.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line/70 bg-bg px-3 py-2.5 text-xs"
            >
              <div className="font-mono">
                <span className="text-ink">{s.id.slice(0, 12)}…</span>
                <span className="text-muted ml-2">created {formatRelative(s.createdAt)}</span>
              </div>
              <Button
                size="sm"
                variant="ghost"
                disabled={revokeSession.isPending}
                onClick={() => revokeSession.mutate(s.id)}
              >
                Revoke
              </Button>
            </div>
          ))
        )}
      </div>
    </Card>
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings"
        description="Members, role-capped invitations, signed webhooks, and active cookie sessions."
        actions={
          session.user.email ? (
            <Button
              variant="secondary"
              size="sm"
              loading={resendVerify.isPending}
              onClick={() => resendVerify.mutate()}
            >
              <Mail className="h-3.5 w-3.5" aria-hidden="true" /> Resend verification email
            </Button>
          ) : undefined
        }
      />

      <Tabs
        ariaLabel="Settings sections"
        defaultValue="members"
        items={[
          {
            id: 'members',
            label: 'Members',
            badge: !membersIsError && membersData ? members.length : undefined,
            content: membersTab,
          },
          {
            id: 'webhooks',
            label: 'Webhooks',
            badge: !hooksIsError && hooksData ? endpoints.length : undefined,
            content: webhooksTab,
          },
          {
            id: 'sessions',
            label: 'My sessions',
            badge:
              !userSessionsIsError && userSessionsData ? userSessions.length : undefined,
            content: sessionsTab,
          },
        ]}
      />

      <ConfirmDialog
        open={Boolean(confirmDeleteHook)}
        onClose={() => setConfirmDeleteHook(null)}
        onConfirm={() => {
          if (confirmDeleteHook) deleteHook.mutate(confirmDeleteHook.id);
        }}
        pending={deleteHook.isPending}
        tone="danger"
        title={
          confirmDeleteHook
            ? `Delete webhook “${confirmDeleteHook.name}”?`
            : 'Delete webhook?'
        }
        description={
          confirmDeleteHook
            ? `Future approval events will no longer be delivered to ${confirmDeleteHook.url}.`
            : ''
        }
        confirmLabel="Confirm delete"
      />

      <ConfirmDialog
        open={confirmRevokeAll}
        onClose={() => setConfirmRevokeAll(false)}
        onConfirm={() => revokeAll.mutate()}
        pending={revokeAll.isPending}
        tone="danger"
        title="Revoke all active sessions?"
        description="This immediately ends every browser session for your account, including this one, and redirects you to sign in again."
        confirmLabel="Revoke all & sign out"
      />
    </div>
  );
}
