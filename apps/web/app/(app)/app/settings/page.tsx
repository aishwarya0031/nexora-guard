'use client';

import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Mail, Plus, RotateCw, Trash2 } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import type { MemberRecord, UserSessionRecord, WebhookDelivery, WebhookEndpoint } from '@/lib/types';
import { formatRelative } from '@/lib/utils';
import { Badge, Button, Card, Input } from '@/components/ui/primitives';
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

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Settings</h1>
          <p className="mt-1 text-sm text-muted">
            Members, role-capped invitations, signed webhooks, and active cookie sessions.
          </p>
        </div>
        {session.user.email && (
          <Button variant="secondary" size="sm" onClick={() => resendVerify.mutate()}>
            <Mail className="h-3.5 w-3.5" /> Resend verification email
          </Button>
        )}
      </div>

      {/* Members & Invitations */}
      <Card className="space-y-4">
        <h2 className="text-sm font-semibold">
          Organization members{membersIsError ? '' : ` (${membersData?.members?.length ?? 0})`}
        </h2>
        {isAdmin && tenantId && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              inviteMutation.mutate();
            }}
            className="grid grid-cols-1 sm:grid-cols-4 gap-3 items-end"
          >
            <div className="sm:col-span-2">
              <label htmlFor="inv-email" className="block text-xs text-muted mb-1">Invite email</label>
              <Input id="inv-email" type="email" required value={inviteEmail} onChange={(e) => setInviteEmail(e.target.value)} placeholder="teammate@company.com" />
            </div>
            <div>
              <label htmlFor="inv-role" className="block text-xs text-muted mb-1">Role (capped at yours)</label>
              <select
                id="inv-role"
                value={inviteRole}
                onChange={(e) => setInviteRole(e.target.value as 'admin' | 'reviewer' | 'viewer')}
                className="w-full rounded-md border border-line bg-bg px-2.5 py-2 text-xs text-ink"
              >
                <option value="viewer">viewer</option>
                <option value="reviewer">reviewer</option>
                <option value="admin">admin</option>
              </select>
            </div>
            <Button type="submit" disabled={inviteMutation.isPending}>
              <Plus className="h-4 w-4" /> Send invite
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
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="border-b border-line text-muted">
                <tr>
                  <th className="py-2 text-left font-medium">Name</th>
                  <th className="py-2 text-left font-medium">Email</th>
                  <th className="py-2 text-left font-medium">Role</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {(membersData?.members ?? []).map((m) => (
                  <tr key={m.userId}>
                    <td className="py-2 text-ink">{m.name}</td>
                    <td className="py-2 font-mono text-muted">{m.email}</td>
                    <td className="py-2"><Badge tone="allow">{m.role}</Badge></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Webhooks */}
      <Card className="space-y-4">
        <h2 className="text-sm font-semibold">Approval webhooks</h2>
        {revealedSecret && (
          <div className="rounded-md border border-review/40 bg-review/10 p-3 space-y-1.5 text-xs">
            <div className="font-semibold text-review">Save signing secret now (shown once):</div>
            <div className="flex items-center gap-2">
              <code className="flex-1 rounded bg-bg border border-line px-2 py-1 font-mono break-all">
                {revealedSecret}
              </code>
              <CopyButton
                value={revealedSecret}
                variant="review"
                size="sm"
                onCopied={() => pushToast('Copied', 'allow')}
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
            className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end"
          >
            <div>
              <label htmlFor="wh-name" className="block text-xs text-muted mb-1">Name</label>
              <Input id="wh-name" required placeholder="Slack Approvals" value={hookName} onChange={(e) => setHookName(e.target.value)} />
            </div>
            <div>
              <label htmlFor="wh-url" className="block text-xs text-muted mb-1">Endpoint URL</label>
              <Input id="wh-url" type="url" required placeholder="https://hooks.example.com/nexora" value={hookUrl} onChange={(e) => setHookUrl(e.target.value)} className="font-mono text-xs" />
            </div>
            <Button type="submit" disabled={createHook.isPending}>
              <Plus className="h-4 w-4" /> Add webhook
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
        ) : (
          <div className="space-y-2">
            {(hooksData?.endpoints ?? []).map((ep) => (
              <div key={ep.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line/70 bg-bg px-3 py-2 text-xs">
                <div>
                  <div className="font-medium text-ink">{ep.name}</div>
                  <div className="font-mono text-muted">{ep.url}</div>
                </div>
                {isAdmin && (
                  <Button
                    size="sm"
                    variant="danger"
                    aria-label={`Delete webhook ${ep.name}`}
                    onClick={() => setConfirmDeleteHook(ep)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                )}
              </div>
            ))}
          </div>
        )}

        {deliveriesIsError ? (
          <QueryError
            compact
            title="Failed to load webhook deliveries"
            error={deliveriesError}
            onRetry={() => refetchDeliveries()}
            isRetrying={deliveriesFetching}
          />
        ) : (deliveriesData?.deliveries?.length ?? 0) > 0 && (
          <div className="overflow-x-auto pt-2">
            <table className="w-full text-xs">
              <thead className="border-b border-line text-muted">
                <tr>
                  <th className="py-2 text-left font-medium">Event</th>
                  <th className="py-2 text-left font-medium">Status</th>
                  <th className="py-2 text-left font-medium">HTTP</th>
                  <th className="py-2 text-left font-medium">Attempts</th>
                  <th className="py-2 text-left font-medium">When</th>
                  {isAdmin && <th className="py-2 text-right font-medium">Retry</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {deliveriesData!.deliveries.slice(0, 15).map((d) => {
                  const evtName = d.eventType ?? d.event_type ?? d.event ?? '—';
                  const createdTs = d.createdAt ?? d.created_at;
                  const statusCode = d.lastStatusCode ?? d.last_status_code;
                  const canRetry = d.status === 'dead_letter' || d.status === 'retrying' || d.status === 'failed';
                  return (
                    <tr key={d.id}>
                      <td className="py-2 font-mono text-ink">{evtName}</td>
                      <td className="py-2">
                        <Badge tone={d.status === 'delivered' ? 'allow' : d.status === 'dead_letter' || d.status === 'failed' ? 'block' : 'review'}>
                          {d.status}
                        </Badge>
                      </td>
                      <td className="py-2 font-mono text-muted">{statusCode ?? '—'}</td>
                      <td className="py-2 font-mono text-muted">{d.attempts}</td>
                      <td className="py-2 font-mono text-muted">{formatRelative(createdTs)}</td>
                      {isAdmin && (
                        <td className="py-2 text-right">
                          {canRetry && (
                            <Button size="sm" variant="secondary" aria-label={`Retry delivery ${evtName}`} onClick={() => retryDelivery.mutate(d.id)}>
                              <RotateCw className="h-3.5 w-3.5" />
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
      </Card>

      {/* Active Sessions */}
      <Card className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold">Your active sessions</h2>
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
          ) : (userSessionsData?.sessions ?? []).length === 0 ? (
            <p className="text-xs text-muted">No cookie sessions listed for this principal.</p>
          ) : (
            userSessionsData!.sessions.map((s) => (
              <div key={s.id} className="flex items-center justify-between rounded-md border border-line/70 bg-bg px-3 py-2 text-xs">
                <div className="font-mono">
                  <span className="text-ink">{s.id.slice(0, 12)}…</span>
                  <span className="text-muted ml-2">created {formatRelative(s.createdAt)}</span>
                </div>
                <Button size="sm" variant="ghost" onClick={() => revokeSession.mutate(s.id)}>
                  Revoke
                </Button>
              </div>
            ))
          )}
        </div>
      </Card>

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
