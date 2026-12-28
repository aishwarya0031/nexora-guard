'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, ShieldAlert, X } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import type { ApprovalRecord } from '@/lib/types';
import { cn, decisionTone, formatRelative } from '@/lib/utils';
import { Badge, Button, Card, Skeleton, Textarea } from '@/components/ui/primitives';
import { useToast } from '@/components/Providers';
import { useAppSession } from '@/components/app/AppContext';

export default function ApprovalsPage() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();
  const { session } = useAppSession();
  const canResolve = ['owner', 'admin', 'reviewer'].includes(session.user.role);

  const [statusFilter, setStatusFilter] = useState<'pending' | 'all'>('pending');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [note, setNote] = useState('');

  const { data, isLoading, error } = useQuery({
    queryKey: ['approvals', statusFilter],
    queryFn: () =>
      api<{ approvals: ApprovalRecord[] }>(
        statusFilter === 'pending' ? '/api/approvals?status=pending' : '/api/approvals'
      ),
    refetchInterval: 15_000,
  });

  const approvals = useMemo(() => data?.approvals ?? [], [data?.approvals]);
  const selected =
    approvals.find((a) => a.id === selectedId) ?? approvals[0] ?? null;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName)) return;
      if (!approvals.length) return;
      const idx = approvals.findIndex((a) => a.id === selected?.id);
      if (e.key === 'j' || e.key === 'ArrowDown') {
        const next = approvals[Math.min(approvals.length - 1, idx + 1)];
        if (next) setSelectedId(next.id);
      } else if (e.key === 'k' || e.key === 'ArrowUp') {
        const prev = approvals[Math.max(0, idx - 1)];
        if (prev) setSelectedId(prev.id);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [approvals, selected]);

  const resolveMutation = useMutation({
    mutationFn: ({ id, decision, noteText }: { id: string; decision: 'approve' | 'reject'; noteText: string }) =>
      api<{ approval: ApprovalRecord }>(`/api/approvals/${encodeURIComponent(id)}/resolve`, {
        method: 'POST',
        body: JSON.stringify({ decision, note: noteText }),
      }),
    onSuccess: (res) => {
      setNote('');
      queryClient.invalidateQueries({ queryKey: ['approvals'] });
      queryClient.invalidateQueries({ queryKey: ['metrics'] });
      queryClient.invalidateQueries({ queryKey: ['audit'] });
      pushToast(`Approval ${res.approval.status}`, res.approval.status === 'approved' ? 'allow' : 'block');
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to resolve approval', 'block');
    },
  });

  function submitDecision(decision: 'approve' | 'reject') {
    if (!selected) return;
    if (!note.trim()) {
      pushToast('A decision note is required before resolving.', 'review');
      return;
    }
    resolveMutation.mutate({ id: selected.id, decision, noteText: note.trim() });
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Approval Inbox</h1>
          <p className="mt-1 text-sm text-muted">
            Reviewer identity is derived strictly from your session cookie. Use <kbd className="font-mono text-xs border border-line px-1 rounded">J</kbd>/<kbd className="font-mono text-xs border border-line px-1 rounded">K</kbd> to navigate.
          </p>
        </div>
        <div className="flex gap-1.5 rounded-md border border-line bg-panel p-1">
          <button
            type="button"
            onClick={() => setStatusFilter('pending')}
            className={cn(
              'rounded px-2.5 py-1 text-xs font-medium transition-colors',
              statusFilter === 'pending' ? 'bg-review/15 text-review' : 'text-muted hover:text-ink'
            )}
          >
            Pending
          </button>
          <button
            type="button"
            onClick={() => setStatusFilter('all')}
            className={cn(
              'rounded px-2.5 py-1 text-xs font-medium transition-colors',
              statusFilter === 'all' ? 'bg-allow/15 text-allow' : 'text-muted hover:text-ink'
            )}
          >
            All history
          </button>
        </div>
      </div>

      {isLoading ? (
        <Skeleton className="h-80 w-full" />
      ) : error ? (
        <Card className="p-6 text-sm text-block border-block/40">
          Failed to load approvals: {error instanceof Error ? error.message : 'Unknown error'}
        </Card>
      ) : approvals.length === 0 ? (
        <Card className="p-10 text-center space-y-2">
          <p className="text-sm font-medium text-ink">No {statusFilter === 'pending' ? 'pending ' : ''}approvals</p>
          <p className="text-xs text-muted">
            High-risk tool calls requiring human sign-off will appear here automatically.
          </p>
        </Card>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <Card className="p-0 overflow-hidden lg:col-span-1">
            <ul className="divide-y divide-line/60 max-h-[600px] overflow-y-auto">
              {approvals.map((a) => {
                const active = selected?.id === a.id;
                return (
                  <li key={a.id}>
                    <button
                      type="button"
                      onClick={() => setSelectedId(a.id)}
                      className={cn(
                        'w-full text-left px-3.5 py-3 transition-colors space-y-1.5',
                        active ? 'bg-bg border-l-2 border-l-review' : 'hover:bg-bg/40 border-l-2 border-l-transparent'
                      )}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-medium text-ink truncate">
                          {a.serverId}.{a.toolName}
                        </span>
                        <Badge tone={decisionTone(a.status)}>{a.status}</Badge>
                      </div>
                      <div className="flex items-center justify-between text-[11px] font-mono text-muted">
                        <span>{a.agentId}</span>
                        <span>{formatRelative(a.createdAt)}</span>
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          </Card>

          {selected && (
            <Card className="lg:col-span-2 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-line/60 pb-4">
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="font-mono text-lg font-semibold">
                      {selected.serverId}.{selected.toolName}
                    </h2>
                    <Badge tone={decisionTone(selected.status)}>{selected.status}</Badge>
                    <Badge tone={selected.riskLevel === 'critical' || selected.riskLevel === 'high' ? 'block' : 'review'}>
                      {selected.riskLevel}
                    </Badge>
                  </div>
                  <p className="mt-1 text-xs text-muted">{selected.reason}</p>
                </div>
                <span className="font-mono text-[11px] text-muted">ID {selected.id.slice(0, 12)}</span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div className="rounded-md border border-line/70 bg-bg p-3">
                  <div className="text-muted">Agent</div>
                  <div className="mt-0.5 font-mono text-ink">{selected.agentId}</div>
                </div>
                <div className="rounded-md border border-line/70 bg-bg p-3">
                  <div className="text-muted">Args binding hash</div>
                  <div className="mt-0.5 font-mono text-ink truncate">{selected.argsHash}</div>
                </div>
                <div className="rounded-md border border-line/70 bg-bg p-3">
                  <div className="text-muted">Session</div>
                  <div className="mt-0.5 font-mono text-ink truncate">{selected.sessionId}</div>
                </div>
                <div className="rounded-md border border-line/70 bg-bg p-3">
                  <div className="text-muted">Expires</div>
                  <div className="mt-0.5 font-mono text-ink">{formatRelative(selected.expiresAt, { expiry: true })}</div>
                </div>
              </div>

              {selected.guardrailFlags?.length > 0 && (
                <div className="space-y-2">
                  <h3 className="text-xs font-semibold text-review flex items-center gap-1.5">
                    <ShieldAlert className="h-3.5 w-3.5" /> Guardrail flags
                  </h3>
                  <ul className="space-y-1.5">
                    {selected.guardrailFlags.map((f, i) => (
                      <li key={i} className="rounded-md border border-review/30 bg-review/10 px-3 py-2 text-xs">
                        <span className="font-mono font-semibold text-review">{f.ruleId}</span>
                        <span className="text-muted ml-2">({f.severity})</span>
                        <p className="mt-0.5 text-ink">{f.message}</p>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div>
                <h3 className="text-xs font-semibold text-muted mb-1.5">Redacted arguments</h3>
                <pre className="rounded-md border border-line bg-bg p-3 font-mono text-xs text-ink overflow-x-auto max-h-56">
                  {JSON.stringify(selected.argsRedacted ?? {}, null, 2)}
                </pre>
              </div>

              {selected.status === 'pending' ? (
                canResolve ? (
                  <div className="space-y-3 border-t border-line/60 pt-4">
                    <div>
                      <label htmlFor="approval-note" className="block text-xs font-medium text-muted mb-1.5">
                        Decision note <span className="text-block">*</span> (required and recorded in audit log)
                      </label>
                      <Textarea
                        id="approval-note"
                        rows={2}
                        required
                        value={note}
                        onChange={(e) => setNote(e.target.value)}
                        placeholder="Explain why you are approving or rejecting this call..."
                      />
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <Button
                        variant="primary"
                        disabled={resolveMutation.isPending || !note.trim()}
                        onClick={() => submitDecision('approve')}
                      >
                        <Check className="h-4 w-4" /> Approve single-use call
                      </Button>
                      <Button
                        variant="danger"
                        disabled={resolveMutation.isPending || !note.trim()}
                        onClick={() => submitDecision('reject')}
                      >
                        <X className="h-4 w-4" /> Reject
                      </Button>
                    </div>
                  </div>
                ) : (
                  <p className="text-xs text-muted border-t border-line/60 pt-4">
                    Viewer role is read-only. Reviewer, admin, or owner role is required to resolve approvals.
                  </p>
                )
              ) : (
                <div className="rounded-md border border-line/70 bg-bg p-3 text-xs space-y-1">
                  <div className="text-muted">
                    Resolved by <span className="font-mono text-ink">{selected.resolvedBy || '—'}</span>{' '}
                    ({formatRelative(selected.resolvedAt)})
                  </div>
                  {selected.resolutionNote && (
                    <div className="text-ink">Note: {selected.resolutionNote}</div>
                  )}
                </div>
              )}
            </Card>
          )}
        </div>
      )}
    </div>
  );
}
