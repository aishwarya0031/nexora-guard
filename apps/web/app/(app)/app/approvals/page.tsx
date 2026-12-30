'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowLeft,
  Check,
  CheckCircle2,
  Clock,
  Lock,
  ReceiptText,
  ShieldAlert,
  X,
} from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import type { ApprovalRecord } from '@/lib/types';
import { cn, decisionTone, formatRelative } from '@/lib/utils';
import { Badge, Button, Card, Skeleton, Textarea } from '@/components/ui/primitives';
import { CopyButton } from '@/components/ui/CopyButton';
import { EmptyState } from '@/components/ui/EmptyState';
import { PageHeader } from '@/components/ui/PageHeader';
import { useToast } from '@/components/Providers';
import { useAppSession } from '@/components/app/AppContext';
import { QueryError } from '@/components/app/QueryError';

const NOTE_MAX_LENGTH = 1000;
const EXPIRY_WARN_MS = 2 * 60_000;

function useNow(intervalMs = 1000): number | null {
  const [nowMs, setNowMs] = useState<number | null>(null);
  useEffect(() => {
    setNowMs(Date.now());
    const id = window.setInterval(() => {
      setNowMs(Date.now());
    }, intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs]);
  return nowMs;
}

function formatCountdown(
  expiresAt: string,
  nowMs: number | null
): { label: string; expired: boolean; warning: boolean; exactIso: string } {
  const targetMs = Date.parse(expiresAt);
  if (Number.isNaN(targetMs)) {
    return { label: expiresAt || '—', expired: false, warning: false, exactIso: expiresAt || '' };
  }
  const exactIso = new Date(targetMs).toLocaleString();
  if (nowMs === null) {
    return { label: '—', expired: false, warning: false, exactIso };
  }
  const remainingMs = targetMs - nowMs;
  if (remainingMs <= 0) {
    return { label: 'Expired', expired: true, warning: false, exactIso };
  }
  const totalSec = Math.ceil(remainingMs / 1000);
  const hours = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  const label =
    hours > 0
      ? `${hours}h ${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`
      : `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  return { label, expired: false, warning: remainingMs < EXPIRY_WARN_MS, exactIso };
}

export default function ApprovalsPage() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();
  const { session } = useAppSession();
  const activeTenantId = session.activeTenant?.id ?? '';
  const canResolve = ['owner', 'admin', 'reviewer'].includes(session.user.role);
  const nowMs = useNow(1000);

  const [statusFilter, setStatusFilter] = useState<'pending' | 'all'>('pending');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [mobileView, setMobileView] = useState<'list' | 'detail'>('list');
  const [note, setNote] = useState('');
  const [verdictStamp, setVerdictStamp] = useState<{
    status: string;
    toolLabel: string;
  } | null>(null);

  const itemRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const backButtonRef = useRef<HTMLButtonElement | null>(null);
  const pendingFocusIdRef = useRef<string | null>(null);
  const prevTenantRef = useRef(activeTenantId);
  const stampTimerRef = useRef<number | null>(null);

  // Clear local selection, drafted note, mobile view, and feedback when switching organizations.
  useEffect(() => {
    if (prevTenantRef.current !== activeTenantId) {
      prevTenantRef.current = activeTenantId;
      setSelectedId(null);
      setNote('');
      setMobileView('list');
      setVerdictStamp(null);
    }
  }, [activeTenantId]);

  useEffect(() => {
    return () => {
      if (stampTimerRef.current !== null) window.clearTimeout(stampTimerRef.current);
    };
  }, []);

  const {
    data,
    isLoading,
    isError,
    error,
    refetch,
    isFetching,
  } = useQuery({
    queryKey: ['approvals', activeTenantId, statusFilter],
    queryFn: () =>
      api<{ approvals: ApprovalRecord[] }>(
        statusFilter === 'pending' ? '/api/approvals?status=pending' : '/api/approvals'
      ),
    refetchInterval: 15_000,
  });

  const approvals = useMemo(() => data?.approvals ?? [], [data?.approvals]);
  const selected = useMemo(
    () => approvals.find((a) => a.id === selectedId) ?? approvals[0] ?? null,
    [approvals, selectedId]
  );

  // If the selected record disappears (e.g. resolved/expired externally), reset drafted note.
  const activeSelectedId = selected?.id ?? null;
  const lastSelectedIdRef = useRef<string | null>(activeSelectedId);
  useEffect(() => {
    if (lastSelectedIdRef.current !== activeSelectedId) {
      lastSelectedIdRef.current = activeSelectedId;
      setNote('');
    }
  }, [activeSelectedId]);

  // Apply queued focus move after resolving an approval.
  useEffect(() => {
    const nextFocusId = pendingFocusIdRef.current;
    if (!nextFocusId) return;
    const btn = itemRefs.current[nextFocusId];
    if (btn) {
      btn.focus();
      pendingFocusIdRef.current = null;
    }
  }, [approvals, selectedId]);

  const selectApproval = useCallback((id: string, opts?: { openMobileDetail?: boolean; focusButton?: boolean }) => {
    setSelectedId(id);
    if (opts?.openMobileDetail) {
      setMobileView('detail');
      window.setTimeout(() => backButtonRef.current?.focus(), 0);
    }
    if (opts?.focusButton) {
      itemRefs.current[id]?.focus();
    }
  }, []);

  const returnToList = useCallback(() => {
    setMobileView('list');
    if (selected?.id) {
      window.setTimeout(() => itemRefs.current[selected.id]?.focus(), 0);
    }
  }, [selected?.id]);

  // Keyboard navigation: J/K/ArrowDown/ArrowUp across inbox items; Escape returns to list on mobile.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // Never intercept shortcuts when a modal dialog, alertdialog, or command palette is open.
      if (document.querySelector('[role="dialog"], [role="alertdialog"], [aria-modal="true"]')) {
        return;
      }
      if (e.key === 'Escape' && mobileView === 'detail') {
        e.preventDefault();
        returnToList();
        return;
      }
      const target = e.target as HTMLElement | null;
      if (target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName)) return;
      if (!approvals.length) return;
      const idx = approvals.findIndex((a) => a.id === selected?.id);
      if (e.key === 'j' || e.key === 'ArrowDown') {
        e.preventDefault();
        const nextIdx = idx < 0 ? 0 : Math.min(approvals.length - 1, idx + 1);
        const next = approvals[nextIdx];
        if (next) selectApproval(next.id, { focusButton: mobileView === 'list' });
      } else if (e.key === 'k' || e.key === 'ArrowUp') {
        e.preventDefault();
        const prevIdx = idx < 0 ? 0 : Math.max(0, idx - 1);
        const prev = approvals[prevIdx];
        if (prev) selectApproval(prev.id, { focusButton: mobileView === 'list' });
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [approvals, mobileView, returnToList, selectApproval, selected?.id]);

  const resolveMutation = useMutation({
    mutationFn: ({
      id,
      decision,
      noteText,
    }: {
      id: string;
      decision: 'approve' | 'reject';
      noteText: string;
      nextId: string | null;
      toolLabel: string;
    }) =>
      api<{ approval: ApprovalRecord }>(`/api/approvals/${encodeURIComponent(id)}/resolve`, {
        method: 'POST',
        body: JSON.stringify({ decision, note: noteText }),
      }),
    onSuccess: (res, vars) => {
      setNote('');
      setVerdictStamp({ status: res.approval.status, toolLabel: vars.toolLabel });
      if (stampTimerRef.current !== null) window.clearTimeout(stampTimerRef.current);
      stampTimerRef.current = window.setTimeout(() => setVerdictStamp(null), 4000);

      if (statusFilter === 'pending') {
        setSelectedId(vars.nextId);
        pendingFocusIdRef.current = vars.nextId;
        if (!vars.nextId) {
          setMobileView('list');
        }
      }

      queryClient.invalidateQueries({ queryKey: ['approvals'] });
      queryClient.invalidateQueries({ queryKey: ['metrics'] });
      queryClient.invalidateQueries({ queryKey: ['audit'] });
      pushToast(
        `Approval ${res.approval.status}`,
        res.approval.status === 'approved' ? 'allow' : 'block'
      );
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to resolve approval', 'block');
    },
  });

  const selectedExpiry = useMemo(
    () => (selected ? formatCountdown(selected.expiresAt, nowMs) : null),
    [selected, nowMs]
  );
  const isSelectedExpired = Boolean(selected?.status === 'pending' && selectedExpiry?.expired);

  function submitDecision(decision: 'approve' | 'reject') {
    if (!selected) return;
    if (selected.status !== 'pending') return;
    if (isSelectedExpired) {
      pushToast('This approval request has expired and cannot be resolved.', 'block');
      return;
    }
    if (!note.trim()) {
      pushToast('A decision note is required before resolving.', 'review');
      return;
    }
    const idx = approvals.findIndex((a) => a.id === selected.id);
    const remaining = approvals.filter((a) => a.id !== selected.id);
    const nextItem = remaining[idx] ?? remaining[Math.max(0, idx - 1)] ?? null;

    resolveMutation.mutate({
      id: selected.id,
      decision,
      noteText: note.trim(),
      nextId: nextItem?.id ?? null,
      toolLabel: `${selected.serverId}.${selected.toolName}`,
    });
  }

  function handleFilterKeyDown(e: React.KeyboardEvent, current: 'pending' | 'all') {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft' || e.key === 'Home' || e.key === 'End') {
      e.preventDefault();
      const next =
        e.key === 'Home' ? 'pending' : e.key === 'End' ? 'all' : current === 'pending' ? 'all' : 'pending';
      setStatusFilter(next);
      setMobileView('list');
      document.getElementById(`approvals-filter-${next}`)?.focus();
    }
  }

  const filterBar = (
    <div
      role="tablist"
      aria-label="Filter approvals"
      className="inline-flex gap-1 rounded-control border border-line bg-panel p-1"
    >
      <button
        id="approvals-filter-pending"
        type="button"
        role="tab"
        aria-selected={statusFilter === 'pending'}
        tabIndex={statusFilter === 'pending' ? 0 : -1}
        onClick={() => {
          setStatusFilter('pending');
          setMobileView('list');
        }}
        onKeyDown={(e) => handleFilterKeyDown(e, 'pending')}
        className={cn(
          'inline-flex min-h-[36px] items-center gap-1.5 rounded-control px-3 py-1.5 text-xs font-medium transition-colors duration-[120ms]',
          statusFilter === 'pending'
            ? 'bg-review/15 text-review border border-review/30'
            : 'text-muted hover:text-ink border border-transparent'
        )}
      >
        Pending
        {statusFilter === 'pending' && !isLoading && !isError && (
          <span className="font-mono text-[10px] tabular-nums">{approvals.length}</span>
        )}
      </button>
      <button
        id="approvals-filter-all"
        type="button"
        role="tab"
        aria-selected={statusFilter === 'all'}
        tabIndex={statusFilter === 'all' ? 0 : -1}
        onClick={() => {
          setStatusFilter('all');
          setMobileView('list');
        }}
        onKeyDown={(e) => handleFilterKeyDown(e, 'all')}
        className={cn(
          'inline-flex min-h-[36px] items-center gap-1.5 rounded-control px-3 py-1.5 text-xs font-medium transition-colors duration-[120ms]',
          statusFilter === 'all'
            ? 'bg-raised text-ink border border-line'
            : 'text-muted hover:text-ink border border-transparent'
        )}
      >
        All history
      </button>
    </div>
  );

  return (
    <div className="space-y-5">
      <PageHeader
        title="Approval Inbox"
        description={
          <>
            Reviewer identity is derived strictly from your session cookie. Use{' '}
            <kbd className="rounded border border-line bg-panel px-1 font-mono text-xs text-ink">J</kbd>
            /
            <kbd className="rounded border border-line bg-panel px-1 font-mono text-xs text-ink">K</kbd>{' '}
            to navigate.
          </>
        }
        actions={filterBar}
      />

      {verdictStamp && (
        <div
          role="status"
          aria-live="polite"
          className={cn(
            'flex items-center gap-2.5 rounded-card border px-4 py-3 text-xs transition-opacity duration-[200ms] motion-reduce:transition-none',
            verdictStamp.status === 'approved'
              ? 'border-allow/40 bg-allow/10 text-allow'
              : 'border-block/40 bg-block/10 text-block'
          )}
        >
          {verdictStamp.status === 'approved' ? (
            <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          ) : (
            <X className="h-4 w-4 shrink-0" aria-hidden="true" />
          )}
          <span className="font-mono uppercase tracking-[0.06em] font-semibold">
            {verdictStamp.status}
          </span>
          <span className="text-ink/90 truncate">{verdictStamp.toolLabel}</span>
        </div>
      )}

      {isLoading ? (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <Skeleton className="h-80 w-full rounded-card lg:col-span-1" />
          <Skeleton className="h-80 w-full rounded-card lg:col-span-2" />
        </div>
      ) : isError ? (
        <QueryError
          title="Failed to load approvals"
          error={error}
          onRetry={() => refetch()}
          isRetrying={isFetching}
        />
      ) : approvals.length === 0 ? (
        <EmptyState
          icon={<ReceiptText className="h-5 w-5" />}
          title={`No ${statusFilter === 'pending' ? 'pending ' : ''}approvals`}
          description="High-risk tool calls stopped at the gate for human sign-off appear here automatically."
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-start">
          {/* Inbox List (full width on <lg when mobileView === 'list', hidden on <lg when viewing detail) */}
          <Card
            className={cn(
              'p-0 overflow-hidden lg:col-span-1',
              mobileView === 'detail' ? 'hidden lg:block' : 'block'
            )}
          >
            <div className="flex items-center justify-between border-b border-line-subtle px-3.5 py-2.5 text-[11px] font-mono uppercase tracking-[0.08em] text-muted">
              <span>{statusFilter === 'pending' ? 'Pending queue' : 'All requests'}</span>
              <span className="tabular-nums">{approvals.length}</span>
            </div>
            <ul
              aria-label="Approval requests"
              className="divide-y divide-line-subtle max-h-[680px] overflow-y-auto"
            >
              {approvals.map((a) => {
                const active = selected?.id === a.id;
                const itemCountdown = a.status === 'pending' ? formatCountdown(a.expiresAt, nowMs) : null;
                return (
                  <li key={a.id}>
                    <button
                      ref={(el) => {
                        itemRefs.current[a.id] = el;
                      }}
                      type="button"
                      aria-current={active ? 'true' : undefined}
                      onClick={() => selectApproval(a.id, { openMobileDetail: true })}
                      className={cn(
                        'min-h-[64px] w-full text-left px-3.5 py-3 transition-colors duration-[120ms] space-y-1.5 border-l-2 focus:outline-none focus-visible:bg-raised',
                        active
                          ? 'bg-raised border-l-review'
                          : 'hover:bg-raised/50 border-l-transparent'
                      )}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-medium text-ink truncate">
                          {a.serverId}.{a.toolName}
                        </span>
                        <Badge tone={decisionTone(a.status)}>{a.status}</Badge>
                      </div>
                      <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-muted">
                        <span className="truncate">{a.agentId}</span>
                        {itemCountdown ? (
                          <span
                            className={cn(
                              'shrink-0 tabular-nums',
                              itemCountdown.expired
                                ? 'text-block'
                                : itemCountdown.warning
                                  ? 'text-review'
                                  : 'text-muted'
                            )}
                          >
                            {itemCountdown.label}
                          </span>
                        ) : (
                          <span className="shrink-0">{formatRelative(a.createdAt)}</span>
                        )}
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          </Card>

          {/* Receipt Detail (hidden on <lg until an item is tapped; always visible on lg+) */}
          {selected && (
            <div
              className={cn(
                'lg:col-span-2',
                mobileView === 'list' ? 'hidden lg:block' : 'block'
              )}
            >
              <button
                ref={backButtonRef}
                type="button"
                onClick={returnToList}
                className="lg:hidden mb-3 inline-flex min-h-[44px] items-center gap-1.5 rounded-control border border-line-control bg-panel px-3 text-xs font-medium text-ink hover:bg-raised"
              >
                <ArrowLeft className="h-4 w-4" aria-hidden="true" />
                Back to inbox
              </button>

              <article
                aria-label={`Approval receipt for ${selected.serverId}.${selected.toolName}`}
                className="rounded-card border border-line bg-panel overflow-hidden"
              >
                {/* Receipt Header */}
                <div className="border-b border-dashed border-line bg-raised/40 px-4 py-4 sm:px-5 space-y-2.5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.14em] text-muted">
                        <ReceiptText className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span>Gate receipt</span>
                      </div>
                      <h2 className="mt-1 font-mono text-lg font-semibold text-ink break-all">
                        {selected.serverId}.{selected.toolName}
                      </h2>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                      <Badge tone={decisionTone(selected.status)}>{selected.status}</Badge>
                      <Badge
                        tone={
                          selected.riskLevel === 'critical' || selected.riskLevel === 'high'
                            ? 'block'
                            : 'review'
                        }
                      >
                        {selected.riskLevel}
                      </Badge>
                    </div>
                  </div>
                  <p className="text-xs text-muted">{selected.reason}</p>
                  <div className="flex flex-wrap items-center gap-2 pt-0.5 text-[11px] font-mono text-muted">
                    <span>Receipt ID: {selected.id}</span>
                    <CopyButton
                      value={selected.id}
                      label="Copy ID"
                      copiedLabel="ID copied"
                      variant="ghost"
                      size="sm"
                      className="h-7 px-2 text-[11px]"
                      onCopied={() => pushToast('Receipt ID copied', 'allow')}
                    />
                  </div>
                </div>

                {/* Receipt Body */}
                <div className="space-y-5 px-4 py-5 sm:px-5">
                  <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                    <div className="rounded-control border border-line-subtle bg-bg p-3">
                      <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">
                        Agent
                      </dt>
                      <dd className="mt-1 font-mono text-ink break-all">{selected.agentId}</dd>
                    </div>

                    <div
                      className={cn(
                        'rounded-control border p-3',
                        selected.status === 'pending' && selectedExpiry?.expired
                          ? 'border-block/40 bg-block/10'
                          : selected.status === 'pending' && selectedExpiry?.warning
                            ? 'border-review/40 bg-review/10'
                            : 'border-line-subtle bg-bg'
                      )}
                    >
                      <dt className="flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.08em] text-muted">
                        <Clock className="h-3 w-3 shrink-0" aria-hidden="true" />
                        <span>Expires</span>
                      </dt>
                      <dd
                        title={selectedExpiry?.exactIso}
                        className={cn(
                          'mt-1 font-mono tabular-nums font-medium',
                          selected.status === 'pending' && selectedExpiry?.expired
                            ? 'text-block'
                            : selected.status === 'pending' && selectedExpiry?.warning
                              ? 'text-review'
                              : 'text-ink'
                        )}
                      >
                        {selected.status === 'pending'
                          ? selectedExpiry?.label ?? '—'
                          : formatRelative(selected.expiresAt, { expiry: true })}
                      </dd>
                    </div>

                    <div className="rounded-control border border-line-subtle bg-bg p-3 sm:col-span-2">
                      <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">
                        Args binding hash
                      </dt>
                      <dd className="mt-1 flex flex-wrap items-center justify-between gap-2">
                        <span className="min-w-0 flex-1 font-mono text-ink break-all">
                          {selected.argsHash}
                        </span>
                        <CopyButton
                          value={selected.argsHash}
                          label="Copy hash"
                          copiedLabel="Hash copied"
                          variant="ghost"
                          size="sm"
                          className="h-7 shrink-0 px-2 text-[11px]"
                          onCopied={() => pushToast('Args hash copied', 'allow')}
                        />
                      </dd>
                    </div>

                    <div className="rounded-control border border-line-subtle bg-bg p-3 sm:col-span-2">
                      <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">
                        Session
                      </dt>
                      <dd className="mt-1 flex flex-wrap items-center justify-between gap-2">
                        <span className="min-w-0 flex-1 font-mono text-ink break-all">
                          {selected.sessionId}
                        </span>
                        <CopyButton
                          value={selected.sessionId}
                          label="Copy session"
                          copiedLabel="Session copied"
                          variant="ghost"
                          size="sm"
                          className="h-7 shrink-0 px-2 text-[11px]"
                          onCopied={() => pushToast('Session ID copied', 'allow')}
                        />
                      </dd>
                    </div>
                  </dl>

                  {selected.guardrailFlags?.length > 0 && (
                    <section aria-label="Guardrail flags" className="space-y-2">
                      <h3 className="flex items-center gap-1.5 text-xs font-semibold text-review">
                        <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span>Guardrail flags ({selected.guardrailFlags.length})</span>
                      </h3>
                      <ul className="space-y-1.5">
                        {selected.guardrailFlags.map((f, i) => (
                          <li
                            key={`${f.ruleId}-${i}`}
                            className="rounded-control border border-review/30 bg-review/10 px-3 py-2 text-xs"
                          >
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-mono font-semibold text-review">{f.ruleId}</span>
                              <Badge tone={f.severity === 'critical' || f.severity === 'high' ? 'block' : 'review'}>
                                {f.severity}
                              </Badge>
                            </div>
                            <p className="mt-1 text-ink">{f.message}</p>
                          </li>
                        ))}
                      </ul>
                    </section>
                  )}

                  <section aria-label="Redacted arguments">
                    <h3 className="mb-1.5 font-mono text-[10px] uppercase tracking-[0.08em] text-muted">
                      Redacted arguments
                    </h3>
                    <pre className="rounded-control border border-line-subtle bg-bg p-3 font-mono text-xs text-ink overflow-x-auto max-h-56">
                      {JSON.stringify(selected.argsRedacted ?? {}, null, 2)}
                    </pre>
                  </section>

                  {selected.status !== 'pending' && (
                    <div className="rounded-control border border-dashed border-line bg-bg p-3.5 text-xs space-y-1.5">
                      <div className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">
                        Resolution stamp
                      </div>
                      <div className="text-muted">
                        Resolved by{' '}
                        <span className="font-mono text-ink">{selected.resolvedBy || '—'}</span>{' '}
                        ({formatRelative(selected.resolvedAt)})
                      </div>
                      {selected.resolutionNote && (
                        <div className="text-ink">Note: {selected.resolutionNote}</div>
                      )}
                    </div>
                  )}
                </div>

                {/* Sticky Verdict Action Bar */}
                {selected.status === 'pending' && (
                  <div className="sticky bottom-0 z-20 border-t border-line bg-panel/95 px-4 py-3.5 sm:px-5 backdrop-blur-sm">
                    {!canResolve ? (
                      <div className="flex items-center gap-2 text-xs text-muted">
                        <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span>
                          Viewer role is read-only. Reviewer, admin, or owner role is required to resolve approvals.
                        </span>
                      </div>
                    ) : isSelectedExpired ? (
                      <div className="flex items-center gap-2 text-xs text-block">
                        <Clock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span>
                          This approval request has expired and can no longer be resolved. Refresh to update queue status.
                        </span>
                      </div>
                    ) : (
                      <div className="space-y-3">
                        <div>
                          <div className="mb-1.5 flex items-center justify-between gap-2">
                            <label htmlFor="approval-note" className="text-xs font-medium text-muted">
                              Decision note <span className="text-block">*</span>{' '}
                              <span className="font-normal">(recorded in audit log)</span>
                            </label>
                            <span className="font-mono text-[10px] tabular-nums text-muted">
                              {note.length}/{NOTE_MAX_LENGTH}
                            </span>
                          </div>
                          <Textarea
                            id="approval-note"
                            rows={2}
                            maxLength={NOTE_MAX_LENGTH}
                            required
                            value={note}
                            onChange={(e) => setNote(e.target.value)}
                            placeholder="Explain why you are approving or rejecting this call..."
                          />
                        </div>
                        <div className="flex flex-col sm:flex-row gap-2">
                          <Button
                            variant="primary"
                            className="min-h-[44px] sm:flex-1"
                            loading={resolveMutation.isPending && resolveMutation.variables?.decision === 'approve'}
                            disabled={resolveMutation.isPending || !note.trim()}
                            onClick={() => submitDecision('approve')}
                          >
                            <Check className="h-4 w-4" aria-hidden="true" />
                            Approve single-use call
                          </Button>
                          <Button
                            variant="danger"
                            className="min-h-[44px] sm:w-auto"
                            loading={resolveMutation.isPending && resolveMutation.variables?.decision === 'reject'}
                            disabled={resolveMutation.isPending || !note.trim()}
                            onClick={() => submitDecision('reject')}
                          >
                            <X className="h-4 w-4" aria-hidden="true" />
                            Reject
                          </Button>
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </article>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
