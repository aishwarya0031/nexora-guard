'use client';

import React, { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, FileCheck2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import type { AuditEntry, CheckpointRecord } from '@/lib/types';
import { decisionTone, formatRelative, timeRangeToSince } from '@/lib/utils';
import { Badge, Button, Card, Skeleton } from '@/components/ui/primitives';
import { CopyButton } from '@/components/ui/CopyButton';
import { Drawer } from '@/components/ui/Drawer';
import { EmptyState } from '@/components/ui/EmptyState';
import { PageHeader } from '@/components/ui/PageHeader';
import { useToast } from '@/components/Providers';
import { useAppSession } from '@/components/app/AppContext';
import { QueryError } from '@/components/app/QueryError';

const AUDIT_FETCH_LIMIT = 200;

export default function AuditPage() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();
  const { session, timeRange } = useAppSession();
  const activeTenantId = session.activeTenant?.id ?? '';
  const sinceIso = useMemo(() => timeRangeToSince(timeRange), [timeRange]);
  const isAdmin = ['owner', 'admin'].includes(session.user.role);
  const [selectedEntry, setSelectedEntry] = useState<AuditEntry | null>(null);
  const [verifyResult, setVerifyResult] = useState<{
    valid: boolean;
    count?: number;
    brokenAt?: number | null;
    reason?: string;
  } | null>(null);

  const {
    data: auditData,
    isLoading,
    isError: auditIsError,
    error: auditError,
    refetch: refetchAudit,
    isFetching: auditFetching,
  } = useQuery({
    queryKey: ['audit', activeTenantId, AUDIT_FETCH_LIMIT, timeRange],
    queryFn: () => {
      const qs = new URLSearchParams({ limit: String(AUDIT_FETCH_LIMIT) });
      if (sinceIso) qs.set('since', sinceIso);
      return api<{ entries: AuditEntry[] }>(`/api/audit?${qs.toString()}`);
    },
  });

  const {
    data: checkpointsData,
    isError: checkpointsIsError,
    error: checkpointsError,
    refetch: refetchCheckpoints,
    isFetching: checkpointsFetching,
  } = useQuery({
    queryKey: ['audit-checkpoints', activeTenantId],
    queryFn: () => api<{ checkpoints: CheckpointRecord[] }>('/api/audit/checkpoints?limit=20'),
  });

  const verifyMutation = useMutation({
    mutationFn: () =>
      api<{ valid: boolean; count?: number; brokenAt?: number | null; reason?: string }>(
        '/api/audit/verify'
      ),
    onSuccess: (res) => {
      setVerifyResult(res);
      pushToast(
        res.valid ? 'Audit hash chain verified intact' : 'Audit hash chain integrity check FAILED',
        res.valid ? 'allow' : 'block'
      );
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Verification failed', 'block');
    },
  });

  const createCheckpoint = useMutation({
    mutationFn: () => api('/api/audit/checkpoints', { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['audit-checkpoints'] });
      pushToast('Signed Ed25519 checkpoint created', 'allow');
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Checkpoint creation failed', 'block');
    },
  });

  const entries = useMemo(() => auditData?.entries ?? [], [auditData?.entries]);

  function exportJson() {
    const blob = new Blob([JSON.stringify(entries, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `nexora-audit-export-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const latestCheckpoint = checkpointsData?.checkpoints?.[0];
  const latestHead =
    latestCheckpoint?.headHash || latestCheckpoint?.merkleRoot || latestCheckpoint?.lastHash || '';

  return (
    <div className="space-y-6">
      <PageHeader
        title="Audit & Integrity"
        description="Append-only SHA-256 hash chain with optional Ed25519 signed checkpoints."
        actions={
          <>
            <Button
              variant="secondary"
              loading={verifyMutation.isPending}
              onClick={() => verifyMutation.mutate()}
              disabled={verifyMutation.isPending}
            >
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" /> Verify chain
            </Button>
            {isAdmin && (
              <Button
                loading={createCheckpoint.isPending}
                onClick={() => createCheckpoint.mutate()}
                disabled={createCheckpoint.isPending}
              >
                <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" /> Sign checkpoint
              </Button>
            )}
            <Button
              variant="secondary"
              onClick={exportJson}
              disabled={isLoading || auditIsError || entries.length === 0}
              title={`Exports the currently loaded rows only (max ${AUDIT_FETCH_LIMIT})`}
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" /> Export loaded ({entries.length}/{AUDIT_FETCH_LIMIT})
            </Button>
          </>
        }
      />

      {/* Integrity summary */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <Card className="space-y-2">
          <div className="text-xs text-muted">Hash chain status</div>
          {verifyResult ? (
            <div className="flex flex-wrap items-center gap-2">
              {verifyResult.valid ? (
                <ShieldCheck className="h-5 w-5 text-allow" aria-hidden="true" />
              ) : (
                <ShieldAlert className="h-5 w-5 text-block" aria-hidden="true" />
              )}
              <span className={verifyResult.valid ? 'font-semibold text-allow' : 'font-semibold text-block'}>
                {verifyResult.valid ? 'Verified intact' : 'Integrity violation detected'}
              </span>
              {typeof verifyResult.count === 'number' && (
                <span className="font-mono text-xs text-muted">({verifyResult.count} entries)</span>
              )}
            </div>
          ) : (
            <p className="text-sm text-muted">
              Click &ldquo;Verify chain&rdquo; to stream-verify all entries for this tenant.
            </p>
          )}
        </Card>
        <Card className="space-y-2">
          <div className="text-xs text-muted">Latest Ed25519 checkpoint</div>
          {checkpointsIsError ? (
            <QueryError
              compact
              title="Failed to load checkpoints"
              error={checkpointsError}
              onRetry={() => refetchCheckpoints()}
              isRetrying={checkpointsFetching}
            />
          ) : latestCheckpoint ? (
            <div className="space-y-1.5 text-xs">
              <div className="flex items-center gap-2">
                <Badge tone={latestCheckpoint.verification?.valid ? 'allow' : 'review'}>
                  {latestCheckpoint.verification?.valid ? 'signature valid' : 'unverified'}
                </Badge>
                <span className="font-mono text-muted">{formatRelative(latestCheckpoint.createdAt)}</span>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-muted">
                <span className="truncate">
                  key: {latestCheckpoint.signerKeyId || latestCheckpoint.keyId || '—'} · seq:{' '}
                  {latestCheckpoint.seq ?? '—'} · head: {latestHead || '—'}
                </span>
                {latestHead && (
                  <CopyButton
                    value={latestHead}
                    label="Copy head"
                    copiedLabel="Copied"
                    variant="ghost"
                    size="sm"
                    className="h-7 shrink-0 px-2 text-[11px]"
                    onCopied={() => pushToast('Checkpoint head hash copied', 'allow')}
                  />
                )}
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted">No signed checkpoints yet.</p>
          )}
        </Card>
      </div>

      {isLoading ? (
        <Skeleton className="h-72 w-full rounded-card" />
      ) : auditIsError ? (
        <QueryError
          title="Failed to load audit log"
          error={auditError}
          onRetry={() => refetchAudit()}
          isRetrying={auditFetching}
        />
      ) : entries.length === 0 ? (
        <EmptyState
          icon={<FileCheck2 className="h-5 w-5" />}
          title="No audit entries yet"
          description="No audit entries have been recorded for this organization in the selected window."
        />
      ) : (
        <Card className="p-0 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line-subtle px-3.5 py-2 text-[11px] font-mono text-muted">
            <span>Showing {entries.length} loaded entries (capped at {AUDIT_FETCH_LIMIT})</span>
            <span>Export JSON includes loaded rows only</span>
          </div>
          <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
            <table className="w-full text-xs">
              <thead className="sticky top-0 z-10 border-b border-line bg-panel text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 text-left font-medium">Seq</th>
                  <th scope="col" className="px-3 py-2 text-left font-medium">When</th>
                  <th scope="col" className="px-3 py-2 text-left font-medium">Agent</th>
                  <th scope="col" className="px-3 py-2 text-left font-medium">Tool</th>
                  <th scope="col" className="px-3 py-2 text-left font-medium">Decision</th>
                  <th scope="col" className="px-3 py-2 text-left font-medium">Entry hash</th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle">
                {entries.map((e) => (
                  <tr
                    key={e.id}
                    onClick={() => setSelectedEntry(e)}
                    className="cursor-pointer transition-colors hover:bg-raised/60"
                  >
                    <td className="px-3 py-2.5 font-mono tabular-nums text-muted">{e.seq}</td>
                    <td className="px-3 py-2.5 font-mono text-muted whitespace-nowrap">
                      {formatRelative(e.timestamp)}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-ink whitespace-nowrap">{e.agentId}</td>
                    <td className="px-3 py-2.5 font-mono whitespace-nowrap">
                      {e.serverId}.{e.toolName}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <Badge tone={decisionTone(e.decision)}>{e.decision}</Badge>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-muted truncate max-w-[180px]">
                      {e.entryHash}
                    </td>
                    <td className="px-3 py-2.5 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={(ev) => {
                          ev.stopPropagation();
                          setSelectedEntry(e);
                        }}
                        className="rounded-control px-2 py-1 text-[11px] font-medium text-allow hover:bg-allow/10"
                        aria-label={`Inspect audit entry ${e.seq}`}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      <Drawer
        open={Boolean(selectedEntry)}
        onClose={() => setSelectedEntry(null)}
        title={selectedEntry ? `Audit entry #${selectedEntry.seq}` : 'Audit entry'}
        description={
          selectedEntry ? `${selectedEntry.serverId}.${selectedEntry.toolName} · redacted record` : undefined
        }
        size="md"
      >
        {selectedEntry && (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={decisionTone(selectedEntry.decision)}>{selectedEntry.decision}</Badge>
              <Badge tone={selectedEntry.riskLevel === 'critical' || selectedEntry.riskLevel === 'high' ? 'block' : 'muted'}>
                {selectedEntry.riskLevel}
              </Badge>
              <span className="font-mono text-muted">
                {new Date(selectedEntry.timestamp).toLocaleString()}
              </span>
            </div>

            <dl className="grid grid-cols-2 gap-3">
              <div className="col-span-2 rounded-control border border-line-subtle bg-bg p-3">
                <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">Reason</dt>
                <dd className="mt-1 text-ink">{selectedEntry.reason || '—'}</dd>
              </div>
              <div className="rounded-control border border-line-subtle bg-bg p-3">
                <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">Agent</dt>
                <dd className="mt-1 font-mono text-ink break-all">{selectedEntry.agentId}</dd>
              </div>
              <div className="rounded-control border border-line-subtle bg-bg p-3">
                <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">Latency</dt>
                <dd className="mt-1 font-mono tabular-nums text-ink">{selectedEntry.latencyMs?.toFixed(1)}ms</dd>
              </div>
              <div className="col-span-2 rounded-control border border-line-subtle bg-bg p-3">
                <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">Session</dt>
                <dd className="mt-1 flex flex-wrap items-center justify-between gap-2">
                  <span className="min-w-0 flex-1 font-mono text-ink break-all">{selectedEntry.sessionId}</span>
                  <CopyButton
                    value={selectedEntry.sessionId}
                    label="Copy session"
                    copiedLabel="Copied"
                    variant="ghost"
                    size="sm"
                    className="h-7 shrink-0 px-2 text-[11px]"
                    onCopied={() => pushToast('Session ID copied', 'allow')}
                  />
                </dd>
              </div>
              <div className="col-span-2 rounded-control border border-line-subtle bg-bg p-3">
                <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">Redactions (no raw secrets)</dt>
                <dd className="mt-1 font-mono text-ink">
                  {selectedEntry.redactions?.count ?? 0} total
                  {selectedEntry.redactions?.categories && Object.keys(selectedEntry.redactions.categories).length > 0 && (
                    <span className="ml-2 text-muted">
                      ({Object.entries(selectedEntry.redactions.categories).map(([k, v]) => `${k}: ${v}`).join(', ')})
                    </span>
                  )}
                </dd>
              </div>
              <div className="col-span-2 rounded-control border border-line-subtle bg-bg p-3">
                <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">Previous hash</dt>
                <dd className="mt-1 flex flex-wrap items-center justify-between gap-2">
                  <span className="min-w-0 flex-1 font-mono text-ink break-all">{selectedEntry.prevHash}</span>
                  <CopyButton
                    value={selectedEntry.prevHash}
                    label="Copy prev"
                    copiedLabel="Copied"
                    variant="ghost"
                    size="sm"
                    className="h-7 shrink-0 px-2 text-[11px]"
                    onCopied={() => pushToast('Previous hash copied', 'allow')}
                  />
                </dd>
              </div>
              <div className="col-span-2 rounded-control border border-line-subtle bg-bg p-3">
                <dt className="font-mono text-[10px] uppercase tracking-[0.08em] text-muted">Entry hash</dt>
                <dd className="mt-1 flex flex-wrap items-center justify-between gap-2">
                  <span className="min-w-0 flex-1 font-mono text-ink break-all">{selectedEntry.entryHash}</span>
                  <CopyButton
                    value={selectedEntry.entryHash}
                    label="Copy hash"
                    copiedLabel="Copied"
                    variant="ghost"
                    size="sm"
                    className="h-7 shrink-0 px-2 text-[11px]"
                    onCopied={() => pushToast('Entry hash copied', 'allow')}
                  />
                </dd>
              </div>
            </dl>
          </div>
        )}
      </Drawer>
    </div>
  );
}
