'use client';

import React, { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, FileCheck2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import type { AuditEntry, CheckpointRecord } from '@/lib/types';
import { decisionTone, formatRelative, timeRangeToSince } from '@/lib/utils';
import { Badge, Button, Card, Skeleton } from '@/components/ui/primitives';
import { useToast } from '@/components/Providers';
import { useAppSession } from '@/components/app/AppContext';
import { QueryError } from '@/components/app/QueryError';

export default function AuditPage() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();
  const { session, timeRange } = useAppSession();
  const activeTenantId = session.activeTenant?.id ?? '';
  const sinceIso = useMemo(() => timeRangeToSince(timeRange), [timeRange]);
  const isAdmin = ['owner', 'admin'].includes(session.user.role);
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
    queryKey: ['audit', activeTenantId, 200, timeRange],
    queryFn: () => {
      const qs = new URLSearchParams({ limit: '200' });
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
    mutationFn: () => api<{ valid: boolean; count?: number; brokenAt?: number | null; reason?: string }>('/api/audit/verify'),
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

  function exportJson() {
    const entries = auditData?.entries ?? [];
    const blob = new Blob([JSON.stringify(entries, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `nexora-audit-export-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const latestCheckpoint = checkpointsData?.checkpoints?.[0];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Audit & Integrity</h1>
          <p className="mt-1 text-sm text-muted">
            Append-only SHA-256 hash chain with optional Ed25519 signed checkpoints.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" onClick={() => verifyMutation.mutate()} disabled={verifyMutation.isPending}>
            <ShieldCheck className="h-3.5 w-3.5" /> Verify chain
          </Button>
          {isAdmin && (
            <Button onClick={() => createCheckpoint.mutate()} disabled={createCheckpoint.isPending}>
              <FileCheck2 className="h-3.5 w-3.5" /> Sign checkpoint
            </Button>
          )}
          <Button variant="secondary" onClick={exportJson}>
            <Download className="h-3.5 w-3.5" /> Export JSON
          </Button>
        </div>
      </div>

      {/* Integrity summary */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <Card className="space-y-2">
          <div className="text-xs text-muted">Hash chain status</div>
          {verifyResult ? (
            <div className="flex items-center gap-2">
              {verifyResult.valid ? (
                <ShieldCheck className="h-5 w-5 text-allow" />
              ) : (
                <ShieldAlert className="h-5 w-5 text-block" />
              )}
              <span className={verifyResult.valid ? 'font-semibold text-allow' : 'font-semibold text-block'}>
                {verifyResult.valid ? 'Verified intact' : 'Integrity violation detected'}
              </span>
              {typeof verifyResult.count === 'number' && (
                <span className="font-mono text-xs text-muted">({verifyResult.count} entries)</span>
              )}
            </div>
          ) : (
            <p className="text-sm text-muted">Click &ldquo;Verify chain&rdquo; to stream-verify all entries for this tenant.</p>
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
            <div className="space-y-1 text-xs">
              <div className="flex items-center gap-2">
                <Badge tone={latestCheckpoint.verification?.valid ? 'allow' : 'review'}>
                  {latestCheckpoint.verification?.valid ? 'signature valid' : 'unverified'}
                </Badge>
                <span className="font-mono text-muted">{formatRelative(latestCheckpoint.createdAt)}</span>
              </div>
              <div className="font-mono text-[11px] text-muted truncate">
                key: {latestCheckpoint.signerKeyId || latestCheckpoint.keyId || '—'} · seq: {latestCheckpoint.seq ?? '—'} · head: {latestCheckpoint.headHash || latestCheckpoint.merkleRoot || latestCheckpoint.lastHash || '—'}
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted">No signed checkpoints yet.</p>
          )}
        </Card>
      </div>

      {isLoading ? (
        <Skeleton className="h-72 w-full" />
      ) : auditIsError ? (
        <QueryError
          title="Failed to load audit log"
          error={auditError}
          onRetry={() => refetchAudit()}
          isRetrying={auditFetching}
        />
      ) : (
        <Card className="p-0 overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="border-b border-line bg-bg/60 text-muted">
                <tr>
                  <th className="px-3 py-2 text-left font-medium">Seq</th>
                  <th className="px-3 py-2 text-left font-medium">When</th>
                  <th className="px-3 py-2 text-left font-medium">Agent</th>
                  <th className="px-3 py-2 text-left font-medium">Tool</th>
                  <th className="px-3 py-2 text-left font-medium">Decision</th>
                  <th className="px-3 py-2 text-left font-medium">Entry hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line/60">
                {!(auditData?.entries?.length) ? (
                  <tr>
                    <td colSpan={6} className="px-3 py-10 text-center text-muted">
                      No audit entries recorded for this organization yet.
                    </td>
                  </tr>
                ) : (
                  auditData.entries.map((e) => (
                    <tr key={e.id} className="hover:bg-bg/40">
                      <td className="px-3 py-2 font-mono text-muted">{e.seq}</td>
                      <td className="px-3 py-2 font-mono text-muted whitespace-nowrap">{formatRelative(e.timestamp)}</td>
                      <td className="px-3 py-2 font-mono text-ink whitespace-nowrap">{e.agentId}</td>
                      <td className="px-3 py-2 font-mono whitespace-nowrap">{e.serverId}.{e.toolName}</td>
                      <td className="px-3 py-2 whitespace-nowrap">
                        <Badge tone={decisionTone(e.decision)}>{e.decision}</Badge>
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-muted truncate max-w-[180px]">
                        {e.entryHash}
                      </td>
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
