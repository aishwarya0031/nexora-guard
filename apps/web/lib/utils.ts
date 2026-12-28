import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatRelative(
  iso: string | null | undefined,
  opts?: { expiry?: boolean }
): string {
  if (!iso) return '—';
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso;
  const diffSec = Math.round((Date.now() - ts) / 1000);
  if (diffSec < 0) {
    const absSec = Math.abs(diffSec);
    if (absSec < 60) return `in ${absSec}s`;
    if (absSec < 3600) return `in ${Math.floor(absSec / 60)}m`;
    if (absSec < 86400) return `in ${Math.floor(absSec / 3600)}h`;
    return `in ${Math.floor(absSec / 86400)}d`;
  }
  if (opts?.expiry) return 'expired';
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return new Date(ts).toLocaleDateString();
}

const ADMIN_AUDIT_DECISIONS = new Set([
  'agent_registered',
  'agent_updated',
  'agent_enabled',
  'agent_disabled',
  'agent_token_rotated',
  'agent_token_revoked',
  'policy_rule_created',
  'policy_rule_updated',
  'policy_rule_revoked',
  'approval_granted',
  'approval_rejected',
]);

export function isAdminAuditDecision(decision: string): boolean {
  return ADMIN_AUDIT_DECISIONS.has(decision);
}

export function decisionTone(decision: string): 'allow' | 'review' | 'block' | 'muted' {
  if (ADMIN_AUDIT_DECISIONS.has(decision)) return 'muted';
  if (decision === 'allowed' || decision === 'approved' || decision === 'approved_and_executed' || decision === 'pinned') {
    return 'allow';
  }
  if (decision === 'pending_approval' || decision === 'pending' || decision === 'needs_review') {
    return 'review';
  }
  return 'block';
}

export function timeRangeToSince(range: '15m' | '1h' | '24h' | '7d' | 'all'): string | undefined {
  const now = Date.now();
  if (range === '15m') return new Date(now - 15 * 60_000).toISOString();
  if (range === '1h') return new Date(now - 60 * 60_000).toISOString();
  if (range === '24h') return new Date(now - 24 * 60 * 60_000).toISOString();
  if (range === '7d') return new Date(now - 7 * 24 * 60 * 60_000).toISOString();
  return undefined;
}
