import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatRelative(iso: string | null | undefined): string {
  if (!iso) return '—';
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso;
  const diffSec = Math.round((Date.now() - ts) / 1000);
  if (diffSec < 60) return `${Math.max(0, diffSec)}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return new Date(ts).toLocaleDateString();
}

export function decisionTone(decision: string): 'allow' | 'review' | 'block' {
  if (decision === 'allowed' || decision === 'approved' || decision === 'approved_and_executed') {
    return 'allow';
  }
  if (decision === 'pending_approval' || decision === 'pending' || decision === 'needs_review') {
    return 'review';
  }
  return 'block';
}
