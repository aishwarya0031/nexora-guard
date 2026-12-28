'use client';

import React from 'react';
import { AlertTriangle, RotateCw } from 'lucide-react';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/primitives';

export function QueryError({
  title,
  error,
  onRetry,
  isRetrying = false,
  compact = false,
  className,
}: {
  title: string;
  error: unknown;
  onRetry: () => void;
  isRetrying?: boolean;
  compact?: boolean;
  className?: string;
}) {
  const message =
    error instanceof Error && error.message
      ? error.message
      : 'Unable to reach the gateway. Please try again.';

  return (
    <div
      role="alert"
      className={cn(
        'rounded-lg border border-block/40 bg-block/10 text-ink',
        compact ? 'px-3 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs' : 'p-5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 text-sm',
        className
      )}
    >
      <div className="flex items-start gap-2.5 min-w-0">
        <AlertTriangle className={cn('shrink-0 text-block', compact ? 'h-4 w-4 mt-0.5' : 'h-4 w-4 mt-0.5')} aria-hidden="true" />
        <div className="min-w-0">
          <div className="font-medium text-block">{title}</div>
          <p className={cn('text-muted break-words', compact ? 'text-[11px] mt-0.5' : 'text-xs mt-1')}>
            {message}
          </p>
        </div>
      </div>
      <Button
        type="button"
        variant="secondary"
        size="sm"
        disabled={isRetrying}
        onClick={onRetry}
        className="shrink-0"
      >
        <RotateCw className={cn('h-3.5 w-3.5', isRetrying && 'animate-spin')} aria-hidden="true" />
        {isRetrying ? 'Retrying…' : 'Retry'}
      </Button>
    </div>
  );
}
