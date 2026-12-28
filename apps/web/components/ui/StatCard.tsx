import React from 'react';
import { cn } from '@/lib/utils';
import { Card, Skeleton } from './primitives';

export function StatCard({
  label,
  value,
  icon,
  footer,
  tone = 'default',
  isLoading = false,
  className,
}: {
  label: React.ReactNode;
  value: React.ReactNode;
  icon?: React.ReactNode;
  footer?: React.ReactNode;
  tone?: 'default' | 'allow' | 'review' | 'block';
  isLoading?: boolean;
  className?: string;
}) {
  if (isLoading) {
    return <Skeleton className={cn('h-28 w-full rounded-card', className)} />;
  }

  const valueColor =
    tone === 'allow'
      ? 'text-allow'
      : tone === 'review'
        ? 'text-review'
        : tone === 'block'
          ? 'text-block'
          : 'text-ink';

  return (
    <Card className={cn('space-y-2', className)}>
      <div className="flex items-center justify-between gap-2 text-xs text-muted">
        <span className="truncate">{label}</span>
        {icon && (
          <span className="shrink-0" aria-hidden="true">
            {icon}
          </span>
        )}
      </div>
      <div className={cn('font-mono text-2xl font-semibold tabular-nums', valueColor)}>
        {value}
      </div>
      {footer && <div className="text-xs text-muted">{footer}</div>}
    </Card>
  );
}
