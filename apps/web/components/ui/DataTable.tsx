'use client';

import React from 'react';
import { cn } from '@/lib/utils';
import { Skeleton } from './primitives';
import { EmptyState } from './EmptyState';
import { ErrorState } from './ErrorState';

export interface DataTableColumn<T> {
  key: string;
  header: React.ReactNode;
  align?: 'left' | 'right' | 'center';
  className?: string;
  headerClassName?: string;
  render: (row: T, index: number) => React.ReactNode;
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  caption,
  isLoading = false,
  error,
  onRetry,
  isRetrying = false,
  emptyTitle = 'No records',
  emptyDescription,
  emptyAction,
  renderCard,
  onRowClick,
  maxHeightClassName,
  className,
}: {
  columns: DataTableColumn<T>[];
  rows: T[];
  rowKey: (row: T, index: number) => string;
  caption?: string;
  isLoading?: boolean;
  error?: { title: string; error: unknown } | null;
  onRetry?: () => void;
  isRetrying?: boolean;
  emptyTitle?: string;
  emptyDescription?: string;
  emptyAction?: React.ReactNode;
  renderCard?: (row: T, index: number) => React.ReactNode;
  onRowClick?: (row: T) => void;
  maxHeightClassName?: string;
  className?: string;
}) {
  if (isLoading) {
    return (
      <div className={cn('space-y-2 rounded-card border border-line bg-panel p-4', className)}>
        <Skeleton className="h-8 w-full" />
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-full" />
      </div>
    );
  }

  if (error) {
    return (
      <ErrorState
        title={error.title}
        error={error.error}
        onRetry={onRetry ?? (() => {})}
        isRetrying={isRetrying}
        className={className}
      />
    );
  }

  if (rows.length === 0) {
    return (
      <EmptyState
        title={emptyTitle}
        description={emptyDescription}
        action={emptyAction}
        className={className}
      />
    );
  }

  const alignClass = (align?: 'left' | 'right' | 'center') =>
    align === 'right' ? 'text-right' : align === 'center' ? 'text-center' : 'text-left';

  return (
    <div className={cn('overflow-hidden rounded-card border border-line bg-panel', className)}>
      {renderCard && (
        <div className="divide-y divide-line-subtle md:hidden">
          {rows.map((row, idx) => (
            <div
              key={rowKey(row, idx)}
              onClick={onRowClick ? () => onRowClick(row) : undefined}
              className={cn('p-3.5', onRowClick && 'cursor-pointer hover:bg-raised/60')}
            >
              {renderCard(row, idx)}
            </div>
          ))}
        </div>
      )}

      <div
        className={cn(
          'overflow-x-auto',
          renderCard && 'hidden md:block',
          maxHeightClassName && `${maxHeightClassName} overflow-y-auto`
        )}
      >
        <table className="w-full text-xs">
          {caption && <caption className="sr-only">{caption}</caption>}
          <thead className="sticky top-0 z-10 border-b border-line bg-raised text-muted">
            <tr>
              {columns.map((col) => (
                <th
                  key={col.key}
                  scope="col"
                  className={cn(
                    'px-3.5 py-2.5 font-medium whitespace-nowrap',
                    alignClass(col.align),
                    col.headerClassName
                  )}
                >
                  {col.header}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-line-subtle">
            {rows.map((row, idx) => (
              <tr
                key={rowKey(row, idx)}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
                className={cn(
                  'transition-colors hover:bg-raised/50',
                  onRowClick && 'cursor-pointer'
                )}
              >
                {columns.map((col) => (
                  <td
                    key={col.key}
                    className={cn('px-3.5 py-2.5', alignClass(col.align), col.className)}
                  >
                    {col.render(row, idx)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
