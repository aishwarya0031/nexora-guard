'use client';

import React, { useEffect, useId, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { X } from 'lucide-react';
import { cn } from '@/lib/utils';
import { useFocusTrap } from './useFocusTrap';

export interface DrawerProps {
  open: boolean;
  onClose: () => void;
  title: React.ReactNode;
  description?: React.ReactNode;
  side?: 'left' | 'right';
  size?: 'sm' | 'md' | 'lg';
  footer?: React.ReactNode;
  className?: string;
  bodyClassName?: string;
  closeLabel?: string;
  children: React.ReactNode;
}

export function Drawer({
  open,
  onClose,
  title,
  description,
  side = 'right',
  size = 'md',
  footer,
  className,
  bodyClassName,
  closeLabel = 'Close panel',
  children,
}: DrawerProps) {
  const [mounted, setMounted] = useState(false);
  const panelRef = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const descId = useId();

  useEffect(() => {
    setMounted(true);
  }, []);

  useFocusTrap({
    open: open && mounted,
    containerRef: panelRef,
    onClose,
  });

  if (!open || !mounted) return null;

  const widths = {
    sm: 'max-w-xs',
    md: 'max-w-md',
    lg: 'max-w-xl',
  };

  return createPortal(
    <div
      className={cn(
        'fixed inset-0 z-50 flex bg-bg/80 backdrop-blur-sm',
        side === 'right' ? 'justify-end' : 'justify-start'
      )}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={description ? descId : undefined}
        tabIndex={-1}
        className={cn(
          'flex h-full w-full flex-col bg-panel text-ink shadow-overlay focus:outline-none',
          side === 'right' ? 'border-l border-line' : 'border-r border-line',
          widths[size],
          className
        )}
      >
        <div className="flex items-start justify-between gap-3 border-b border-line-subtle px-5 py-4">
          <div className="min-w-0">
            <h2 id={titleId} className="font-display text-base font-semibold text-ink truncate">
              {title}
            </h2>
            {description && (
              <p id={descId} className="mt-1 text-xs text-muted">
                {description}
              </p>
            )}
          </div>
          <button
            type="button"
            aria-label={closeLabel}
            onClick={onClose}
            className="inline-flex h-11 w-11 -mr-2 -my-1.5 shrink-0 items-center justify-center rounded-control text-muted transition-colors hover:bg-raised hover:text-ink"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className={cn('flex-1 overflow-y-auto p-5', bodyClassName)}>{children}</div>

        {footer && (
          <div className="border-t border-line-subtle bg-panel px-5 py-3.5">{footer}</div>
        )}
      </div>
    </div>,
    document.body
  );
}
