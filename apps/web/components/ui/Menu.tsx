'use client';

import React, { useEffect, useId, useRef, useState } from 'react';
import { MoreHorizontal } from 'lucide-react';
import { cn } from '@/lib/utils';

export interface MenuItem {
  id: string;
  label: React.ReactNode;
  icon?: React.ReactNode;
  tone?: 'default' | 'danger' | 'review';
  disabled?: boolean;
  onSelect: () => void;
}

export function Menu({
  items,
  triggerLabel = 'Open menu',
  trigger,
  align = 'right',
  disabled = false,
  className,
  triggerClassName,
}: {
  items: MenuItem[];
  triggerLabel?: string;
  trigger?: React.ReactNode;
  align?: 'left' | 'right';
  disabled?: boolean;
  className?: string;
  triggerClassName?: string;
}) {
  const [open, setOpen] = useState(false);
  const menuId = useId();
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([]);

  useEffect(() => {
    if (!open) return;

    const firstEnabled = items.findIndex((i) => !i.disabled);
    const raf = window.requestAnimationFrame(() => {
      if (firstEnabled >= 0) itemRefs.current[firstEnabled]?.focus();
    });

    const onPointerDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };

    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      window.cancelAnimationFrame(raf);
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open, items]);

  function onItemKeyDown(e: React.KeyboardEvent, idx: number) {
    const enabledIndices = items
      .map((item, i) => (item.disabled ? -1 : i))
      .filter((i) => i !== -1);
    if (enabledIndices.length === 0) return;

    const pos = enabledIndices.indexOf(idx);
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      itemRefs.current[enabledIndices[(pos + 1) % enabledIndices.length]]?.focus();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      itemRefs.current[
        enabledIndices[(pos - 1 + enabledIndices.length) % enabledIndices.length]
      ]?.focus();
    } else if (e.key === 'Home') {
      e.preventDefault();
      itemRefs.current[enabledIndices[0]]?.focus();
    } else if (e.key === 'End') {
      e.preventDefault();
      itemRefs.current[enabledIndices[enabledIndices.length - 1]]?.focus();
    } else if (e.key === 'Tab') {
      setOpen(false);
    }
  }

  return (
    <div ref={rootRef} className={cn('relative inline-block', className)}>
      <button
        ref={triggerRef}
        type="button"
        disabled={disabled}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={triggerLabel}
        onClick={() => {
          if (!disabled) setOpen((v) => !v);
        }}
        className={cn(
          'inline-flex h-8 min-w-[2rem] items-center justify-center rounded-control border border-line-control bg-panel px-2 text-xs text-ink transition-colors hover:bg-raised disabled:opacity-65 disabled:cursor-not-allowed disabled:hover:bg-panel',
          triggerClassName
        )}
      >
        {trigger ?? <MoreHorizontal className="h-4 w-4" aria-hidden="true" />}
      </button>

      {open && (
        <div
          id={menuId}
          role="menu"
          className={cn(
            'absolute z-40 mt-1.5 min-w-[11rem] rounded-card border border-line bg-raised p-1 shadow-overlay',
            align === 'right' ? 'right-0' : 'left-0'
          )}
        >
          {items.map((item, idx) => (
            <button
              key={item.id}
              ref={(el) => {
                itemRefs.current[idx] = el;
              }}
              type="button"
              role="menuitem"
              disabled={item.disabled}
              onClick={() => {
                setOpen(false);
                triggerRef.current?.focus();
                item.onSelect();
              }}
              onKeyDown={(e) => onItemKeyDown(e, idx)}
              className={cn(
                'flex w-full items-center gap-2 rounded-control px-2.5 py-2 text-left text-xs transition-colors disabled:opacity-40 disabled:cursor-not-allowed',
                item.tone === 'danger' && 'text-block hover:bg-block/15',
                item.tone === 'review' && 'text-review hover:bg-review/15',
                (!item.tone || item.tone === 'default') && 'text-ink hover:bg-panel'
              )}
            >
              {item.icon && <span className="shrink-0" aria-hidden="true">{item.icon}</span>}
              <span className="truncate">{item.label}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
