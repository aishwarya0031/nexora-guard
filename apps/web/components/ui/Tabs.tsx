'use client';

import React, { useId, useRef, useState } from 'react';
import { cn } from '@/lib/utils';

export interface TabItem {
  id: string;
  label: React.ReactNode;
  badge?: React.ReactNode;
  disabled?: boolean;
  content: React.ReactNode;
}

export function Tabs({
  items,
  value,
  defaultValue,
  onValueChange,
  ariaLabel,
  className,
}: {
  items: TabItem[];
  value?: string;
  defaultValue?: string;
  onValueChange?: (id: string) => void;
  ariaLabel?: string;
  className?: string;
}) {
  const baseId = useId();
  const [internalValue, setInternalValue] = useState(
    defaultValue ?? items[0]?.id ?? ''
  );
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const activeId = value ?? internalValue;
  const activeItem = items.find((i) => i.id === activeId) ?? items[0];

  function selectTab(id: string, focusIndex?: number) {
    if (value === undefined) setInternalValue(id);
    onValueChange?.(id);
    if (typeof focusIndex === 'number') {
      tabRefs.current[focusIndex]?.focus();
    }
  }

  function onKeyDown(e: React.KeyboardEvent, idx: number) {
    const enabledIndices = items
      .map((item, i) => (item.disabled ? -1 : i))
      .filter((i) => i !== -1);
    if (enabledIndices.length === 0) return;

    const currentPos = enabledIndices.indexOf(idx);
    let nextIdx: number | null = null;

    if (e.key === 'ArrowRight') {
      nextIdx = enabledIndices[(currentPos + 1) % enabledIndices.length];
    } else if (e.key === 'ArrowLeft') {
      nextIdx =
        enabledIndices[(currentPos - 1 + enabledIndices.length) % enabledIndices.length];
    } else if (e.key === 'Home') {
      nextIdx = enabledIndices[0];
    } else if (e.key === 'End') {
      nextIdx = enabledIndices[enabledIndices.length - 1];
    }

    if (nextIdx !== null) {
      e.preventDefault();
      selectTab(items[nextIdx].id, nextIdx);
    }
  }

  return (
    <div className={cn('space-y-4', className)}>
      <div
        role="tablist"
        aria-label={ariaLabel}
        className="flex flex-nowrap items-center gap-1 overflow-x-auto border-b border-line"
      >
        {items.map((item, idx) => {
          const selected = activeItem?.id === item.id;
          return (
            <button
              key={item.id}
              ref={(el) => {
                tabRefs.current[idx] = el;
              }}
              type="button"
              role="tab"
              id={`${baseId}-tab-${item.id}`}
              aria-selected={selected}
              aria-controls={selected ? `${baseId}-panel-${item.id}` : undefined}
              tabIndex={selected ? 0 : -1}
              disabled={item.disabled}
              onClick={() => selectTab(item.id)}
              onKeyDown={(e) => onKeyDown(e, idx)}
              className={cn(
                'inline-flex min-h-[40px] shrink-0 whitespace-nowrap items-center gap-1.5 sm:gap-2 border-b-2 px-2.5 sm:px-3 py-2 text-sm transition-colors duration-[200ms] ease-checkpoint disabled:opacity-40 disabled:cursor-not-allowed',
                selected
                  ? 'border-ink font-medium text-ink'
                  : 'border-transparent text-muted hover:text-ink'
              )}
            >
              <span>{item.label}</span>
              {item.badge !== undefined && (
                <span className="rounded-full border border-line bg-raised px-1.5 py-0.5 font-mono text-[10px] text-muted">
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {activeItem && (
        <div
          key={activeItem.id}
          role="tabpanel"
          id={`${baseId}-panel-${activeItem.id}`}
          aria-labelledby={`${baseId}-tab-${activeItem.id}`}
          tabIndex={0}
          className="focus:outline-none"
        >
          {activeItem.content}
        </div>
      )}
    </div>
  );
}
