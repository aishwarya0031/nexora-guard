'use client';

import React from 'react';
import { CopyButton } from '@/components/ui/CopyButton';

export function CodeBlock({
  code,
  label,
}: {
  code: string;
  label: string;
}) {
  return (
    <div className="relative overflow-hidden rounded-lg border border-line bg-bg">
      <div className="flex items-center justify-between gap-2 border-b border-line-subtle bg-panel/60 px-3 py-1.5">
        <span className="font-mono text-[11px] uppercase tracking-[0.08em] text-muted">
          {label}
        </span>
        <CopyButton
          value={code}
          label="Copy"
          copiedLabel="Copied"
          variant="ghost"
          size="sm"
          className="h-8 min-h-[32px] px-2 text-xs"
        />
      </div>
      <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-ink">
        <code>{code}</code>
      </pre>
    </div>
  );
}
