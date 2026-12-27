'use client';

import * as React from 'react';
import { cn } from '@/lib/utils';

export const Button = React.forwardRef<
  HTMLButtonElement,
  React.ButtonHTMLAttributes<HTMLButtonElement> & {
    variant?: 'primary' | 'secondary' | 'ghost' | 'danger' | 'review';
    size?: 'sm' | 'md' | 'lg';
  }
>(({ className, variant = 'primary', size = 'md', ...props }, ref) => {
  const variants = {
    primary: 'bg-allow text-[#070B10] hover:bg-[#24c99c] font-semibold',
    secondary: 'border border-line bg-panel text-ink hover:border-muted/70 hover:bg-[#101822]',
    ghost: 'text-muted hover:text-ink hover:bg-panel',
    danger: 'border border-block/50 bg-block/15 text-block hover:bg-block/25',
    review: 'border border-review/50 bg-review/15 text-review hover:bg-review/25',
  };
  const sizes = {
    sm: 'px-2.5 py-1.5 text-xs',
    md: 'px-3.5 py-2 text-sm',
    lg: 'px-5 py-2.5 text-sm',
  };
  return (
    <button
      ref={ref}
      className={cn(
        'inline-flex items-center justify-center gap-2 rounded-md transition-colors disabled:opacity-50 disabled:cursor-not-allowed',
        variants[variant],
        sizes[size],
        className
      )}
      {...props}
    />
  );
});
Button.displayName = 'Button';

export function Card({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn('rounded-lg border border-line bg-panel/95 p-4', className)}
      {...props}
    />
  );
}

export function Badge({
  tone = 'muted',
  className,
  children,
}: {
  tone?: 'allow' | 'review' | 'block' | 'muted';
  className?: string;
  children: React.ReactNode;
}) {
  const styles = {
    allow: 'border-allow/40 bg-allow/10 text-allow',
    review: 'border-review/40 bg-review/10 text-review',
    block: 'border-block/40 bg-block/10 text-block',
    muted: 'border-line bg-bg text-muted',
  };
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-full border px-2 py-0.5 font-mono text-[11px] font-medium whitespace-nowrap',
        styles[tone],
        className
      )}
    >
      {children}
    </span>
  );
}

export const Input = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement>
>(({ className, ...props }, ref) => (
  <input
    ref={ref}
    className={cn(
      'w-full rounded-md border border-line bg-bg px-3 py-2 text-sm text-ink placeholder:text-muted/60 focus:border-allow focus:outline-none',
      className
    )}
    {...props}
  />
));
Input.displayName = 'Input';

export const Textarea = React.forwardRef<
  HTMLTextAreaElement,
  React.TextareaHTMLAttributes<HTMLTextAreaElement>
>(({ className, ...props }, ref) => (
  <textarea
    ref={ref}
    className={cn(
      'w-full rounded-md border border-line bg-bg px-3 py-2 text-sm text-ink placeholder:text-muted/60 focus:border-allow focus:outline-none',
      className
    )}
    {...props}
  />
));
Textarea.displayName = 'Textarea';

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('animate-pulse rounded-md bg-line/40', className)} />;
}
