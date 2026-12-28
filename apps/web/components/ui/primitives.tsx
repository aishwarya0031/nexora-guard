'use client';

import * as React from 'react';
import { Loader2 } from 'lucide-react';
import { cn } from '@/lib/utils';

export const Button = React.forwardRef<
  HTMLButtonElement,
  React.ButtonHTMLAttributes<HTMLButtonElement> & {
    variant?: 'primary' | 'secondary' | 'ghost' | 'danger' | 'review';
    size?: 'sm' | 'md' | 'lg';
    loading?: boolean;
  }
>(
  (
    {
      className,
      variant = 'primary',
      size = 'md',
      loading = false,
      disabled,
      children,
      ...props
    },
    ref
  ) => {
    const variants = {
      primary: 'bg-ink text-bg hover:bg-ink/90 font-semibold',
      secondary:
        'border border-line-control bg-panel text-ink hover:border-ink/60 hover:bg-raised',
      ghost: 'text-muted hover:text-ink hover:bg-raised',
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
        disabled={disabled || loading}
        aria-busy={loading || undefined}
        className={cn(
          'relative inline-flex items-center justify-center gap-2 rounded-control transition-[color,background-color,border-color,transform] duration-[120ms] ease-checkpoint active:scale-[0.98] disabled:opacity-50 disabled:cursor-not-allowed disabled:active:scale-100',
          variants[variant],
          sizes[size],
          className
        )}
        {...props}
      >
        <span
          className={cn('inline-flex items-center justify-center gap-2', loading && 'opacity-0')}
          aria-hidden={loading || undefined}
        >
          {children}
        </span>
        {loading && (
          <Loader2
            className="absolute h-4 w-4 animate-spin motion-reduce:animate-none"
            aria-hidden="true"
          />
        )}
      </button>
    );
  }
);
Button.displayName = 'Button';

export function Card({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn('rounded-card border border-line bg-panel p-4', className)}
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
      'w-full rounded-control border border-line-control bg-bg px-3 py-2 text-sm text-ink placeholder:text-muted/60 focus:border-ink focus:outline-none',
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
      'w-full rounded-control border border-line-control bg-bg px-3 py-2 text-sm text-ink placeholder:text-muted/60 focus:border-ink focus:outline-none',
      className
    )}
    {...props}
  />
));
Textarea.displayName = 'Textarea';

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('animate-pulse rounded-control bg-line-subtle', className)} />;
}
