import { useId } from 'react';
import { cn } from '@/lib/utils';

interface LogoProps {
  variant?: 'dark' | 'light' | 'mono';
  showWordmark?: boolean;
  loading?: boolean;
  size?: number;
  className?: string;
}

export function Logo({
  variant = 'dark',
  showWordmark = true,
  loading = false,
  size = 32,
  className,
}: LogoProps) {
  const isMono = variant === 'mono';
  const rawId = useId();
  const gradId = `ng-logo-grad-${rawId.replace(/[^a-zA-Z0-9_-]/g, '')}`;
  const wordmarkColor = variant === 'light' ? 'text-[#0B1118]' : 'text-ink';
  const subColor = variant === 'light' ? 'text-[#0F8B6D]' : 'text-allow';

  return (
    <span className={cn('inline-flex items-center gap-2.5 select-none', className)}>
      <svg
        width={size}
        height={size}
        viewBox="0 0 64 64"
        role="img"
        aria-label="Nexora Guard"
        className="shrink-0"
      >
        {!isMono && (
          <defs>
            <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" stopColor="#16202B" />
              <stop offset="1" stopColor="#0B1118" />
            </linearGradient>
          </defs>
        )}
        <path
          d="M32 3.5 57 12.5v18.2c0 14.6-10.3 25-25 30.8C17.3 55.7 7 45.3 7 30.7V12.5z"
          fill={isMono ? 'none' : `url(#${gradId})`}
          stroke={isMono ? 'currentColor' : '#2B3A4A'}
          strokeWidth={isMono ? '3' : '2'}
        />
        <g fill="none" stroke={isMono ? 'currentColor' : '#EAF2F8'} strokeWidth="5">
          <path d="M21.5 44.5V20.5M42.5 44.5V20.5" />
          <path d="M21.5 20.5 28.8 29.2M35.2 36.8 42.5 44.5" />
        </g>
        <circle
          cx="32"
          cy="33"
          r="3"
          fill={isMono ? 'currentColor' : '#2DE2B1'}
          className={loading ? 'ng-loading-dot' : undefined}
        />
      </svg>
      {showWordmark && (
        <span className="flex flex-col leading-none">
          <span className={cn('font-display text-sm font-bold tracking-[0.12em]', wordmarkColor)}>
            NEXORA
          </span>
          <span className={cn('mt-0.5 font-display text-[9px] font-medium tracking-[0.35em]', subColor)}>
            GUARD
          </span>
        </span>
      )}
    </span>
  );
}
