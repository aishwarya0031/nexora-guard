'use client';

import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  Bot,
  Check,
  CheckSquare,
  ChevronDown,
  Clock,
  FileCheck2,
  History,
  LayoutDashboard,
  LogOut,
  Menu as MenuIcon,
  Search,
  Settings,
  Shield,
  Sparkles,
  Wrench,
} from 'lucide-react';
import { api, setCsrf } from '@/lib/api';
import type { ApprovalRecord, AuthMeResponse } from '@/lib/types';
import { cn } from '@/lib/utils';
import { Logo } from '@/components/Logo';
import { useToast } from '@/components/Providers';
import { Drawer } from '@/components/ui/Drawer';
import { Menu } from '@/components/ui/Menu';
import { useFocusTrap } from '@/components/ui/useFocusTrap';
import { AppProvider, useAppSession, type TimeRangeKey } from './AppContext';

interface NavItemDef {
  href: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  exact?: boolean;
  badge?: boolean;
}

interface NavGroupDef {
  id: string;
  label: string;
  items: NavItemDef[];
}

const NAV_GROUPS: NavGroupDef[] = [
  {
    id: 'monitor',
    label: 'Monitor',
    items: [
      { href: '/app', label: 'Overview', icon: LayoutDashboard, exact: true },
      { href: '/app/activity', label: 'Activity', icon: Activity },
      { href: '/app/sessions', label: 'Sessions', icon: History },
    ],
  },
  {
    id: 'control',
    label: 'Control',
    items: [
      { href: '/app/approvals', label: 'Approvals', icon: CheckSquare, badge: true },
      { href: '/app/agents', label: 'Agents', icon: Bot },
      { href: '/app/policies', label: 'Policies', icon: Shield },
      { href: '/app/tools', label: 'Tools', icon: Wrench },
    ],
  },
  {
    id: 'govern',
    label: 'Govern',
    items: [
      { href: '/app/audit', label: 'Audit & Integrity', icon: FileCheck2 },
      { href: '/app/settings', label: 'Settings', icon: Settings },
    ],
  },
];

const ALL_NAV_ITEMS: Array<NavItemDef & { group: string }> = [
  ...NAV_GROUPS.flatMap((g) => g.items.map((item) => ({ ...item, group: g.label }))),
  { href: '/app/onboarding', label: 'Setup wizard', icon: Sparkles, group: 'Setup' },
];

const TIME_RANGE_ROUTES = new Set(['/app', '/app/activity', '/app/audit', '/app/sessions']);

const TIME_RANGES: Array<{ value: TimeRangeKey; label: string; shortLabel: string }> = [
  { value: '15m', label: 'Last 15m', shortLabel: '15m' },
  { value: '1h', label: 'Last 1h', shortLabel: '1h' },
  { value: '24h', label: 'Last 24h', shortLabel: '24h' },
  { value: '7d', label: 'Last 7d', shortLabel: '7d' },
  { value: 'all', label: 'All time', shortLabel: 'All' },
];

function isNavActive(pathname: string, item: NavItemDef): boolean {
  return item.exact
    ? pathname === item.href
    : pathname === item.href || pathname.startsWith(`${item.href}/`);
}

function CommandPalette({
  open,
  onClose,
  onSelect,
}: {
  open: boolean;
  onClose: () => void;
  onSelect: (href: string) => void;
}) {
  const [mounted, setMounted] = useState(false);
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const containerRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const optionRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const listboxId = useId();
  const titleId = useId();

  useEffect(() => {
    setMounted(true);
  }, []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return ALL_NAV_ITEMS;
    return ALL_NAV_ITEMS.filter(
      (i) =>
        i.label.toLowerCase().includes(q) ||
        i.group.toLowerCase().includes(q) ||
        i.href.toLowerCase().includes(q)
    );
  }, [query]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActiveIndex(0);
    }
  }, [open]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    if (open && optionRefs.current[activeIndex]) {
      optionRefs.current[activeIndex]?.scrollIntoView({ block: 'nearest' });
    }
  }, [open, activeIndex, filtered.length]);

  useFocusTrap({
    open: open && mounted,
    containerRef,
    onClose,
    initialFocusRef: inputRef,
  });

  if (!open || !mounted) return null;

  const clampedIndex = filtered.length > 0 ? Math.min(activeIndex, filtered.length - 1) : -1;
  const activeOptionId = clampedIndex >= 0 ? `${listboxId}-opt-${clampedIndex}` : undefined;

  function handleKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (filtered.length === 0) return;

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIndex((prev) => (prev + 1) % filtered.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((prev) => (prev - 1 + filtered.length) % filtered.length);
    } else if (e.key === 'Home') {
      e.preventDefault();
      setActiveIndex(0);
    } else if (e.key === 'End') {
      e.preventDefault();
      setActiveIndex(filtered.length - 1);
    } else if (e.key === 'Enter' && clampedIndex >= 0) {
      e.preventDefault();
      const target = filtered[clampedIndex];
      if (target) onSelect(target.href);
    }
  }

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-bg/80 px-4 pt-20 backdrop-blur-sm"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={containerRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        className="w-full max-w-md overflow-hidden rounded-card border border-line bg-panel shadow-overlay focus:outline-none"
      >
        <h2 id={titleId} className="sr-only">
          Command palette
        </h2>
        <div className="flex items-center gap-2 border-b border-line-subtle px-3.5 py-2.5">
          <Search className="h-4 w-4 shrink-0 text-muted" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            role="combobox"
            aria-expanded="true"
            aria-autocomplete="list"
            aria-controls={listboxId}
            aria-activedescendant={activeOptionId}
            aria-label="Search console pages"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Jump to a page..."
            className="w-full bg-transparent text-sm text-ink placeholder:text-muted/60 focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className="shrink-0 rounded-control border border-line-control bg-raised px-1.5 py-0.5 font-mono text-[10px] text-muted hover:text-ink"
          >
            ESC
          </button>
        </div>

        <div
          id={listboxId}
          role="listbox"
          aria-label="Console pages"
          className="max-h-72 overflow-y-auto p-1.5"
        >
          {filtered.length === 0 ? (
            <p className="px-3 py-6 text-center text-xs text-muted">No matching pages.</p>
          ) : (
            filtered.map((item, idx) => {
              const Icon = item.icon;
              const selected = idx === clampedIndex;
              return (
                <button
                  key={item.href}
                  ref={(el) => {
                    optionRefs.current[idx] = el;
                  }}
                  id={`${listboxId}-opt-${idx}`}
                  type="button"
                  role="option"
                  aria-selected={selected}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => onSelect(item.href)}
                  className={cn(
                    'flex min-h-[40px] w-full items-center justify-between gap-2.5 rounded-control px-3 py-2 text-left text-sm transition-colors',
                    selected
                      ? 'bg-raised text-ink'
                      : 'text-muted hover:bg-raised/60 hover:text-ink'
                  )}
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span className="truncate">{item.label}</span>
                  </span>
                  <span className="shrink-0 font-mono text-[10px] uppercase tracking-[0.08em] text-muted">
                    {item.group}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>,
    document.body
  );
}

function SidebarNav({
  pathname,
  pendingCount,
  streamStatus,
  userRole,
  compact = false,
  onNavigate,
}: {
  pathname: string;
  pendingCount: number;
  streamStatus: 'connecting' | 'live' | 'reconnecting';
  userRole: string;
  compact?: boolean;
  onNavigate?: () => void;
}) {
  const navRef = useRef<HTMLElement>(null);
  const [indicator, setIndicator] = useState<{
    top: number;
    left: number;
    width: number;
    height: number;
    animate: boolean;
  } | null>(null);

  useEffect(() => {
    const nav = navRef.current;
    if (!nav) return;

    let cancelled = false;
    const measure = (animate: boolean) => {
      if (cancelled) return;
      const activeEl = nav.querySelector<HTMLElement>('[aria-current="page"]');
      if (!activeEl) {
        setIndicator(null);
        return;
      }
      const navRect = nav.getBoundingClientRect();
      const elRect = activeEl.getBoundingClientRect();
      if (elRect.width === 0 || elRect.height === 0) return;
      const top = elRect.top - navRect.top + nav.scrollTop;
      const left = elRect.left - navRect.left + nav.scrollLeft;
      setIndicator((prev) => ({
        top,
        left,
        width: elRect.width,
        height: elRect.height,
        animate: animate && prev !== null,
      }));
    };

    // Wait one frame after route switch so layout & fonts have settled cleanly.
    const raf = window.requestAnimationFrame(() => measure(true));
    if (typeof document !== 'undefined' && document.fonts?.ready) {
      document.fonts.ready.then(() => measure(false)).catch(() => {});
    }
    const onResize = () => measure(false);
    const activeEl = nav.querySelector<HTMLElement>('[aria-current="page"]');
    const ro =
      typeof ResizeObserver !== 'undefined' ? new ResizeObserver(() => measure(false)) : null;
    ro?.observe(nav);
    if (activeEl) ro?.observe(activeEl);
    window.addEventListener('resize', onResize);
    return () => {
      cancelled = true;
      window.cancelAnimationFrame(raf);
      ro?.disconnect();
      window.removeEventListener('resize', onResize);
    };
  }, [pathname, compact, pendingCount]);

  return (
    <div className="flex h-full flex-col">
      <nav
        ref={navRef}
        aria-label="Console navigation"
        className={cn('relative flex-1 overflow-y-auto py-3', compact ? 'px-2' : 'px-2.5')}
      >
        {indicator && (
          <span
            aria-hidden="true"
            style={{
              transform: `translate3d(${indicator.left}px, ${indicator.top}px, 0)`,
              width: indicator.width,
              height: indicator.height,
            }}
            className={cn(
              'pointer-events-none absolute left-0 top-0 z-0 rounded-control border border-line bg-raised',
              indicator.animate && 'ng-sidebar-indicator'
            )}
          />
        )}
        <div className={compact ? 'space-y-3' : 'space-y-4'}>
        {NAV_GROUPS.map((group, groupIdx) => (
          <div
            key={group.id}
            className={cn(
              groupIdx > 0 && compact && 'border-t border-line-subtle pt-3'
            )}
          >
            <div
              className={cn(
                compact
                  ? 'sr-only'
                  : 'mb-1.5 px-3 font-mono text-[10px] font-medium uppercase tracking-[0.14em] text-muted'
              )}
            >
              {group.label}
            </div>
            <ul className="space-y-0.5">
              {group.items.map((item) => {
                const active = isNavActive(pathname, item);
                const Icon = item.icon;
                const badgeText =
                  item.badge && pendingCount > 0
                    ? `${pendingCount} pending ${pendingCount === 1 ? 'approval' : 'approvals'}`
                    : undefined;
                return (
                  <li key={item.href}>
                    <Link
                      href={item.href}
                      onClick={onNavigate}
                      aria-current={active ? 'page' : undefined}
                      aria-label={
                        compact
                          ? badgeText
                            ? `${item.label} (${badgeText})`
                            : item.label
                          : undefined
                      }
                      title={compact ? (badgeText ? `${item.label} — ${badgeText}` : item.label) : undefined}
                      className={cn(
                        'relative z-10 flex items-center rounded-control text-sm transition-colors duration-[120ms] ease-checkpoint',
                        compact
                          ? 'mx-auto h-11 w-11 justify-center'
                          : 'min-h-[44px] lg:min-h-[38px] justify-between px-3 py-2',
                        active
                          ? indicator
                            ? 'text-ink font-medium'
                            : 'bg-raised text-ink font-medium border border-line'
                          : 'text-muted hover:bg-bg/70 hover:text-ink border border-transparent'
                      )}
                    >
                      <span className={cn('relative z-10 flex items-center', compact ? 'justify-center' : 'gap-2.5 min-w-0')}>
                        <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                        {!compact && <span className="truncate">{item.label}</span>}
                      </span>
                      {item.badge && pendingCount > 0 && (
                        compact ? (
                          <span
                            aria-hidden="true"
                            className="absolute z-10 right-1.5 top-1.5 h-2 w-2 rounded-full bg-review"
                          />
                        ) : (
                          <span
                            aria-label={badgeText}
                            className="relative z-10 rounded-full border border-review/40 bg-review/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-review"
                          >
                            {pendingCount}
                          </span>
                        )
                      )}
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}

        <div className="border-t border-line-subtle pt-3">
          <div className={cn(compact ? 'sr-only' : 'mb-1.5 px-3 font-mono text-[10px] font-medium uppercase tracking-[0.14em] text-muted')}>
            Setup
          </div>
          <Link
            href="/app/onboarding"
            onClick={onNavigate}
            aria-current={pathname === '/app/onboarding' ? 'page' : undefined}
            aria-label={compact ? 'Setup wizard' : undefined}
            title={compact ? 'Setup wizard' : undefined}
            className={cn(
              'relative z-10 flex items-center rounded-control text-sm transition-colors duration-[120ms] ease-checkpoint',
              compact
                ? 'mx-auto h-11 w-11 justify-center'
                : 'min-h-[44px] lg:min-h-[38px] gap-2.5 px-3 py-2',
              pathname === '/app/onboarding'
                ? indicator
                  ? 'text-ink font-medium'
                  : 'bg-raised text-ink font-medium border border-line'
                : 'text-muted hover:bg-bg/70 hover:text-ink border border-transparent'
            )}
          >
            <Sparkles className="h-4 w-4 shrink-0" aria-hidden="true" />
            {!compact && <span>Setup wizard</span>}
          </Link>
        </div>
        </div>
      </nav>

      <div
        className={cn(
          'border-t border-line-subtle text-xs text-muted flex items-center',
          compact ? 'justify-center py-3' : 'justify-between px-4 py-3'
        )}
      >
        <span
          className="flex items-center gap-2"
          title={compact ? `Stream: ${streamStatus}` : undefined}
        >
          <span
            aria-hidden="true"
            className={cn(
              'h-2 w-2 rounded-full',
              streamStatus === 'live' && 'bg-allow',
              streamStatus === 'connecting' && 'bg-review animate-pulse motion-reduce:animate-none',
              streamStatus === 'reconnecting' && 'bg-block animate-pulse motion-reduce:animate-none'
            )}
          />
          {compact ? (
            <span className="sr-only">Stream {streamStatus}</span>
          ) : (
            <span className="font-mono capitalize">{streamStatus}</span>
          )}
        </span>
        {!compact && <span className="font-mono text-[10px] uppercase">{userRole}</span>}
      </div>
    </div>
  );
}

function ShellInner({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const queryClient = useQueryClient();
  const { pushToast } = useToast();
  const { session, streamStatus, timeRange, setTimeRange } = useAppSession();
  const activeTenantId = session.activeTenant?.id ?? '';

  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [switching, setSwitching] = useState(false);
  const [shortcutLabel, setShortcutLabel] = useState('Ctrl K');

  useEffect(() => {
    if (typeof navigator !== 'undefined') {
      const isMac = /Mac|iPhone|iPod|iPad/i.test(navigator.platform || navigator.userAgent);
      setShortcutLabel(isMac ? '⌘K' : 'Ctrl K');
    }
  }, []);

  useEffect(() => {
    setMobileOpen(false);
  }, [pathname]);

  const { data: approvalsData } = useQuery({
    queryKey: ['approvals', activeTenantId, 'pending'],
    queryFn: () => api<{ approvals: ApprovalRecord[] }>('/api/approvals?status=pending'),
    refetchInterval: 30_000,
  });
  const pendingCount = approvalsData?.approvals?.length ?? 0;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const switchTenant = useCallback(
    async (tenantId: string) => {
      if (!tenantId || tenantId === activeTenantId) return;
      setSwitching(true);
      try {
        await api('/api/auth/switch-tenant', {
          method: 'POST',
          body: JSON.stringify({ tenantId }),
        });
        // Remove cached tenant-scoped data immediately so stale IDs never fire cross-tenant 404s.
        queryClient.removeQueries();
        pushToast('Organization switched', 'allow');
        router.refresh();
      } catch (err) {
        pushToast(err instanceof Error ? err.message : 'Failed to switch tenant', 'block');
      } finally {
        setSwitching(false);
      }
    },
    [activeTenantId, pushToast, queryClient, router]
  );

  async function handleLogout() {
    try {
      await api('/api/auth/logout', { method: 'POST' });
    } catch {
      // Proceed to clear local client state regardless.
    }
    setCsrf(null);
    queryClient.clear();
    router.replace('/login');
    router.refresh();
  }

  const showTimeRange = TIME_RANGE_ROUTES.has(pathname);
  const currentTimeRange = TIME_RANGES.find((t) => t.value === timeRange) ?? TIME_RANGES[2];
  const singleTenant = session.memberships.length <= 1;

  const tenantMenuItems = useMemo(
    () =>
      session.memberships.map((m) => {
        const isCurrent = m.id === activeTenantId;
        return {
          id: m.id,
          label: (
            <span className="flex items-center justify-between gap-2 w-full">
              <span className="truncate">
                {m.name} <span className="text-muted">({m.role})</span>
              </span>
              {isCurrent && <Check className="h-3.5 w-3.5 shrink-0 text-allow" aria-hidden="true" />}
            </span>
          ),
          onSelect: () => {
            void switchTenant(m.id);
          },
        };
      }),
    [session.memberships, activeTenantId, switchTenant]
  );

  const timeRangeMenuItems = useMemo(
    () =>
      TIME_RANGES.map((opt) => ({
        id: opt.value,
        label: (
          <span className="flex items-center justify-between gap-2 w-full">
            <span>{opt.label}</span>
            {opt.value === timeRange && (
              <Check className="h-3.5 w-3.5 shrink-0 text-allow" aria-hidden="true" />
            )}
          </span>
        ),
        onSelect: () => setTimeRange(opt.value),
      })),
    [timeRange, setTimeRange]
  );

  return (
    <div className="min-h-screen bg-bg text-ink flex">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[60] focus:rounded-control focus:bg-ink focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-bg"
      >
        Skip to content
      </a>

      {/* Tablet icon rail (768px - 1023px) */}
      <aside className="hidden md:flex lg:hidden md:w-16 md:shrink-0 md:flex-col border-r border-line bg-panel sticky top-0 h-screen">
        <div className="flex h-14 items-center justify-center border-b border-line-subtle">
          <Link href="/app" aria-label="NEXORA GUARD home">
            <Logo size={26} showWordmark={false} />
          </Link>
        </div>
        <SidebarNav
          pathname={pathname}
          pendingCount={pendingCount}
          streamStatus={streamStatus}
          userRole={session.user.role}
          compact
        />
      </aside>

      {/* Desktop full sidebar (1024px+) */}
      <aside className="hidden lg:flex lg:w-60 lg:shrink-0 lg:flex-col border-r border-line bg-panel sticky top-0 h-screen">
        <div className="flex h-14 items-center border-b border-line-subtle px-4">
          <Link href="/app" aria-label="NEXORA GUARD home">
            <Logo size={24} />
          </Link>
        </div>
        <SidebarNav
          pathname={pathname}
          pendingCount={pendingCount}
          streamStatus={streamStatus}
          userRole={session.user.role}
        />
      </aside>

      {/* Mobile navigation drawer (<768px) */}
      <Drawer
        open={mobileOpen}
        onClose={() => setMobileOpen(false)}
        side="left"
        size="sm"
        title={<Logo size={22} />}
        closeLabel="Close navigation"
        bodyClassName="p-0"
      >
        <SidebarNav
          pathname={pathname}
          pendingCount={pendingCount}
          streamStatus={streamStatus}
          userRole={session.user.role}
          onNavigate={() => setMobileOpen(false)}
        />
      </Drawer>

      <div className="flex-1 flex flex-col min-w-0">
        {/* Top bar */}
        <header className="sticky top-0 z-30 flex min-h-[56px] items-center justify-between gap-2 border-b border-line bg-bg/95 px-3 py-2 backdrop-blur-sm sm:px-4">
          <div className="flex items-center gap-2 min-w-0">
            <button
              type="button"
              className="md:hidden inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-control border border-line-control bg-panel text-ink hover:bg-raised"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
            >
              <MenuIcon className="h-4 w-4" aria-hidden="true" />
            </button>

            <Menu
              align="left"
              triggerLabel="Active organization"
              disabled={switching || singleTenant}
              items={tenantMenuItems}
              triggerClassName="min-h-[36px] max-w-[185px] sm:max-w-[240px] gap-1.5 px-2.5"
              trigger={
                <span className="flex items-center gap-1.5 min-w-0">
                  <span className="truncate text-xs text-ink">
                    {session.activeTenant
                      ? `${session.activeTenant.name} (${session.activeTenant.role})`
                      : 'No organization'}
                  </span>
                  {!singleTenant && (
                    <ChevronDown className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden="true" />
                  )}
                </span>
              }
            />

            {showTimeRange && (
              <Menu
                align="left"
                triggerLabel="Time range"
                items={timeRangeMenuItems}
                triggerClassName="min-h-[36px] gap-1.5 px-2.5 font-mono text-xs text-muted hover:text-ink"
                trigger={
                  <span className="flex items-center gap-1.5 whitespace-nowrap">
                    <Clock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span className="hidden sm:inline">{currentTimeRange.label}</span>
                    <span className="sm:hidden">{currentTimeRange.shortLabel}</span>
                    <ChevronDown className="h-3 w-3 shrink-0" aria-hidden="true" />
                  </span>
                }
              />
            )}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open command palette"
              className="hidden sm:inline-flex min-h-[36px] items-center gap-2 rounded-control border border-line-control bg-panel px-2.5 py-1.5 text-xs text-muted hover:bg-raised hover:text-ink transition-colors"
            >
              <Search className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Jump to...</span>
              <kbd className="rounded border border-line bg-bg px-1 font-mono text-[10px]">
                {shortcutLabel}
              </kbd>
            </button>

            <div className="hidden lg:flex items-center px-2 text-xs text-muted max-w-[180px] truncate">
              <span className="truncate">
                {session.user.name || session.user.email || session.user.id}
              </span>
            </div>

            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex h-11 w-11 sm:h-9 sm:w-auto items-center justify-center gap-1.5 rounded-control border border-line-control bg-panel sm:px-2.5 text-xs text-muted hover:border-block/40 hover:text-block transition-colors"
              aria-label="Sign out"
            >
              <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">Sign out</span>
            </button>
          </div>
        </header>

        <main
          id="main-content"
          tabIndex={-1}
          className="flex-1 p-4 md:p-6 max-w-[1440px] w-full mx-auto focus:outline-none"
        >
          {children}
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onSelect={(href) => {
          setPaletteOpen(false);
          router.push(href);
        }}
      />
    </div>
  );
}

export function AppShell({
  initialSession,
  children,
}: {
  initialSession: AuthMeResponse;
  children: React.ReactNode;
}) {
  return (
    <AppProvider initialSession={initialSession}>
      <ShellInner>{children}</ShellInner>
    </AppProvider>
  );
}
