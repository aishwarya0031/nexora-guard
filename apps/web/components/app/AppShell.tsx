'use client';

import React, { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  Bot,
  CheckSquare,
  FileCheck2,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Search,
  Settings,
  Shield,
  Sparkles,
  Wrench,
  X,
} from 'lucide-react';
import { api, setCsrf } from '@/lib/api';
import type { ApprovalRecord, AuthMeResponse } from '@/lib/types';
import { cn } from '@/lib/utils';
import { Logo } from '@/components/Logo';
import { useToast } from '@/components/Providers';
import { AppProvider, useAppSession, type TimeRangeKey } from './AppContext';

const NAV_ITEMS = [
  { href: '/app', label: 'Overview', icon: LayoutDashboard, exact: true },
  { href: '/app/activity', label: 'Activity', icon: Activity },
  { href: '/app/approvals', label: 'Approvals', icon: CheckSquare, badge: true },
  { href: '/app/agents', label: 'Agents', icon: Bot },
  { href: '/app/policies', label: 'Policies', icon: Shield },
  { href: '/app/sessions', label: 'Sessions', icon: History },
  { href: '/app/tools', label: 'Tools', icon: Wrench },
  { href: '/app/audit', label: 'Audit & Integrity', icon: FileCheck2 },
  { href: '/app/settings', label: 'Settings', icon: Settings },
];

function ShellInner({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const queryClient = useQueryClient();
  const { pushToast } = useToast();
  const { session, streamStatus, timeRange, setTimeRange } = useAppSession();

  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState('');
  const [switching, setSwitching] = useState(false);

  const { data: approvalsData } = useQuery({
    queryKey: ['approvals', 'pending'],
    queryFn: () => api<{ approvals: ApprovalRecord[] }>('/api/approvals?status=pending'),
    refetchInterval: 30_000,
  });
  const pendingCount = approvalsData?.approvals?.length ?? 0;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (e.key === 'Escape') {
        setPaletteOpen(false);
        setMobileOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const filteredNav = useMemo(() => {
    const q = paletteQuery.trim().toLowerCase();
    const all = [
      ...NAV_ITEMS,
      { href: '/app/onboarding', label: 'Onboarding Wizard', icon: Sparkles },
    ];
    if (!q) return all;
    return all.filter((i) => i.label.toLowerCase().includes(q) || i.href.includes(q));
  }, [paletteQuery]);

  async function switchTenant(tenantId: string) {
    if (!tenantId || tenantId === session.activeTenant?.id) return;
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
  }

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

  const renderSidebarContent = () => (
    <div className="flex h-full flex-col">
      <div className="flex items-center justify-between border-b border-line/70 px-4 py-3.5">
        <Link href="/app" onClick={() => setMobileOpen(false)}>
          <Logo size={22} />
        </Link>
        <button
          type="button"
          className="md:hidden text-muted hover:text-ink"
          onClick={() => setMobileOpen(false)}
          aria-label="Close navigation"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav aria-label="Console navigation" className="flex-1 overflow-y-auto px-2.5 py-3 space-y-0.5">
        {NAV_ITEMS.map((item) => {
          const active = item.exact
            ? pathname === item.href
            : pathname === item.href || pathname.startsWith(`${item.href}/`);
          const Icon = item.icon;
          return (
            <Link
              key={item.href}
              href={item.href}
              onClick={() => setMobileOpen(false)}
              className={cn(
                'flex items-center justify-between rounded-md px-3 py-2 text-sm transition-colors',
                active
                  ? 'bg-allow/10 text-allow font-medium border border-allow/25'
                  : 'text-muted hover:bg-bg hover:text-ink border border-transparent'
              )}
            >
              <span className="flex items-center gap-2.5">
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </span>
              {item.badge && pendingCount > 0 && (
                <span
                  aria-label={`${pendingCount} pending ${pendingCount === 1 ? 'approval' : 'approvals'}`}
                  className="rounded-full border border-review/40 bg-review/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-review"
                >
                  {pendingCount}
                </span>
              )}
            </Link>
          );
        })}
        <div className="pt-3 mt-3 border-t border-line/50">
          <Link
            href="/app/onboarding"
            onClick={() => setMobileOpen(false)}
            className={cn(
              'flex items-center gap-2.5 rounded-md px-3 py-2 text-sm transition-colors',
              pathname === '/app/onboarding'
                ? 'bg-allow/10 text-allow font-medium border border-allow/25'
                : 'text-muted hover:bg-bg hover:text-ink border border-transparent'
            )}
          >
            <Sparkles className="h-4 w-4 shrink-0" />
            <span>Setup wizard</span>
          </Link>
        </div>
      </nav>

      <div className="border-t border-line/70 px-4 py-3 text-xs text-muted flex items-center justify-between">
        <span className="flex items-center gap-2">
          <span
            className={cn(
              'h-2 w-2 rounded-full',
              streamStatus === 'live' && 'bg-allow',
              streamStatus === 'connecting' && 'bg-review animate-pulse',
              streamStatus === 'reconnecting' && 'bg-block animate-pulse'
            )}
          />
          <span className="font-mono capitalize">{streamStatus}</span>
        </span>
        <span className="font-mono text-[10px] uppercase">{session.user.role}</span>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-bg text-ink flex">
      {/* Desktop sidebar */}
      <aside className="hidden md:flex md:w-60 md:shrink-0 md:flex-col border-r border-line bg-panel/95 sticky top-0 h-screen">
        {renderSidebarContent()}
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 md:hidden flex">
          <div className="w-64 bg-panel border-r border-line h-full">{renderSidebarContent()}</div>
          <div className="flex-1 bg-black/60" onClick={() => setMobileOpen(false)} />
        </div>
      )}

      <div className="flex-1 flex flex-col min-w-0">
        {/* Top bar */}
        <header className="sticky top-0 z-30 flex items-center justify-between gap-3 border-b border-line bg-bg/95 px-4 py-2.5 backdrop-blur-sm">
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              type="button"
              className="md:hidden rounded-md border border-line p-1.5 text-muted hover:text-ink"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
            >
              <Menu className="h-4 w-4" />
            </button>

            <label htmlFor="tenant-switcher" className="sr-only">
              Active organization
            </label>
            <select
              id="tenant-switcher"
              value={session.activeTenant?.id ?? ''}
              disabled={switching || session.memberships.length <= 1}
              onChange={(e) => switchTenant(e.target.value)}
              className="max-w-[200px] truncate rounded-md border border-line bg-panel px-2.5 py-1.5 text-xs text-ink focus:border-allow focus:outline-none disabled:opacity-75"
            >
              {session.memberships.length === 0 ? (
                <option value="">No organization</option>
              ) : (
                session.memberships.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.name} ({m.role})
                  </option>
                ))
              )}
            </select>

            <label htmlFor="time-range" className="sr-only">
              Time range
            </label>
            <select
              id="time-range"
              value={timeRange}
              onChange={(e) => setTimeRange(e.target.value as TimeRangeKey)}
              className="hidden sm:block rounded-md border border-line bg-panel px-2.5 py-1.5 font-mono text-xs text-muted focus:border-allow focus:outline-none"
            >
              <option value="15m">Last 15m</option>
              <option value="1h">Last 1h</option>
              <option value="24h">Last 24h</option>
              <option value="7d">Last 7d</option>
              <option value="all">All</option>
            </select>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="hidden sm:inline-flex items-center gap-2 rounded-md border border-line bg-panel px-2.5 py-1.5 text-xs text-muted hover:text-ink transition-colors"
            >
              <Search className="h-3.5 w-3.5" />
              <span>Jump to...</span>
              <kbd className="rounded border border-line bg-bg px-1 font-mono text-[10px]">⌘K</kbd>
            </button>

            <div className="hidden lg:flex items-center gap-2 px-2 text-xs text-muted max-w-[180px] truncate">
              <span className="truncate">{session.user.name || session.user.email || session.user.id}</span>
            </div>

            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded-md border border-line bg-panel px-2.5 py-1.5 text-xs text-muted hover:border-block/40 hover:text-block transition-colors"
              aria-label="Sign out"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Sign out</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 md:p-6 max-w-[1440px] w-full mx-auto">{children}</main>
      </div>

      {/* Cmd/Ctrl+K Palette */}
      {paletteOpen && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 pt-20 px-4"
          onClick={() => setPaletteOpen(false)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Command palette"
            className="w-full max-w-md rounded-lg border border-line bg-panel shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-2 border-b border-line px-3 py-2.5">
              <Search className="h-4 w-4 text-muted" />
              <input
                autoFocus
                value={paletteQuery}
                onChange={(e) => setPaletteQuery(e.target.value)}
                placeholder="Jump to a page..."
                className="w-full bg-transparent text-sm text-ink placeholder:text-muted/60 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setPaletteOpen(false)}
                className="text-xs font-mono text-muted hover:text-ink"
              >
                ESC
              </button>
            </div>
            <div className="max-h-72 overflow-y-auto p-1.5">
              {filteredNav.length === 0 ? (
                <p className="px-3 py-4 text-center text-xs text-muted">No matching pages.</p>
              ) : (
                filteredNav.map((item) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.href}
                      type="button"
                      onClick={() => {
                        setPaletteOpen(false);
                        setPaletteQuery('');
                        router.push(item.href);
                      }}
                      className="w-full flex items-center gap-2.5 rounded-md px-3 py-2 text-sm text-ink hover:bg-bg hover:text-allow transition-colors text-left"
                    >
                      <Icon className="h-4 w-4 text-muted" />
                      <span>{item.label}</span>
                    </button>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}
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
