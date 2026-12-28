'use client';

import React, { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { Menu, X } from 'lucide-react';
import { Logo } from '@/components/Logo';

const NAV_LINKS = [
  { href: '/how-it-works', label: 'How it works' },
  { href: '/security', label: 'Security' },
  { href: '/pricing', label: 'Pricing' },
  { href: '/docs', label: 'Docs' },
  { href: '/contact', label: 'Contact' },
];

export function MarketingHeader() {
  const pathname = usePathname();
  const [open, setOpen] = useState(false);
  const toggleRef = useRef<HTMLButtonElement>(null);
  const closeBtnRef = useRef<HTMLButtonElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setOpen(false);
  }, [pathname]);

  useEffect(() => {
    if (!open) return;

    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    closeBtnRef.current?.focus();

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setOpen(false);
        toggleRef.current?.focus();
        return;
      }
      if (e.key === 'Tab' && dialogRef.current) {
        const focusable = dialogRef.current.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])'
        );
        if (focusable.length === 0) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  function handleClose() {
    setOpen(false);
    toggleRef.current?.focus();
  }

  return (
    <>
      <header className="sticky top-0 z-40 border-b border-line/80 bg-bg/90 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-3 px-4 sm:px-6">
          <Link href="/" aria-label="NEXORA GUARD home" className="shrink-0">
            <Logo size={30} />
          </Link>

          <nav aria-label="Primary" className="hidden items-center gap-6 text-sm text-muted md:flex">
            {NAV_LINKS.map((link) => (
              <Link key={link.href} href={link.href} className="hover:text-ink transition-colors">
                {link.label}
              </Link>
            ))}
          </nav>

          <div className="flex items-center gap-2 sm:gap-3">
            <Link
              href="/login"
              className="hidden sm:inline-flex items-center justify-center rounded-md border border-line px-3 py-1.5 text-sm text-ink hover:border-muted/80"
            >
              Sign in
            </Link>
            <Link
              href="/register"
              className="hidden sm:inline-flex items-center justify-center rounded-md bg-allow px-3.5 py-1.5 text-sm font-semibold text-[#070B10] hover:bg-[#24c99c]"
            >
              Get started
            </Link>
            <button
              ref={toggleRef}
              type="button"
              aria-label={open ? 'Close navigation menu' : 'Open navigation menu'}
              aria-expanded={open}
              aria-controls="mobile-marketing-nav"
              onClick={() => setOpen((v) => !v)}
              className="md:hidden inline-flex h-11 w-11 items-center justify-center rounded-md border border-line bg-panel text-ink hover:border-muted/80 focus:outline-none focus:ring-2 focus:ring-allow"
            >
              {open ? <X className="h-5 w-5" aria-hidden="true" /> : <Menu className="h-5 w-5" aria-hidden="true" />}
            </button>
          </div>
        </div>
      </header>

      {open && (
        <div
          className="fixed inset-0 z-50 md:hidden bg-bg/85 backdrop-blur-sm"
          onClick={handleClose}
        >
          <div
            ref={dialogRef}
            id="mobile-marketing-nav"
            role="dialog"
            aria-modal="true"
            aria-label="Mobile navigation"
            className="ml-auto flex h-full w-full max-w-xs flex-col border-l border-line bg-panel p-5 shadow-2xl overflow-y-auto"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-line pb-4">
              <Logo size={24} />
              <button
                ref={closeBtnRef}
                type="button"
                aria-label="Close navigation menu"
                onClick={handleClose}
                className="inline-flex h-11 w-11 items-center justify-center rounded-md border border-line text-ink hover:border-muted/80 focus:outline-none focus:ring-2 focus:ring-allow"
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>

            <nav aria-label="Mobile primary" className="mt-4 flex flex-col gap-1">
              {NAV_LINKS.map((link) => {
                const active = pathname === link.href;
                return (
                  <Link
                    key={link.href}
                    href={link.href}
                    onClick={() => setOpen(false)}
                    className={`flex min-h-[44px] items-center rounded-md px-3 text-sm transition-colors ${
                      active
                        ? 'bg-allow/10 text-allow border border-allow/30'
                        : 'text-ink hover:bg-bg'
                    }`}
                  >
                    {link.label}
                  </Link>
                );
              })}
            </nav>

            <div className="mt-auto border-t border-line pt-4 flex flex-col gap-2.5">
              <Link
                href="/login"
                onClick={() => setOpen(false)}
                className="flex min-h-[44px] items-center justify-center rounded-md border border-line px-4 text-sm text-ink hover:border-muted/80"
              >
                Sign in
              </Link>
              <Link
                href="/register"
                onClick={() => setOpen(false)}
                className="flex min-h-[44px] items-center justify-center rounded-md bg-allow px-4 text-sm font-semibold text-[#070B10] hover:bg-[#24c99c]"
              >
                Get started
              </Link>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
