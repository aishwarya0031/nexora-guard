import Link from 'next/link';
import { Logo } from '@/components/Logo';

export default function MarketingLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen flex flex-col bg-bg text-ink">
      <header className="sticky top-0 z-40 border-b border-line/80 bg-bg/90 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-6">
          <Link href="/" aria-label="NEXORA GUARD home">
            <Logo size={30} />
          </Link>
          <nav aria-label="Primary" className="hidden items-center gap-6 text-sm text-muted md:flex">
            <Link href="/how-it-works" className="hover:text-ink transition-colors">How it works</Link>
            <Link href="/security" className="hover:text-ink transition-colors">Security</Link>
            <Link href="/pricing" className="hover:text-ink transition-colors">Pricing</Link>
            <Link href="/docs" className="hover:text-ink transition-colors">Docs</Link>
            <Link href="/contact" className="hover:text-ink transition-colors">Contact</Link>
          </nav>
          <div className="flex items-center gap-3">
            <Link
              href="/login"
              className="rounded-md border border-line px-3 py-1.5 text-sm text-ink hover:border-muted/80"
            >
              Sign in
            </Link>
            <Link
              href="/register"
              className="rounded-md bg-allow px-3.5 py-1.5 text-sm font-semibold text-[#070B10] hover:bg-[#24c99c]"
            >
              Get started
            </Link>
          </div>
        </div>
      </header>
      <main className="flex-1">{children}</main>
      <footer className="border-t border-line bg-panel/60">
        <div className="mx-auto flex max-w-6xl flex-col items-start justify-between gap-4 px-6 py-10 text-xs text-muted sm:flex-row sm:items-center">
          <div className="flex items-center gap-3">
            <Logo size={24} />
            <span>Control what your AI agents can do.</span>
          </div>
          <div className="flex flex-wrap gap-5">
            <Link href="/security" className="hover:text-ink">Security &amp; Limitations</Link>
            <Link href="/docs" className="hover:text-ink">Quickstart</Link>
            <Link href="/pricing" className="hover:text-ink">Pricing</Link>
            <Link href="/contact" className="hover:text-ink">Contact</Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
