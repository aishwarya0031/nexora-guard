import Link from 'next/link';
import { Logo } from '@/components/Logo';
import { MarketingHeader } from '@/components/marketing/MarketingHeader';

export default function MarketingLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen flex flex-col bg-bg text-ink">
      <MarketingHeader />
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
