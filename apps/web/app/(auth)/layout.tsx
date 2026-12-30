import Link from 'next/link';
import { Logo } from '@/components/Logo';

export default function AuthLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen bg-bg text-ink flex flex-col">
      <header className="border-b border-line/70 px-6 py-4">
        <div className="mx-auto max-w-6xl flex items-center justify-between gap-4">
          <Link
            href="/"
            className="inline-flex items-center rounded-control focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ink/50"
          >
            <Logo size={26} />
          </Link>
          <div className="flex items-center gap-4 text-xs text-muted">
            <Link
              href="/security"
              className="hover:text-ink transition-colors focus-visible:outline-none focus-visible:underline"
            >
              Security
            </Link>
            <Link
              href="/docs"
              className="hover:text-ink transition-colors focus-visible:outline-none focus-visible:underline"
            >
              Documentation
            </Link>
          </div>
        </div>
      </header>
      <main id="main-content" className="flex-1 flex items-center justify-center px-4 py-12">
        <div className="w-full max-w-md">{children}</div>
      </main>
      <footer className="border-t border-line/60 px-6 py-4 text-center text-[11px] text-muted">
        HttpOnly session cookies · CSRF-protected mutations · Deterministic gateway policies
      </footer>
    </div>
  );
}
