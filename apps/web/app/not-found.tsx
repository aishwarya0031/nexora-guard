import Link from 'next/link';
import { ArrowLeft, BookOpen, ShieldQuestion } from 'lucide-react';
import { Logo } from '@/components/Logo';

export default function NotFound() {
  return (
    <div className="min-h-screen bg-bg text-ink flex flex-col">
      <header className="border-b border-line/70 px-6 py-4">
        <div className="mx-auto max-w-6xl flex items-center justify-between gap-4">
          <Link href="/" className="inline-flex items-center">
            <Logo size={26} />
          </Link>
          <Link
            href="/docs"
            className="text-xs text-muted hover:text-ink transition-colors"
          >
            Documentation
          </Link>
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center px-6 py-16">
        <div className="w-full max-w-lg rounded-panel border border-line bg-panel p-8 text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-full border border-line bg-raised text-muted">
            <ShieldQuestion className="h-6 w-6" aria-hidden="true" />
          </div>
          <p className="font-mono text-xs uppercase tracking-[0.14em] text-muted">
            HTTP 404 · Route not found
          </p>
          <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-ink">
            Checkpoint not found
          </h1>
          <p className="mt-3 text-sm leading-relaxed text-muted">
            This route does not exist or has moved. Return to the overview page, read the quickstart documentation, or open the workspace console.
          </p>
          <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
            <Link
              href="/"
              className="inline-flex min-h-[44px] items-center gap-2 rounded-control bg-ink px-4 py-2 text-sm font-semibold text-bg hover:bg-ink/90 transition-colors"
            >
              <ArrowLeft className="h-4 w-4" aria-hidden="true" />
              Back to home
            </Link>
            <Link
              href="/docs"
              className="inline-flex min-h-[44px] items-center gap-2 rounded-control border border-line-control bg-raised px-4 py-2 text-sm font-medium text-ink hover:border-ink/60 transition-colors"
            >
              <BookOpen className="h-4 w-4" aria-hidden="true" />
              Quickstart docs
            </Link>
            <Link
              href="/app"
              className="inline-flex min-h-[44px] items-center px-3 py-2 text-sm text-muted hover:text-ink transition-colors"
            >
              Open console →
            </Link>
          </div>
        </div>
      </main>
    </div>
  );
}
