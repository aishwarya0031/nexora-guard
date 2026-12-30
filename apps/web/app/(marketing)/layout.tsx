import Link from 'next/link';
import { Logo } from '@/components/Logo';
import { MarketingHeader } from '@/components/marketing/MarketingHeader';

export default function MarketingLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen flex flex-col bg-bg text-ink">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-control focus:bg-ink focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-bg"
      >
        Skip to content
      </a>
      <MarketingHeader />
      <main id="main-content" className="flex-1">
        {children}
      </main>
      <footer className="border-t border-line bg-panel">
        <div className="mx-auto max-w-6xl px-4 py-12 sm:px-6">
          <div className="grid gap-10 sm:grid-cols-2 lg:grid-cols-4">
            <div className="space-y-3">
              <Logo size={28} />
              <p className="max-w-xs text-xs leading-relaxed text-muted">
                Deterministic MCP security gateway. Control what your AI agents can do with fail-closed policy, human approvals, tool pinning on remote /mcp, and append-only audit chains.
              </p>
            </div>

            <div>
              <h2 className="text-xs font-semibold uppercase tracking-[0.14em] text-ink">Product</h2>
              <ul className="mt-3 space-y-2 text-xs text-muted">
                <li><Link href="/how-it-works" className="hover:text-ink transition-colors">How it works</Link></li>
                <li><Link href="/security" className="hover:text-ink transition-colors">Security &amp; Limitations</Link></li>
                <li><Link href="/pricing" className="hover:text-ink transition-colors">Pricing</Link></li>
              </ul>
            </div>

            <div>
              <h2 className="text-xs font-semibold uppercase tracking-[0.14em] text-ink">Developers</h2>
              <ul className="mt-3 space-y-2 text-xs text-muted">
                <li><Link href="/docs" className="hover:text-ink transition-colors">5-minute quickstart</Link></li>
                <li>
                  <a
                    href="https://github.com/aishwarya0031/nexora-guard"
                    target="_blank"
                    rel="noreferrer"
                    className="hover:text-ink transition-colors"
                  >
                    GitHub repository
                  </a>
                </li>
                <li>
                  <a
                    href="https://github.com/aishwarya0031/nexora-guard/blob/main/docs/THREAT_MODEL.md"
                    target="_blank"
                    rel="noreferrer"
                    className="hover:text-ink transition-colors"
                  >
                    Threat model
                  </a>
                </li>
              </ul>
            </div>

            <div>
              <h2 className="text-xs font-semibold uppercase tracking-[0.14em] text-ink">Access</h2>
              <ul className="mt-3 space-y-2 text-xs text-muted">
                <li><Link href="/login" className="hover:text-ink transition-colors">Sign in</Link></li>
                <li><Link href="/register" className="hover:text-ink transition-colors">Get started</Link></li>
                <li><Link href="/contact" className="hover:text-ink transition-colors">Contact</Link></li>
              </ul>
            </div>
          </div>

          <div className="mt-10 flex flex-col items-start justify-between gap-3 border-t border-line-subtle pt-6 text-xs text-muted sm:flex-row sm:items-center">
            <span>NEXORA GUARD · Self-hosted evaluation release</span>
            <span>Deterministic controls first; prompt-injection scanning is optional and heuristic.</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
