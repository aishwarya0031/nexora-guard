import type { Metadata } from 'next';
import Link from 'next/link';
import { Check, Clock } from 'lucide-react';
import { Badge } from '@/components/ui/primitives';

export const metadata: Metadata = {
  title: 'Pricing',
  description:
    'NEXORA GUARD pricing: Self-hosted is free for evaluation and deployment. Managed cloud hosting is not yet available.',
  alternates: { canonical: '/pricing' },
  openGraph: {
    title: 'Pricing — NEXORA GUARD',
    description: 'Self-hosted: Free. Managed cloud hosting: Not yet available.',
    url: '/pricing',
    images: [{ url: '/og-image.png', width: 1200, height: 630, alt: 'NEXORA GUARD pricing' }],
  },
};

const SELF_HOSTED_ITEMS = [
  'Deterministic controls (policy, approvals, remote /mcp tool pinning)',
  'PostgreSQL FORCE RLS multi-tenant isolation',
  'Per-tenant SHA-256 audit chain & Ed25519 checkpoints',
  'Remote Streamable HTTP & stdio MCP transports',
  'JavaScript & Python SDKs and OpenAPI 3.1 schema',
  'Docker Compose deployment with webhook worker',
];

const MANAGED_ITEMS = [
  'Hosted PostgreSQL, Redis, and gateway infrastructure',
  'Automated backups and checkpoint archival',
  'Managed TLS termination and operational monitoring',
  'Published pricing and SLAs upon launch',
];

export default function PricingPage() {
  return (
    <div className="mx-auto max-w-5xl px-4 sm:px-6 py-16">
      <div className="max-w-2xl">
        <p className="font-mono text-xs uppercase tracking-[0.14em] text-muted">
          Honest Availability
        </p>
        <h1 className="mt-2 font-display text-4xl font-bold tracking-tight text-ink">
          Pricing
        </h1>
        <p className="mt-3 text-base leading-relaxed text-muted">
          NEXORA GUARD is open for self-hosted evaluation today. No hosted billing plans or subscriptions are active.
        </p>
      </div>

      <div className="mt-10 grid gap-6 md:grid-cols-2">
        <section className="flex flex-col rounded-panel border border-line bg-panel p-6 sm:p-8">
          <div className="flex items-center justify-between gap-3">
            <h2 className="font-display text-xl font-semibold text-ink">Self-hosted</h2>
            <Badge tone="allow">Available now</Badge>
          </div>
          <div className="mt-4 flex items-baseline gap-2">
            <span className="font-display text-4xl font-bold tracking-tight text-ink">
              Free
            </span>
          </div>
          <p className="mt-2 text-sm leading-relaxed text-muted">
            Run the full gateway, PostgreSQL, Redis, and web console on your own infrastructure.
          </p>
          <ul className="mt-6 flex-1 space-y-2.5 text-sm text-ink/90">
            {SELF_HOSTED_ITEMS.map((item) => (
              <li key={item} className="flex items-start gap-2.5">
                <Check className="mt-0.5 h-4 w-4 shrink-0 text-allow" aria-hidden="true" />
                <span>{item}</span>
              </li>
            ))}
          </ul>
          <Link
            href="/docs"
            className="mt-8 inline-flex min-h-[44px] items-center justify-center rounded-control bg-ink px-4 py-2.5 text-sm font-semibold text-bg hover:bg-ink/90 transition-colors"
          >
            Start self-hosting
          </Link>
        </section>

        <section className="flex flex-col rounded-panel border border-dashed border-line bg-panel/60 p-6 sm:p-8">
          <div className="flex items-center justify-between gap-3">
            <h2 className="font-display text-xl font-semibold text-ink">Managed</h2>
            <Badge tone="muted">Not yet available</Badge>
          </div>
          <div className="mt-4 flex items-center gap-2 text-muted">
            <Clock className="h-5 w-5 shrink-0" aria-hidden="true" />
            <span className="font-display text-2xl font-semibold text-ink">
              Not yet available
            </span>
          </div>
          <p className="mt-2 text-sm leading-relaxed text-muted">
            Hosted cloud plans and pricing have not launched. We will publish pricing once managed infrastructure and live billing are ready.
          </p>
          <ul className="mt-6 flex-1 space-y-2.5 text-sm text-muted">
            {MANAGED_ITEMS.map((item) => (
              <li key={item} className="flex items-start gap-2.5">
                <span
                  className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-muted/70"
                  aria-hidden="true"
                />
                <span>{item}</span>
              </li>
            ))}
          </ul>
          <Link
            href="/contact"
            className="mt-8 inline-flex min-h-[44px] items-center justify-center rounded-control border border-line-control bg-raised px-4 py-2.5 text-sm font-medium text-ink hover:border-ink/60 transition-colors"
          >
            Reach out on GitHub
          </Link>
        </section>
      </div>
    </div>
  );
}
