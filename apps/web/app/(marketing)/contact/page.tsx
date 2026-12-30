import type { Metadata } from 'next';
import Link from 'next/link';
import { ArrowUpRight, Bug, ShieldAlert } from 'lucide-react';

export const metadata: Metadata = {
  title: 'Contact',
  description:
    'Contact NEXORA GUARD maintainers via GitHub Issues or report vulnerabilities privately through GitHub Security Advisories.',
  alternates: { canonical: '/contact' },
  openGraph: {
    title: 'Contact — NEXORA GUARD',
    description:
      'Questions, bug reports, and private security disclosures are handled through GitHub.',
    url: '/contact',
    images: [{ url: '/og-image.png', width: 1200, height: 630, alt: 'Contact NEXORA GUARD' }],
  },
};

export default function ContactPage() {
  return (
    <div className="mx-auto max-w-3xl px-4 sm:px-6 py-16">
      <p className="font-mono text-xs uppercase tracking-[0.14em] text-muted">
        Maintainer Channels
      </p>
      <h1 className="mt-2 font-display text-4xl font-bold tracking-tight text-ink">
        Contact
      </h1>
      <p className="mt-3 text-base leading-relaxed text-muted">
        NEXORA GUARD is currently in self-hosted evaluation. All support questions, bug reports, and security disclosures are handled directly on GitHub—no fake contact or waitlist forms.
      </p>

      <div className="mt-8 grid gap-5 sm:grid-cols-2">
        <section className="flex flex-col rounded-panel border border-line bg-panel p-6">
          <div className="flex h-10 w-10 items-center justify-center rounded-control border border-line bg-raised text-ink">
            <Bug className="h-5 w-5" aria-hidden="true" />
          </div>
          <h2 className="mt-4 font-display text-lg font-semibold text-ink">
            GitHub Issues
          </h2>
          <p className="mt-2 flex-1 text-sm leading-relaxed text-muted">
            Ask setup questions, report non-sensitive bugs, or discuss self-hosting and roadmap improvements in the public issue tracker.
          </p>
          <a
            href="https://github.com/aishwarya0031/nexora-guard/issues"
            target="_blank"
            rel="noreferrer"
            className="mt-6 inline-flex min-h-[44px] items-center justify-center gap-2 rounded-control bg-ink px-4 py-2 text-sm font-semibold text-bg hover:bg-ink/90 transition-colors"
          >
            Open GitHub Issues
            <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
          </a>
        </section>

        <section className="flex flex-col rounded-panel border border-line bg-panel p-6">
          <div className="flex h-10 w-10 items-center justify-center rounded-control border border-review/40 bg-review/10 text-review">
            <ShieldAlert className="h-5 w-5" aria-hidden="true" />
          </div>
          <h2 className="mt-4 font-display text-lg font-semibold text-ink">
            Security Advisories
          </h2>
          <p className="mt-2 flex-1 text-sm leading-relaxed text-muted">
            Please do not open public issues for suspected vulnerabilities. Submit a private report through GitHub Security Advisories.
          </p>
          <a
            href="https://github.com/aishwarya0031/nexora-guard/security/advisories"
            target="_blank"
            rel="noreferrer"
            className="mt-6 inline-flex min-h-[44px] items-center justify-center gap-2 rounded-control border border-line-control bg-raised px-4 py-2 text-sm font-medium text-ink hover:border-ink/60 transition-colors"
          >
            Report privately
            <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
          </a>
        </section>
      </div>

      <div className="mt-8 flex flex-wrap items-center gap-4 text-sm text-muted">
        <Link href="/docs" className="text-ink underline underline-offset-4 hover:opacity-80">
          Read the 5-minute quickstart
        </Link>
        <Link href="/security" className="hover:text-ink transition-colors">
          Security &amp; Limitations →
        </Link>
      </div>
    </div>
  );
}
