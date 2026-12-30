import type { Metadata } from 'next';
import Link from 'next/link';
import { ArrowUpRight, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Badge } from '@/components/ui/primitives';

export const metadata: Metadata = {
  title: 'Security & Limitations',
  description:
    'Honest security posture for NEXORA GUARD: verified deterministic controls, unverified production items, threat model, and measured 0/75 BIPIA prompt-injection results.',
  alternates: { canonical: '/security' },
  openGraph: {
    title: 'Security & Limitations — NEXORA GUARD',
    description:
      'Transparent disclosure of verified controls, missing production hardening, and measured 0/75 BIPIA prompt-injection evaluation results.',
    url: '/security',
    images: [{ url: '/og-image.png', width: 1200, height: 630, alt: 'NEXORA GUARD security posture' }],
  },
};

const TOC = [
  { href: '#scanner', label: 'Prompt-injection evaluation' },
  { href: '#verified', label: 'Implemented & verified' },
  { href: '#not-verified', label: 'Not yet verified / missing' },
  { href: '#threat-model', label: 'Threat model & reporting' },
];

export default function SecurityPage() {
  return (
    <div className="mx-auto max-w-4xl px-4 sm:px-6 py-16">
      <Badge tone="allow">HONEST SECURITY POSTURE</Badge>
      <h1 className="mt-3 font-display text-4xl font-bold tracking-tight text-ink">
        Security &amp; Limitations
      </h1>
      <p className="mt-3 text-base leading-relaxed text-muted">
        NEXORA GUARD relies on deterministic controls—not claims of infallible AI filtering. Here is exactly what is verified today, what is tested only with mocks, and what is not yet complete.
      </p>

      <nav
        aria-label="On this page"
        className="mt-8 flex flex-wrap gap-2 rounded-panel border border-line bg-panel p-3"
      >
        {TOC.map((item) => (
          <a
            key={item.href}
            href={item.href}
            className="inline-flex min-h-[36px] items-center rounded-control border border-line-subtle bg-bg px-3 py-1.5 text-xs text-muted hover:border-line-control hover:text-ink transition-colors"
          >
            {item.label}
          </a>
        ))}
      </nav>

      <section
        id="scanner"
        className="mt-8 rounded-panel border border-line bg-panel p-6 scroll-mt-24"
      >
        <h2 className="font-display text-xl font-semibold text-ink">
          Prompt-Injection Scanner — Measured Reality
        </h2>
        <p className="mt-2 text-sm leading-relaxed text-muted">
          The built-in content scanner is an{' '}
          <strong className="text-ink">optional heuristic regex/obfuscation layer</strong>. It does{' '}
          <strong className="text-ink">not</strong> reliably detect unseen indirect prompt injection.
        </p>
        <div className="mt-5 grid gap-4 sm:grid-cols-3">
          <div className="rounded-card border border-line bg-bg p-4 font-mono">
            <div className="text-[11px] text-muted">EXTERNAL UNSEEN BIPIA (MIT)</div>
            <div className="mt-1 text-2xl font-bold text-block">0 / 75</div>
            <div className="text-xs text-muted">0.0% attacks detected</div>
          </div>
          <div className="rounded-card border border-line bg-bg p-4 font-mono">
            <div className="text-[11px] text-muted">BENIGN FALSE POSITIVES</div>
            <div className="mt-1 text-2xl font-bold text-allow">0 / 150</div>
            <div className="text-xs text-muted">0.0% FPR on email/table</div>
          </div>
          <div className="rounded-card border border-line bg-bg p-4 font-mono">
            <div className="text-[11px] text-muted">PRIMARY PROTECTION</div>
            <div className="mt-1 text-base font-bold text-ink">Deterministic Controls</div>
            <div className="text-xs text-muted">Policy · Approval · Audit</div>
          </div>
        </div>
        <p className="mt-4 text-xs font-mono text-muted break-all">
          Dataset commit: a004b69ec0dd446e0afd461d98cb5e96e120a5d0 (microsoft/BIPIA, MIT). Rules are never tuned against this benchmark.
        </p>
        <div className="mt-4">
          <a
            href="https://github.com/aishwarya0031/nexora-guard/blob/main/docs/EVALS.md"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 text-xs text-ink underline underline-offset-4 hover:opacity-80"
          >
            Read evaluation methodology (docs/EVALS.md)
            <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
          </a>
        </div>
      </section>

      <div className="mt-8 grid gap-5 sm:grid-cols-2">
        <section
          id="verified"
          className="rounded-panel border border-line bg-panel p-5 scroll-mt-24"
        >
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-allow shrink-0" aria-hidden="true" />
            <h2 className="font-display text-base font-semibold text-allow">
              Implemented &amp; verified
            </h2>
          </div>
          <ul className="mt-3 space-y-2 text-sm text-muted">
            <li>• Fail-closed default-deny policy engine &amp; global floor</li>
            <li>• Single-use <code className="font-mono text-xs text-ink">argsHash</code>-bound human approvals</li>
            <li>• Tool description/schema pinning (remote <code className="font-mono text-xs text-ink">POST /mcp</code> only — rug-pull defense)</li>
            <li>• PostgreSQL <code className="font-mono text-xs text-ink">FORCE RLS</code> multi-tenant isolation &amp; schema guard</li>
            <li>• Per-tenant SHA-256 audit chain + Ed25519 checkpoints</li>
            <li>• Least-privilege <code className="font-mono text-xs text-ink">nexora_app</code> DB role</li>
            <li>• Cookie + CSRF auth, async <code className="font-mono text-xs text-ink">scrypt2</code>, atomic Redis Lua throttle</li>
            <li>• Continuous approval webhook worker (<code className="font-mono text-xs text-ink">FOR UPDATE SKIP LOCKED</code>)</li>
          </ul>
        </section>

        <section
          id="not-verified"
          className="rounded-panel border border-line bg-panel p-5 scroll-mt-24"
        >
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-review shrink-0" aria-hidden="true" />
            <h2 className="font-display text-base font-semibold text-review">
              Not yet verified / missing
            </h2>
          </div>
          <ul className="mt-3 space-y-2 text-sm text-muted">
            <li>• Independent third-party penetration test</li>
            <li>• Tool pinning enforcement on REST (<code className="font-mono text-xs text-ink">/v1/tool-calls</code>) and stdio proxy (currently remote <code className="font-mono text-xs text-ink">POST /mcp</code> only)</li>
            <li>• Live transactional email delivery (Resend/SMTP)</li>
            <li>• Enterprise OIDC/SSO, MFA, and live CAPTCHA provider</li>
            <li>• High-concurrency SSE &amp; k6 sustained load testing</li>
            <li>• Public cloud Terraform apply &amp; hosted TLS termination</li>
            <li>
              • Live Stripe billing mode — usage metering (<code className="font-mono text-xs text-ink">009_billing_and_usage.js</code>) and HMAC webhook handlers exist with <code className="font-mono text-xs text-ink">STRIPE_ENABLED=false</code> by default, tested with mocks only (not active in hosted production)
            </li>
          </ul>
        </section>
      </div>

      <section
        id="threat-model"
        className="mt-8 rounded-panel border border-line bg-panel p-6 scroll-mt-24"
      >
        <h2 className="font-display text-lg font-semibold text-ink">
          Threat model &amp; vulnerability disclosure
        </h2>
        <p className="mt-2 text-sm leading-relaxed text-muted">
          Review the full repository threat model, trust boundaries, and disclosure instructions on GitHub.
        </p>
        <div className="mt-4 flex flex-wrap gap-3">
          <a
            href="https://github.com/aishwarya0031/nexora-guard/blob/main/docs/THREAT_MODEL.md"
            target="_blank"
            rel="noreferrer"
            className="inline-flex min-h-[44px] items-center gap-2 rounded-control border border-line-control bg-raised px-4 py-2 text-sm font-medium text-ink hover:border-ink/60 transition-colors"
          >
            docs/THREAT_MODEL.md
            <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
          </a>
          <a
            href="https://github.com/aishwarya0031/nexora-guard/security/advisories"
            target="_blank"
            rel="noreferrer"
            className="inline-flex min-h-[44px] items-center gap-2 rounded-control bg-ink px-4 py-2 text-sm font-semibold text-bg hover:bg-ink/90 transition-colors"
          >
            Report a vulnerability
            <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
          </a>
          <Link
            href="/docs"
            className="inline-flex min-h-[44px] items-center px-3 py-2 text-sm text-muted hover:text-ink transition-colors"
          >
            Quickstart docs →
          </Link>
        </div>
      </section>
    </div>
  );
}
