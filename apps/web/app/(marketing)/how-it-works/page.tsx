import type { Metadata } from 'next';
import dynamic from 'next/dynamic';
import Link from 'next/link';
import {
  ArrowRight,
  CheckCircle2,
  EyeOff,
  FileCheck2,
  Fingerprint,
  GitCompare,
  KeyRound,
  Layers,
  Lock,
  ShieldCheck,
} from 'lucide-react';
import ScrollStory from '@/components/marketing/ScrollStory';

const AttackSimulator = dynamic(() => import('@/components/marketing/AttackSimulator'), {
  loading: () => (
    <section className="mx-auto max-w-6xl px-4 py-16 sm:px-6" aria-hidden="true">
      <div className="h-[340px] w-full animate-pulse rounded-panel border border-line bg-panel" />
    </section>
  ),
});

export const metadata: Metadata = {
  title: 'How It Works',
  description:
    'One deterministic pipeline for every MCP tool call: authentication, fail-closed policy, tool pinning, single-use approvals, redaction, and tamper-evident audit chains.',
  alternates: { canonical: '/how-it-works' },
  openGraph: {
    title: 'How NEXORA GUARD Works',
    description:
      'Deterministic policy, tool pinning, human approvals, and append-only audit chains for MCP tool calls.',
    url: '/how-it-works',
    images: [{ url: '/og-image.png', width: 1200, height: 630, alt: 'NEXORA GUARD pipeline' }],
  },
};

const PIPELINE_STEPS = [
  {
    step: '01',
    title: 'Agent Auth',
    detail: 'Scoped ngk_live_ API key mapped to a single tenant.',
    tone: 'text-ink border-line',
  },
  {
    step: '02',
    title: 'Tenant Isolation',
    detail: 'PostgreSQL FORCE RLS scopes every read and write.',
    tone: 'text-ink border-line',
  },
  {
    step: '03',
    title: 'Policy Gate',
    detail: 'Default-deny rules and non-overridable global floors.',
    tone: 'text-allow border-allow/40',
  },
  {
    step: '04',
    title: 'Tool Pinning',
    detail: 'Compares live description and schema hashes to pins.',
    tone: 'text-review border-review/40',
  },
  {
    step: '05',
    title: 'Approval & Scan',
    detail: 'Single-use argsHash sign-off plus optional redaction.',
    tone: 'text-review border-review/40',
  },
  {
    step: '06',
    title: 'Audit Receipt',
    detail: 'Redacted record appended to SHA-256 chain & checkpoint.',
    tone: 'text-allow border-allow/40',
  },
];

const CONTROL_SECTIONS = [
  {
    id: 'policy',
    icon: ShieldCheck,
    title: 'Fail-Closed Policy Engine',
    summary:
      'Unmatched tool calls are denied by default. Agent-specific rules can tighten access but can never override a stricter global floor for destructive operations.',
    points: [
      'Deterministic rule matching on agent, server, and tool patterns',
      'Dry-run policy simulator evaluates calls without executing upstream tools',
      'Per-tenant dynamic rules isolated by PostgreSQL RLS',
    ],
  },
  {
    id: 'approvals',
    icon: CheckCircle2,
    title: 'Single-Use Human Approvals',
    summary:
      'High-risk calls pause in the Approval Inbox until an authorized reviewer approves or rejects the exact request payload.',
    points: [
      'Approvals bind cryptographically to the SHA-256 argsHash of the pending call',
      'Re-use or modified arguments are rejected automatically',
      'Signed webhook notifications alert teams via a dedicated retry worker',
    ],
  },
  {
    id: 'pinning',
    icon: GitCompare,
    title: 'Tool Description & Schema Pinning',
    summary:
      'Defends against tool rug-pulls where an upstream MCP server silently changes a tool description or parameter schema after initial approval.',
    points: [
      'Stores pinned hashes and approved descriptions per tenant tool',
      'Flags drift as needs_review until a reviewer compares old vs. new text',
      'Blocks unapproved mutations before reaching the model or upstream',
    ],
  },
  {
    id: 'isolation',
    icon: Layers,
    title: 'Multi-Tenant Isolation & Auth',
    summary:
      'Separate credentials for humans and agents keep operational risk contained across organizations and roles.',
    points: [
      'Agents authenticate with hashed ngk_live_ API keys — never browser cookies',
      'Humans sign in with HttpOnly session cookies, CSRF tokens, and RBAC roles',
      'Least-privilege nexora_app database role enforces FORCE RLS',
    ],
  },
  {
    id: 'redaction',
    icon: EyeOff,
    title: 'Redaction & Optional Content Scanner',
    summary:
      'Common secret patterns are redacted before persistence in audit records. Content scanning is clearly labeled as heuristic and secondary to deterministic rules.',
    points: [
      'Secret redaction keeps audit drawers and session timelines free of raw credentials',
      'Built-in regex scanner is optional; deterministic controls are primary protection',
      'Pluggable classifier interface supports external HTTP classifiers per policy',
    ],
  },
  {
    id: 'audit',
    icon: FileCheck2,
    title: 'Tamper-Evident Audit Chain',
    summary:
      'Every decision produces a redacted receipt linked sequentially by SHA-256 hashes per tenant, with optional Ed25519 signed checkpoints.',
    points: [
      'Per-tenant audit_chain_heads prevent cross-tenant sequence interference',
      'On-demand streaming verification detects breaks or tampered payloads',
      'Checkpoints can be signed with Ed25519 and verified independently',
    ],
  },
];

export default function HowItWorksPage() {
  return (
    <div className="pt-12 pb-20">
      <div className="mx-auto max-w-6xl px-4 sm:px-6">
        <div className="max-w-3xl">
          <p className="font-mono text-xs uppercase tracking-[0.14em] text-muted">
            Architecture &amp; Controls
          </p>
          <h1 className="mt-2 font-display text-4xl font-bold tracking-tight text-ink sm:text-5xl">
            How NEXORA GUARD works
          </h1>
          <p className="mt-4 text-base leading-relaxed text-muted">
            One deterministic pipeline for every MCP tool call across REST, remote Streamable HTTP, and stdio proxy transports. Every action stops at a checkpoint, gets a verdict, and leaves a redacted receipt.
          </p>
        </div>

        {/* Deterministic pipeline diagram — semantic HTML/CSS, stacks cleanly on phones */}
        <section aria-label="Deterministic security pipeline" className="mt-12">
          <div className="rounded-panel border border-line bg-panel p-5 sm:p-6">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-display text-sm font-semibold text-ink">
                Deterministic request pipeline
              </h2>
              <span className="font-mono text-[11px] text-muted">
                Every call evaluated in order
              </span>
            </div>
            <ol className="grid gap-3 sm:grid-cols-2 lg:grid-cols-6">
              {PIPELINE_STEPS.map((item, idx) => (
                <li
                  key={item.step}
                  className={`relative rounded-card border bg-bg p-3.5 ${item.tone}`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] text-muted">{item.step}</span>
                    {idx < PIPELINE_STEPS.length - 1 && (
                      <ArrowRight
                        className="hidden h-3.5 w-3.5 text-muted lg:block"
                        aria-hidden="true"
                      />
                    )}
                  </div>
                  <div className="mt-2 font-display text-sm font-semibold text-ink">
                    {item.title}
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-muted">
                    {item.detail}
                  </p>
                </li>
              ))}
            </ol>
          </div>
        </section>

        {/* Quick control index */}
        <section className="mt-16 grid gap-5 md:grid-cols-2">
          {CONTROL_SECTIONS.map((ctrl) => {
            const Icon = ctrl.icon;
            return (
              <article
                key={ctrl.id}
                id={ctrl.id}
                className="rounded-panel border border-line bg-panel p-6 scroll-mt-24"
              >
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-control border border-line bg-raised text-ink">
                    <Icon className="h-4 w-4" aria-hidden="true" />
                  </div>
                  <h2 className="font-display text-lg font-semibold text-ink">
                    {ctrl.title}
                  </h2>
                </div>
                <p className="mt-3 text-sm leading-relaxed text-muted">
                  {ctrl.summary}
                </p>
                <ul className="mt-4 space-y-2 text-xs text-ink/90">
                  {ctrl.points.map((pt) => (
                    <li key={pt} className="flex items-start gap-2">
                      <span
                        className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-muted"
                        aria-hidden="true"
                      />
                      <span>{pt}</span>
                    </li>
                  ))}
                </ul>
              </article>
            );
          })}
        </section>
      </div>

      <ScrollStory />
      <AttackSimulator />

      <div className="mx-auto max-w-6xl px-4 sm:px-6 pt-8">
        <div className="rounded-panel border border-line bg-panel p-6 sm:p-8 flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="font-display text-xl font-semibold text-ink">
              Inspect the honest security posture
            </h2>
            <p className="mt-1 text-sm text-muted">
              Review verified controls, unverified items, and measured prompt-injection evaluation results.
            </p>
          </div>
          <div className="flex flex-wrap gap-3">
            <Link
              href="/security"
              className="inline-flex min-h-[44px] items-center gap-2 rounded-control border border-line-control bg-raised px-4 py-2 text-sm font-medium text-ink hover:border-ink/60 transition-colors"
            >
              <Lock className="h-4 w-4" aria-hidden="true" />
              Security &amp; Limitations
            </Link>
            <Link
              href="/register"
              className="inline-flex min-h-[44px] items-center gap-2 rounded-control bg-ink px-4 py-2 text-sm font-semibold text-bg hover:bg-ink/90 transition-colors"
            >
              <KeyRound className="h-4 w-4" aria-hidden="true" />
              Open workspace console
            </Link>
          </div>
        </div>
      </div>

      <div className="mx-auto max-w-6xl px-4 sm:px-6 pt-6 flex items-center gap-2 text-xs text-muted">
        <Fingerprint className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>
          Deterministic controls are the primary defense; content scanning is optional and heuristic.
        </span>
      </div>
    </div>
  );
}
