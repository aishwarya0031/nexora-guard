import Link from 'next/link';
import { ShieldCheck, Lock, Fingerprint, Layers, FileCheck2, GitCompare } from 'lucide-react';
import HeroGate from '@/components/marketing/HeroGate';
import ScrollStory from '@/components/marketing/ScrollStory';
import AttackSimulator from '@/components/marketing/AttackSimulator';

const FEATURES = [
  { icon: ShieldCheck, title: 'Fail-Closed Permissions', desc: 'Default-deny policy engine with non-overridable global rules for destructive operations.' },
  { icon: Lock, title: 'Human Approvals', desc: 'Mutating calls pause in an inbox bound to the exact SHA-256 hash of arguments — single-use, expiring, attributed to the authenticated reviewer.' },
  { icon: Fingerprint, title: 'Tool Pinning', desc: 'SHA-256 pinning detects mutated upstream MCP tool descriptions or schemas and blocks calls until admin review.' },
  { icon: Layers, title: 'Multi-Tenant Isolation', desc: 'PostgreSQL FORCE Row-Level Security isolates agents, policies, approvals, sessions, and audit chains per organization.' },
  { icon: FileCheck2, title: 'Tamper-Evident Audit', desc: 'Per-tenant SHA-256 hash chains with append-only DB triggers, least-privilege runtime role, and optional Ed25519 checkpoints.' },
  { icon: GitCompare, title: 'Replay Regression Tests', desc: 'Sanitized session traces replay against policy changes to catch security downgrades before rollout.' },
];

export default function HomePage() {
  return (
    <>
      <section className="mx-auto max-w-6xl px-6 pb-16 pt-20">
        <div className="max-w-3xl">
          <p className="font-mono text-xs uppercase tracking-[0.2em] text-allow">
            MCP Security &amp; Reliability Gateway
          </p>
          <h1 className="mt-4 text-4xl font-bold leading-tight tracking-tight text-ink sm:text-6xl">
            Control what your AI agents can do.
          </h1>
          <p className="mt-5 text-lg leading-relaxed text-muted">
            NEXORA GUARD sits between AI agents and real company tools. Enforce fail-closed permissions, pause risky actions for human approval, detect changed tools, isolate tenants, and prove every decision with a tamper-evident audit chain.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <Link
              href="/register"
              className="rounded-md bg-allow px-5 py-2.5 text-sm font-semibold text-[#070B10] hover:bg-[#24c99c]"
            >
              Start free
            </Link>
            <Link
              href="/docs"
              className="rounded-md border border-line bg-panel px-5 py-2.5 text-sm text-ink hover:border-muted/80"
            >
              5-minute quickstart
            </Link>
          </div>
        </div>
        <div className="mt-12">
          <HeroGate />
        </div>
      </section>

      <section className="border-y border-line bg-panel/40">
        <div className="mx-auto max-w-6xl px-6 py-16">
          <h2 className="text-2xl font-bold text-ink sm:text-3xl">Why teams put a gate in front of agents</h2>
          <p className="mt-3 max-w-2xl text-sm leading-relaxed text-muted">
            Prompt-injection filters alone are probabilistic and miss realistic indirect attacks. When an agent holds access to your CRM, email, or database, deterministic enforcement—permissions, human approvals, tool pinning, and append-only audit logs—is the boundary that actually holds.
          </p>
        </div>
      </section>

      <ScrollStory />
      <AttackSimulator />

      <section className="mx-auto max-w-6xl px-6 py-16">
        <h2 className="text-2xl font-bold text-ink sm:text-3xl">Deterministic controls by design</h2>
        <div className="mt-8 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
          {FEATURES.map(({ icon: Icon, title, desc }) => (
            <div key={title} className="rounded-xl border border-line bg-panel p-5">
              <Icon className="h-5 w-5 text-allow" aria-hidden="true" />
              <h3 className="mt-3 text-base font-semibold text-ink">{title}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-muted">{desc}</p>
            </div>
          ))}
        </div>
      </section>
    </>
  );
}
