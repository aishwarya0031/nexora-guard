'use client';

import { useEffect, useRef } from 'react';
import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';

gsap.registerPlugin(ScrollTrigger);

const STAGES = [
  {
    step: '01',
    title: 'Intercept',
    tone: 'text-allow border-allow/40',
    body: 'Every MCP tool call passes through the gateway — REST (/v1/tool-calls), remote Streamable HTTP (/mcp), or stdio proxy. Agent identity comes from HMAC-SHA256 API keys, never untrusted body metadata.',
  },
  {
    step: '02',
    title: 'Decide',
    tone: 'text-review border-review/40',
    body: 'Fail-closed policy rules evaluate (tenant, agent, server, tool). Reads proceed; mutating calls pause for single-use human approval bound to the exact argument hash; changed tool descriptions are blocked by tool pinning.',
  },
  {
    step: '03',
    title: 'Prove',
    tone: 'text-ink border-line',
    body: 'Every decision is appended to a per-tenant SHA-256 hash chain stored in PostgreSQL with append-only triggers, least-privilege runtime DB access, and optional Ed25519 signed checkpoints.',
  },
];

const CHAIN_BLOCKS = [
  { seq: '#106', tool: 'crm.lookup', prev: '0a91f...', hash: '3f1c8...' },
  { seq: '#107', tool: 'email.send', prev: '3f1c8...', hash: 'b82e4...' },
  { seq: '#108', tool: 'db.delete', prev: 'b82e4...', hash: '52dca...' },
];

export default function ScrollStory() {
  const container = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

    const ctx = gsap.context(() => {
      gsap.from('.story-link', {
        scaleX: 0,
        transformOrigin: 'left center',
        stagger: 0.25,
        duration: 0.6,
        ease: 'power2.out',
        scrollTrigger: {
          trigger: container.current,
          start: 'top 75%',
          once: true,
        },
      });
    }, container);

    return () => ctx.revert();
  }, []);

  return (
    <section ref={container} className="mx-auto max-w-6xl px-6 py-20">
      <div className="mb-10 max-w-2xl">
        <p className="font-mono text-xs uppercase tracking-[0.2em] text-allow">How it works</p>
        <h2 className="mt-2 text-3xl font-bold tracking-tight text-ink sm:text-4xl">
          Intercept. Decide. Prove.
        </h2>
      </div>
      <div className="grid gap-5 md:grid-cols-3">
        {STAGES.map((stage) => (
          <div key={stage.step} className="rounded-xl border border-line bg-panel p-6">
            <span className={`inline-block rounded-full border px-2.5 py-0.5 font-mono text-xs ${stage.tone}`}>
              {stage.step} · {stage.title.toUpperCase()}
            </span>
            <h3 className="mt-4 text-xl font-semibold text-ink">{stage.title}</h3>
            <p className="mt-2 text-sm leading-relaxed text-muted">{stage.body}</p>
          </div>
        ))}
      </div>

      {/* Animated hash chain visual for Prove */}
      <div className="mt-8 rounded-xl border border-line bg-panel p-6">
        <div className="mb-4 flex items-center justify-between text-xs font-mono text-muted">
          <span>TAMPER-EVIDENT AUDIT HASH CHAIN (SHA-256)</span>
          <span className="text-allow">verifyAuditChainStreaming() → valid: true</span>
        </div>
        <div className="flex flex-col items-stretch gap-3 md:flex-row md:items-center">
          {CHAIN_BLOCKS.map((blk, i) => (
            <div key={blk.seq} className="flex flex-1 items-center gap-3">
              <div className="flex-1 rounded-lg border border-line bg-bg p-3 font-mono text-[11px]">
                <div className="flex items-center justify-between">
                  <span className="text-allow font-semibold">{blk.seq}</span>
                  <span className="text-ink">{blk.tool}</span>
                </div>
                <div className="mt-1.5 text-muted">prev: {blk.prev}</div>
                <div className="text-ink">hash: {blk.hash}</div>
              </div>
              {i < CHAIN_BLOCKS.length - 1 && (
                <div className="story-link hidden h-0.5 w-8 shrink-0 bg-allow md:block" />
              )}
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
