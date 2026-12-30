'use client';

import { useEffect, useRef, useState } from 'react';
import gsap from 'gsap';
import { ArrowDown, Pause, Play, ShieldAlert, CheckCircle2, Clock } from 'lucide-react';

const LANES = [
  {
    y: 68,
    label: 'crm.lookup_customer',
    sub: 'read-only · explicit allow',
    verdict: 'Allowed',
    detail: 'Executed & audited',
    outcome: 'allow',
  },
  {
    y: 136,
    label: 'email.send',
    sub: 'state-changing · argsHash bound',
    verdict: 'Approval',
    detail: 'Paused for human review',
    outcome: 'review',
  },
  {
    y: 204,
    label: 'db.delete_customer',
    sub: 'global deny floor',
    verdict: 'Blocked',
    detail: 'Denied before upstream',
    outcome: 'block',
  },
] as const;

const COLOR = {
  allow: '#2DE2B1',
  review: '#F5B544',
  block: '#FF5C6C',
} as const;

export default function HeroGate() {
  const containerRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const tlRef = useRef<gsap.core.Timeline | null>(null);
  const [paused, setPaused] = useState(false);
  const [reducedMotion, setReducedMotion] = useState(false);
  const [inView, setInView] = useState(true);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const sync = () => setReducedMotion(mq.matches);
    sync();
    mq.addEventListener('change', sync);
    return () => mq.removeEventListener('change', sync);
  }, []);

  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof IntersectionObserver === 'undefined') return;
    const observer = new IntersectionObserver(
      (entries) => {
        setInView(entries.some((entry) => entry.isIntersecting));
      },
      { threshold: 0.1 }
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (typeof window === 'undefined' || !svgRef.current) return;

    if (reducedMotion) {
      tlRef.current = null;
      return;
    }

    const ctx = gsap.context(() => {
      const tl = gsap.timeline({ repeat: -1, repeatDelay: 1.0 });
      LANES.forEach((lane, i) => {
        const pkt = `.pkt-${i}`;
        const badge = `.badge-${i}`;
        const start = i * 1.1;

        tl.set(pkt, { x: 0, opacity: 1 }, start)
          .set(badge, { opacity: 0 }, start)
          .to(pkt, { x: 70, duration: 1.0, ease: 'power1.inOut' }, start);

        if (lane.outcome === 'allow') {
          tl.to(badge, { opacity: 1, duration: 0.25 }, '>')
            .to(pkt, { x: 138, opacity: 0, duration: 0.45, ease: 'power1.in' }, '>-0.05')
            .to(badge, { opacity: 0.35, duration: 0.4 }, '>+0.8');
        } else if (lane.outcome === 'review') {
          tl.to(badge, { opacity: 1, duration: 0.25 }, '>')
            .to(pkt, { x: 138, opacity: 0, duration: 0.45, delay: 1.1, ease: 'power1.in' }, '>')
            .to(badge, { opacity: 0.35, duration: 0.4 }, '>+0.6');
        } else {
          tl.to(pkt, { x: '+=6', repeat: 3, yoyo: true, duration: 0.05 }, '>')
            .to(badge, { opacity: 1, duration: 0.25 }, '>')
            .to(pkt, { opacity: 0, duration: 0.3 }, '>+0.4')
            .to(badge, { opacity: 0.35, duration: 0.4 }, '>+0.6');
        }
      });
      tlRef.current = tl;
    }, svgRef);

    return () => {
      tlRef.current = null;
      ctx.revert();
    };
  }, [reducedMotion]);

  useEffect(() => {
    const tl = tlRef.current;
    if (!tl) return;
    if (paused || !inView) {
      tl.pause();
    } else {
      tl.play();
    }
  }, [paused, inView]);

  return (
    <div
      ref={containerRef}
      className="w-full rounded-panel border border-line bg-panel p-4 sm:p-6"
    >
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px] font-mono text-muted">
          <span className="uppercase tracking-[0.1em]">Tool Call Gate · Illustration</span>
          <span className="inline-flex items-center gap-3">
            <span className="inline-flex items-center gap-1.5 text-allow">
              <span className="h-2 w-2 rounded-full bg-allow" aria-hidden="true" /> Allow
            </span>
            <span className="inline-flex items-center gap-1.5 text-review">
              <span className="h-2 w-2 rounded-full bg-review" aria-hidden="true" /> Approval
            </span>
            <span className="inline-flex items-center gap-1.5 text-block">
              <span className="h-2 w-2 rounded-full bg-block" aria-hidden="true" /> Block
            </span>
          </span>
        </div>

        {!reducedMotion && (
          <button
            type="button"
            aria-pressed={paused}
            aria-label={paused ? 'Play gate animation' : 'Pause gate animation'}
            onClick={() => setPaused((v) => !v)}
            className="hidden md:inline-flex min-h-[32px] items-center gap-1.5 rounded-control border border-line-control bg-raised px-2.5 py-1 font-mono text-[11px] text-ink transition-colors hover:bg-bg"
          >
            {paused ? (
              <>
                <Play className="h-3 w-3" aria-hidden="true" /> Play
              </>
            ) : (
              <>
                <Pause className="h-3 w-3" aria-hidden="true" /> Pause
              </>
            )}
          </button>
        )}
      </div>

      {/* Desktop horizontal checkpoint diagram */}
      <div className="hidden md:block">
        <svg
          ref={svgRef}
          viewBox="0 0 760 272"
          className="h-auto w-full"
          role="img"
          aria-label="Tool calls pass through the Nexora Guard gate: crm.lookup_customer allowed, email.send held for human approval, db.delete_customer blocked and logged"
        >
          <defs>
            <linearGradient id="hg-shield" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" stopColor="#16202B" />
              <stop offset="1" stopColor="#0B1118" />
            </linearGradient>
          </defs>
          {/* Left node: Agent */}
          <rect x="12" y="28" width="96" height="216" rx="10" fill="#070B10" stroke="#2B3A4A" />
          <text x="60" y="130" textAnchor="middle" fill="#8FA3B5" fontSize="11" fontFamily="JetBrains Mono, monospace">
            AI AGENT
          </text>
          <text x="60" y="148" textAnchor="middle" fill="#EAF2F8" fontSize="10" fontFamily="JetBrains Mono, monospace">
            MCP client
          </text>

          {/* Right node: Real Tools */}
          <rect x="652" y="28" width="96" height="216" rx="10" fill="#070B10" stroke="#2B3A4A" />
          <text x="700" y="130" textAnchor="middle" fill="#8FA3B5" fontSize="11" fontFamily="JetBrains Mono, monospace">
            TOOLS
          </text>
          <text x="700" y="148" textAnchor="middle" fill="#EAF2F8" fontSize="10" fontFamily="JetBrains Mono, monospace">
            CRM · Mail · DB
          </text>

          {/* Lanes */}
          {LANES.map((lane) => (
            <line
              key={lane.label}
              x1="108"
              y1={lane.y}
              x2="652"
              y2={lane.y}
              stroke="#2B3A4A"
              strokeWidth="1.5"
              strokeDasharray="4 5"
            />
          ))}

          {/* Gate column with original Nexora Guard shield mark */}
          <g transform="translate(348, 16)">
            <rect
              x="0"
              y="0"
              width="64"
              height="240"
              rx="14"
              fill="#070B10"
              stroke="#2B3A4A"
              strokeDasharray="3 4"
            />
            <g transform="translate(0, 88)">
              <path
                d="M32 3.5 57 12.5v18.2c0 14.6-10.3 25-25 30.8C17.3 55.7 7 45.3 7 30.7V12.5z"
                fill="url(#hg-shield)"
                stroke="#2DE2B1"
                strokeWidth="1.6"
              />
              <g fill="none" stroke="#EAF2F8" strokeWidth="4.2">
                <path d="M21.5 44.5V20.5M42.5 44.5V20.5" />
                <path d="M21.5 20.5 28.8 29.2M35.2 36.8 42.5 44.5" />
              </g>
              <circle cx="32" cy="33" r="3" fill="#2DE2B1" />
            </g>
          </g>

          {/* Static or animated tool-call packets */}
          {LANES.map((lane, i) => {
            const c = COLOR[lane.outcome];
            return (
              <g key={lane.label} className={`pkt-${i}`} transform={reducedMotion ? 'translate(70, 0)' : 'translate(0, 0)'}>
                <rect
                  x="114"
                  y={lane.y - 16}
                  width="156"
                  height="32"
                  rx="6"
                  fill="#070B10"
                  stroke={c}
                  strokeWidth="1.5"
                />
                <circle cx="128" cy={lane.y} r="3.8" fill={c} />
                <text
                  x="139"
                  y={lane.y + 3.5}
                  fill="#EAF2F8"
                  fontSize="10.2"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {lane.label}
                </text>
              </g>
            );
          })}

          {/* Verdict receipt cards (right of gate) */}
          {LANES.map((lane, i) => {
            const c = COLOR[lane.outcome];
            return (
              <g key={`${lane.label}-badge`} className={`badge-${i}`} opacity={reducedMotion ? 1 : 0} transform={`translate(432, ${lane.y - 22})`}>
                <rect width="196" height="44" rx="8" fill="#131C26" stroke={c} strokeWidth="1.4" />
                <text x="12" y="18" fill={c} fontSize="10" fontFamily="JetBrains Mono, monospace" fontWeight="600">
                  {lane.verdict.toUpperCase()} · {lane.outcome === 'allow' ? 'AUDITED' : lane.outcome === 'review' ? 'HOLD' : 'DENIED'}
                </text>
                <text x="12" y="33" fill="#EAF2F8" fontSize="10" fontFamily="Inter, sans-serif">
                  {lane.detail}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Dedicated vertical mobile flow (<md): crisp text, zero shrunken SVG */}
      <div className="md:hidden space-y-3">
        <div className="rounded-card border border-line bg-bg px-4 py-3 text-center">
          <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted">Source</div>
          <div className="mt-0.5 text-sm font-semibold text-ink">AI Agent (MCP client)</div>
        </div>

        <div className="flex justify-center text-muted" aria-hidden="true">
          <ArrowDown className="h-4 w-4" />
        </div>

        <div className="flex items-center justify-center gap-3 rounded-card border border-line-control bg-raised px-4 py-3">
          <svg width="28" height="28" viewBox="0 0 64 64" aria-hidden="true" className="shrink-0">
            <path
              d="M32 3.5 57 12.5v18.2c0 14.6-10.3 25-25 30.8C17.3 55.7 7 45.3 7 30.7V12.5z"
              fill="#0B1118"
              stroke="#2DE2B1"
              strokeWidth="2"
            />
            <g fill="none" stroke="#EAF2F8" strokeWidth="4.6">
              <path d="M21.5 44.5V20.5M42.5 44.5V20.5" />
              <path d="M21.5 20.5 28.8 29.2M35.2 36.8 42.5 44.5" />
            </g>
            <circle cx="32" cy="33" r="3" fill="#2DE2B1" />
          </svg>
          <div>
            <div className="font-display text-sm font-semibold text-ink">NEXORA GUARD Gate</div>
            <div className="font-mono text-[11px] text-muted">Policy · Approval · Guardrails · Audit</div>
          </div>
        </div>

        <div className="flex justify-center text-muted" aria-hidden="true">
          <ArrowDown className="h-4 w-4" />
        </div>

        <ul className="space-y-2.5">
          {LANES.map((lane) => {
            const Icon =
              lane.outcome === 'allow'
                ? CheckCircle2
                : lane.outcome === 'review'
                  ? Clock
                  : ShieldAlert;
            const toneClass =
              lane.outcome === 'allow'
                ? 'border-allow/40 bg-allow/10 text-allow'
                : lane.outcome === 'review'
                  ? 'border-review/40 bg-review/10 text-review'
                  : 'border-block/40 bg-block/10 text-block';
            return (
              <li key={lane.label} className="rounded-card border border-line bg-bg p-3.5">
                <div className="flex items-start justify-between gap-2">
                  <span className="font-mono text-xs font-medium text-ink break-all">
                    {lane.label}
                  </span>
                  <span
                    className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-medium ${toneClass}`}
                  >
                    <Icon className="h-3 w-3" aria-hidden="true" />
                    {lane.verdict}
                  </span>
                </div>
                <p className="mt-1.5 text-xs text-muted">{lane.detail}</p>
                <p className="mt-0.5 font-mono text-[10px] text-muted/80">{lane.sub}</p>
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}
