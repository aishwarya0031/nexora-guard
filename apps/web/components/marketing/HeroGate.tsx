'use client';

import { useEffect, useRef } from 'react';
import gsap from 'gsap';

const LANES = [
  { y: 68, label: 'crm.lookup_customer', sub: 'read-only', outcome: 'allow' },
  { y: 132, label: 'email.send', sub: 'needs review', outcome: 'review' },
  { y: 196, label: 'db.delete_customer', sub: 'denied by policy', outcome: 'block' },
] as const;

const COLOR = {
  allow: '#2DE2B1',
  review: '#F5B544',
  block: '#FF5C6C',
} as const;

export default function HeroGate() {
  const root = useRef<SVGSVGElement>(null);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

    const ctx = gsap.context(() => {
      const tl = gsap.timeline({ repeat: -1, repeatDelay: 0.9 });
      LANES.forEach((lane, i) => {
        const pkt = `.pkt-${i}`;
        const start = i * 0.85;
        tl.set(pkt, { x: 0, opacity: 1 }, start).to(
          pkt,
          { x: 248, duration: 1.15, ease: 'power1.inOut' },
          start
        );
        if (lane.outcome === 'allow') {
          tl.to(pkt, { x: 545, duration: 0.95, ease: 'power1.in' }, '>')
            .to(pkt, { opacity: 0, duration: 0.25 }, '>');
        } else if (lane.outcome === 'review') {
          tl.to(`.card-${i}`, { opacity: 1, y: 0, duration: 0.28 }, '>')
            .to(pkt, { x: 545, duration: 0.95, delay: 1.15, ease: 'power1.in' }, '>')
            .to(`.card-${i}`, { opacity: 0, duration: 0.28 }, '<')
            .to(pkt, { opacity: 0, duration: 0.25 }, '>');
        } else {
          tl.to(pkt, { x: '+=10', repeat: 3, yoyo: true, duration: 0.05 }, '>')
            .to(`.log-${i}`, { opacity: 1, duration: 0.25 }, '>')
            .to(pkt, { opacity: 0, duration: 0.3 }, '>+0.3')
            .to(`.log-${i}`, { opacity: 0, duration: 0.3 }, '>+0.6');
        }
      });
    }, root);

    return () => ctx.revert();
  }, []);

  return (
    <div className="w-full rounded-xl border border-line bg-panel p-4 sm:p-6">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-muted">
        <span>AGENT TOOL CALLS → NEXORA GUARD GATE → REAL TOOLS</span>
        <span className="flex items-center gap-3">
          <span className="inline-flex items-center gap-1.5 text-allow">
            <span className="h-2 w-2 rounded-full bg-allow" /> Allow
          </span>
          <span className="inline-flex items-center gap-1.5 text-review">
            <span className="h-2 w-2 rounded-full bg-review" /> Approval
          </span>
          <span className="inline-flex items-center gap-1.5 text-block">
            <span className="h-2 w-2 rounded-full bg-block" /> Block
          </span>
        </span>
      </div>
      <svg
        ref={root}
        viewBox="0 0 720 260"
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

        {/* Source and Destination nodes */}
        <rect x="14" y="34" width="96" height="192" rx="10" fill="#070B10" stroke="#2B3A4A" />
        <text x="62" y="128" textAnchor="middle" fill="#8FA3B5" fontSize="11" fontFamily="JetBrains Mono, monospace">
          AI AGENT
        </text>
        <text x="62" y="144" textAnchor="middle" fill="#EAF2F8" fontSize="10" fontFamily="JetBrains Mono, monospace">
          MCP client
        </text>

        <rect x="610" y="34" width="96" height="192" rx="10" fill="#070B10" stroke="#2B3A4A" />
        <text x="658" y="128" textAnchor="middle" fill="#8FA3B5" fontSize="11" fontFamily="JetBrains Mono, monospace">
          TOOLS
        </text>
        <text x="658" y="144" textAnchor="middle" fill="#EAF2F8" fontSize="10" fontFamily="JetBrains Mono, monospace">
          CRM · Mail · DB
        </text>

        {/* Lanes */}
        {LANES.map((lane) => (
          <line
            key={lane.label}
            x1="110"
            y1={lane.y}
            x2="610"
            y2={lane.y}
            stroke="#2B3A4A"
            strokeWidth="1.5"
            strokeDasharray="4 5"
          />
        ))}

        {/* Shield Gate */}
        <g transform="translate(328, 16)">
          <rect x="2" y="0" width="60" height="228" rx="12" fill="#070B10" stroke="#2B3A4A" strokeDasharray="3 3" opacity="0.65" />
          <g transform="translate(0, 82)">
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

        {/* Moving packets */}
        {LANES.map((lane, i) => {
          const c = COLOR[lane.outcome];
          return (
            <g key={lane.label} className={`pkt-${i}`} transform="translate(0, 0)">
              <rect
                x="114"
                y={lane.y - 16}
                width="148"
                height="32"
                rx="6"
                fill="#070B10"
                stroke={c}
                strokeWidth="1.5"
              />
              <circle cx="127" cy={lane.y} r="4" fill={c} />
              <text
                x="137"
                y={lane.y + 3.5}
                fill="#EAF2F8"
                fontSize="10.5"
                fontFamily="JetBrains Mono, monospace"
              >
                {lane.label}
              </text>
            </g>
          );
        })}

        {/* Approval card (lane 1) */}
        <g className="card-1" opacity="0" transform="translate(412, 80)">
          <rect width="168" height="44" rx="8" fill="#0B1118" stroke="#F5B544" strokeWidth="1.5" />
          <text x="12" y="18" fill="#F5B544" fontSize="10" fontFamily="JetBrains Mono, monospace">
            HOLD · HUMAN REVIEW
          </text>
          <text x="12" y="33" fill="#EAF2F8" fontSize="10" fontFamily="Inter, sans-serif">
            Approved once · argsHash bound
          </text>
        </g>

        {/* Blocked log badge (lane 2) */}
        <g className="log-2" opacity="0" transform="translate(412, 174)">
          <rect width="168" height="44" rx="8" fill="#0B1118" stroke="#FF5C6C" strokeWidth="1.5" />
          <text x="12" y="18" fill="#FF5C6C" fontSize="10" fontFamily="JetBrains Mono, monospace">
            BLOCKED · AUDITED
          </text>
          <text x="12" y="33" fill="#8FA3B5" fontSize="10" fontFamily="JetBrains Mono, monospace">
            sha256: 52dcad3b...
          </text>
        </g>
      </svg>
    </div>
  );
}
