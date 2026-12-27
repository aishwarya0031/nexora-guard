import Link from 'next/link';

const TIERS = [
  {
    name: 'Free',
    desc: 'Self-host the full gateway and dashboard for evaluation and small teams.',
    items: ['All deterministic controls', 'PostgreSQL RLS & audit chain', 'Stdio & Streamable HTTP MCP', 'JS & Python SDKs'],
    cta: 'Get started',
    href: '/register',
    highlight: false,
  },
  {
    name: 'Team',
    desc: 'Placeholder tier — pricing will be published when managed hosting launches.',
    items: ['Everything in Free', 'Managed PostgreSQL & Redis', 'Multi-workspace team roles', 'Approval webhook workers'],
    cta: 'Contact us',
    href: '/contact',
    highlight: true,
  },
  {
    name: 'Enterprise',
    desc: 'Contact us for custom deployment, SSO, and dedicated support requirements.',
    items: ['Everything in Team', 'Dedicated deployment guidance', 'Signed checkpoint archival', 'Custom SLAs'],
    cta: 'Contact us',
    href: '/contact',
    highlight: false,
  },
];

export default function PricingPage() {
  return (
    <div className="mx-auto max-w-6xl px-6 py-16">
      <h1 className="text-4xl font-bold text-ink">Pricing</h1>
      <p className="mt-3 max-w-2xl text-sm text-muted">
        Placeholder tiers only — NEXORA GUARD is currently open for local/self-hosted evaluation. No paid billing is active yet.
      </p>
      <div className="mt-10 grid gap-5 md:grid-cols-3">
        {TIERS.map((tier) => (
          <div
            key={tier.name}
            className={`flex flex-col rounded-xl border p-6 ${
              tier.highlight ? 'border-allow/60 bg-panel' : 'border-line bg-panel/70'
            }`}
          >
            <h2 className="text-xl font-bold text-ink">{tier.name}</h2>
            <p className="mt-2 text-sm text-muted">{tier.desc}</p>
            <ul className="mt-6 flex-1 space-y-2 text-sm text-ink">
              {tier.items.map((item) => (
                <li key={item} className="flex items-center gap-2">
                  <span className="h-1.5 w-1.5 rounded-full bg-allow" />
                  {item}
                </li>
              ))}
            </ul>
            <Link
              href={tier.href}
              className={`mt-6 rounded-md px-4 py-2 text-center text-sm font-semibold ${
                tier.highlight
                  ? 'bg-allow text-[#070B10]'
                  : 'border border-line bg-bg text-ink hover:border-muted/80'
              }`}
            >
              {tier.cta}
            </Link>
          </div>
        ))}
      </div>
    </div>
  );
}
