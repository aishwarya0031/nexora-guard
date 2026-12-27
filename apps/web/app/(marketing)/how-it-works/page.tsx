import Link from 'next/link';
import ScrollStory from '@/components/marketing/ScrollStory';
import AttackSimulator from '@/components/marketing/AttackSimulator';

export default function HowItWorksPage() {
  return (
    <div className="pt-8">
      <div className="mx-auto max-w-6xl px-6">
        <h1 className="text-4xl font-bold text-ink">How NEXORA GUARD works</h1>
        <p className="mt-3 max-w-2xl text-muted">
          One deterministic pipeline for every MCP tool call across REST, remote Streamable HTTP, and stdio proxy transports.
        </p>
      </div>
      <ScrollStory />
      <AttackSimulator />
      <div className="mx-auto max-w-6xl px-6 pb-16">
        <Link href="/register" className="inline-block rounded-md bg-allow px-5 py-2.5 text-sm font-semibold text-[#070B10]">
          Open workspace console →
        </Link>
      </div>
    </div>
  );
}
