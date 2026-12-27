import Link from 'next/link';

export default function ContactPage() {
  return (
    <div className="mx-auto max-w-2xl px-6 py-16">
      <h1 className="text-4xl font-bold text-ink">Contact</h1>
      <p className="mt-3 text-sm text-muted">
        NEXORA GUARD is currently in self-hosted evaluation. Reach out via GitHub or email — no fake waitlist forms.
      </p>
      <div className="mt-8 space-y-4 rounded-xl border border-line bg-panel p-6">
        <div>
          <div className="font-mono text-xs text-muted">EMAIL</div>
          <a
            href="mailto:security@nexora-guard.example?subject=NEXORA%20GUARD%20Inquiry"
            className="mt-1 inline-block text-sm text-allow hover:underline"
          >
            security@nexora-guard.example
          </a>
        </div>
        <div>
          <div className="font-mono text-xs text-muted">SOURCE &amp; ISSUES</div>
          <a
            href="https://github.com/aishwarya0031/nexora-guard"
            target="_blank"
            rel="noreferrer"
            className="mt-1 inline-block text-sm text-allow hover:underline"
          >
            github.com/aishwarya0031/nexora-guard
          </a>
        </div>
        <div className="pt-2">
          <Link href="/register" className="text-sm text-ink underline hover:text-allow">
            Or start evaluating locally right now →
          </Link>
        </div>
      </div>
    </div>
  );
}
