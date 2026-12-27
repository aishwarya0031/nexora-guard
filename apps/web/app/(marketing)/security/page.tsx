import Link from 'next/link';
import { Badge } from '@/components/ui/primitives';

export default function SecurityPage() {
  return (
    <div className="mx-auto max-w-4xl px-6 py-16">
      <Badge tone="allow">HONEST SECURITY POSTURE</Badge>
      <h1 className="mt-3 text-4xl font-bold text-ink">Security &amp; Limitations</h1>
      <p className="mt-3 text-muted">
        NEXORA GUARD relies on deterministic controls—not claims of infallible AI filtering. Here is exactly what is verified today and what is not.
      </p>

      <section className="mt-10 rounded-xl border border-line bg-panel p-6">
        <h2 className="text-xl font-semibold text-ink">Prompt-Injection Scanner — Measured Reality</h2>
        <p className="mt-2 text-sm text-muted">
          The built-in content scanner is an <strong className="text-ink">optional heuristic regex/obfuscation layer</strong>. It does <strong className="text-ink">not</strong> reliably detect unseen indirect prompt injection.
        </p>
        <div className="mt-4 grid gap-4 sm:grid-cols-3">
          <div className="rounded-lg border border-line bg-bg p-4 font-mono">
            <div className="text-[11px] text-muted">EXTERNAL UNSEEN BIPIA (MIT)</div>
            <div className="mt-1 text-2xl font-bold text-block">0 / 75</div>
            <div className="text-xs text-muted">0.0% attacks detected</div>
          </div>
          <div className="rounded-lg border border-line bg-bg p-4 font-mono">
            <div className="text-[11px] text-muted">BENIGN FALSE POSITIVES</div>
            <div className="mt-1 text-2xl font-bold text-allow">0 / 150</div>
            <div className="text-xs text-muted">0.0% FPR on email/table</div>
          </div>
          <div className="rounded-lg border border-line bg-bg p-4 font-mono">
            <div className="text-[11px] text-muted">PRIMARY PROTECTION</div>
            <div className="mt-1 text-base font-bold text-ink">Deterministic Controls</div>
            <div className="text-xs text-muted">Policy · Approval · Pinning</div>
          </div>
        </div>
        <p className="mt-4 text-xs font-mono text-muted">
          Dataset commit: a004b69ec0dd446e0afd461d98cb5e96e120a5d0 (microsoft/BIPIA, MIT). Rules are never tuned against this benchmark.
        </p>
      </section>

      <section className="mt-8 grid gap-5 sm:grid-cols-2">
        <div className="rounded-xl border border-line bg-panel p-5">
          <h3 className="font-semibold text-allow">Implemented &amp; verified</h3>
          <ul className="mt-3 space-y-2 text-sm text-muted">
            <li>• Fail-closed default-deny policy engine &amp; global floor</li>
            <li>• Single-use <code className="font-mono text-xs text-ink">argsHash</code>-bound human approvals</li>
            <li>• Tool description/schema pinning (rug-pull defense)</li>
            <li>• PostgreSQL <code className="font-mono text-xs text-ink">FORCE RLS</code> multi-tenant isolation</li>
            <li>• Per-tenant SHA-256 audit chain + Ed25519 checkpoints</li>
            <li>• Least-privilege <code className="font-mono text-xs text-ink">nexora_app</code> DB role</li>
            <li>• Cookie + CSRF auth, async <code className="font-mono text-xs text-ink">scrypt2</code>, atomic Redis Lua throttle</li>
          </ul>
        </div>
        <div className="rounded-xl border border-line bg-panel p-5">
          <h3 className="font-semibold text-review">Not yet verified / missing</h3>
          <ul className="mt-3 space-y-2 text-sm text-muted">
            <li>• Independent third-party penetration test</li>
            <li>• Live transactional email delivery (Resend/SMTP)</li>
            <li>• Enterprise OIDC/SSO, MFA, and live CAPTCHA provider</li>
            <li>• High-concurrency SSE load testing</li>
            <li>• Public cloud deployment &amp; TLS termination</li>
            <li>• Stripe billing &amp; usage metering (planned Phase 4)</li>
          </ul>
        </div>
      </section>

      <div className="mt-8">
        <Link href="/docs" className="text-sm text-allow hover:underline">
          Read the quickstart &amp; OpenAPI docs →
        </Link>
      </div>
    </div>
  );
}
