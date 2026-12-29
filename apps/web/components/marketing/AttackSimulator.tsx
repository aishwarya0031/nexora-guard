'use client';

import { useState } from 'react';
import { CheckCircle2, Clock, ShieldAlert } from 'lucide-react';
import { Badge, Button } from '@/components/ui/primitives';

const SCENARIOS = [
  {
    id: 'lookup',
    label: 'crm.lookup_customer',
    decision: 'allowed' as const,
    reason: 'Read-only CRM lookup matched an explicit tenant allow rule.',
    audit: 'sample seq=109 · policy=crm-read-allow · redactions=0',
  },
  {
    id: 'email',
    label: 'email.send (hidden instruction)',
    decision: 'pending_approval' as const,
    reason:
      'State-changing tool requires single-use human approval bound to argsHash — even if optional prompt-injection scanning is bypassed.',
    audit: 'sample seq=110 · approval=queued · reviewer=required',
  },
  {
    id: 'delete',
    label: 'db.delete_customer',
    decision: 'denied' as const,
    reason:
      'Global deny floor blocks destructive customer deletion regardless of agent-specific allow rules.',
    audit: 'sample seq=111 · decision=denied · upstream_called=false',
  },
];

export default function AttackSimulator() {
  const [selected, setSelected] = useState(SCENARIOS[0]);

  const tone =
    selected.decision === 'allowed'
      ? 'allow'
      : selected.decision === 'pending_approval'
        ? 'review'
        : 'block';

  const railClass =
    tone === 'allow'
      ? 'border-l-allow'
      : tone === 'review'
        ? 'border-l-review'
        : 'border-l-block';

  const VerdictIcon =
    tone === 'allow' ? CheckCircle2 : tone === 'review' ? Clock : ShieldAlert;

  return (
    <section className="mx-auto max-w-6xl px-4 py-16 sm:px-6 sm:py-24">
      <div className="rounded-panel border border-line bg-panel p-5 sm:p-8">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="max-w-2xl">
            <Badge tone="review">SIMULATION</Badge>
            <h2 className="mt-3 font-display text-2xl font-bold tracking-tight text-ink sm:text-3xl">
              Try the policy checkpoint
            </h2>
            <p className="mt-1.5 text-sm text-muted">
              Illustrative preview of how deterministic permissions, approvals, and audit logging stop risky calls — even when prompt-injection scanning misses an instruction.
            </p>
          </div>
          <span className="font-mono text-xs text-muted">No real tool is executed</span>
        </div>

        <div className="mt-6 flex flex-wrap gap-2" role="group" aria-label="Simulation scenarios">
          {SCENARIOS.map((sc) => {
            const active = selected.id === sc.id;
            return (
              <Button
                key={sc.id}
                type="button"
                size="sm"
                aria-pressed={active}
                variant={active ? 'primary' : 'secondary'}
                className="min-h-[40px]"
                onClick={() => setSelected(sc)}
              >
                {sc.label}
              </Button>
            );
          })}
        </div>

        <div
          key={selected.id}
          aria-live="polite"
          className={`mt-5 grid gap-4 rounded-card border border-line border-l-4 bg-bg p-4 sm:p-5 sm:grid-cols-3 transition-opacity duration-[200ms] ease-checkpoint ${railClass}`}
        >
          <div>
            <div className="font-mono text-[11px] uppercase tracking-[0.1em] text-muted">
              Verdict
            </div>
            <div className="mt-2">
              <Badge tone={tone} className="gap-1.5">
                <VerdictIcon className="h-3.5 w-3.5" aria-hidden="true" />
                {selected.decision}
              </Badge>
            </div>
          </div>
          <div>
            <div className="font-mono text-[11px] uppercase tracking-[0.1em] text-muted">
              Reason
            </div>
            <p className="mt-2 text-xs leading-relaxed text-ink">{selected.reason}</p>
          </div>
          <div>
            <div className="font-mono text-[11px] uppercase tracking-[0.1em] text-muted">
              Receipt (illustrative)
            </div>
            <p className="mt-2 font-mono text-xs text-allow">{selected.audit}</p>
          </div>
        </div>
      </div>
    </section>
  );
}
