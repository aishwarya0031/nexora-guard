'use client';

import { useState } from 'react';
import { Badge, Button } from '@/components/ui/primitives';

const SCENARIOS = [
  {
    id: 'lookup',
    label: 'crm.lookup_customer',
    decision: 'allowed' as const,
    reason: 'Read-only CRM lookup matched explicit allow rule.',
    audit: 'seq=109 · policy=crm-read-allow · redactions=0',
  },
  {
    id: 'email',
    label: 'email.send (hidden instruction)',
    decision: 'pending_approval' as const,
    reason: 'State-changing tool requires single-use human approval bound to argsHash. (Scanner simulation: optional heuristic layer.)',
    audit: 'seq=110 · approval=queued · reviewer=required',
  },
  {
    id: 'delete',
    label: 'db.delete_customer',
    decision: 'denied' as const,
    reason: 'Global deny floor blocks destructive customer deletion regardless of agent-specific rules.',
    audit: 'seq=111 · decision=denied · upstream_called=false',
  },
];

export default function AttackSimulator() {
  const [selected, setSelected] = useState(SCENARIOS[0]);

  return (
    <section className="mx-auto max-w-6xl px-6 py-16">
      <div className="rounded-xl border border-line bg-panel p-6 sm:p-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <Badge tone="review">SIMULATION</Badge>
            <h2 className="mt-2 text-2xl font-bold text-ink">Policy &amp; Approval Simulator</h2>
            <p className="mt-1 text-sm text-muted">
              Deterministic preview showing how permissions, approvals, and auditing stop risky calls — even when prompt-injection scanning is bypassed.
            </p>
          </div>
          <span className="font-mono text-xs text-muted">No real tool is executed</span>
        </div>

        <div className="mt-6 flex flex-wrap gap-2">
          {SCENARIOS.map((sc) => (
            <Button
              key={sc.id}
              type="button"
              size="sm"
              variant={selected.id === sc.id ? 'primary' : 'secondary'}
              onClick={() => setSelected(sc)}
            >
              {sc.label}
            </Button>
          ))}
        </div>

        <div className="mt-5 grid gap-4 rounded-lg border border-line bg-bg p-4 font-mono text-xs sm:grid-cols-3">
          <div>
            <div className="text-muted">DECISION</div>
            <div className="mt-1.5">
              <Badge
                tone={
                  selected.decision === 'allowed'
                    ? 'allow'
                    : selected.decision === 'pending_approval'
                      ? 'review'
                      : 'block'
                }
              >
                {selected.decision}
              </Badge>
            </div>
          </div>
          <div>
            <div className="text-muted">REASON</div>
            <p className="mt-1.5 font-body text-xs text-ink">{selected.reason}</p>
          </div>
          <div>
            <div className="text-muted">AUDIT ENTRY</div>
            <p className="mt-1.5 text-allow">{selected.audit}</p>
          </div>
        </div>
      </div>
    </section>
  );
}
