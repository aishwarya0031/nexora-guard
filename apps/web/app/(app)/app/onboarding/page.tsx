'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery } from '@tanstack/react-query';
import { CheckCircle2, Copy, Play } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import type { AgentView, PolicySimulationResult, PolicyTemplate } from '@/lib/types';
import { cn, decisionTone } from '@/lib/utils';
import { Badge, Button, Card, Input } from '@/components/ui/primitives';
import { useToast } from '@/components/Providers';
import { useAppSession } from '@/components/app/AppContext';

export default function OnboardingPage() {
  const { pushToast } = useToast();
  const { liveEvents } = useAppSession();
  const [step, setStep] = useState(1);

  const [agentId, setAgentId] = useState('quickstart-agent');
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [serverId, setServerId] = useState('notes');
  const [serverUrl, setServerUrl] = useState('');
  const [simResult, setSimResult] = useState<PolicySimulationResult | null>(null);
  const [gatewayOrigin, setGatewayOrigin] = useState('<GATEWAY_URL>');

  useEffect(() => {
    if (typeof window !== 'undefined') {
      setGatewayOrigin(`${window.location.origin}/gw`);
    }
    return () => {
      setCreatedToken(null);
    };
  }, []);

  const { data: templatesData } = useQuery({
    queryKey: ['policy-templates'],
    queryFn: () => api<{ templates: PolicyTemplate[] }>('/v1/policies/templates'),
  });

  const createAgent = useMutation({
    mutationFn: () =>
      api<{ agent: AgentView; token: string }>('/api/agents', {
        method: 'POST',
        body: JSON.stringify({ agentId: agentId.trim(), displayName: agentId.trim() }),
      }),
    onSuccess: (res) => {
      setCreatedToken(res.token);
      setStep(2);
      pushToast('Agent created — save your token!', 'allow');
    },
    onError: (err) => pushToast(err instanceof ApiError ? err.message : 'Failed', 'block'),
  });

  const connectUpstream = useMutation({
    mutationFn: () =>
      api('/api/upstreams', {
        method: 'POST',
        body: JSON.stringify({
          id: serverId.trim(),
          transport: 'streamable_http',
          url: serverUrl.trim(),
        }),
      }),
    onSuccess: () => {
      setStep(3);
      pushToast('Upstream registered', 'allow');
    },
    onError: (err) => pushToast(err instanceof ApiError ? err.message : 'Failed', 'block'),
  });

  const applyTemplate = useMutation({
    mutationFn: async (tpl: PolicyTemplate) => {
      let applied = 0;
      let skippedFloor = 0;
      for (const r of tpl.rules) {
        try {
          await api('/api/policies/rules', {
            method: 'POST',
            body: JSON.stringify({
              agentId: agentId.trim(),
              server: r.server,
              tool: r.tool,
              action: r.action,
              riskLevel: r.riskLevel,
              reason: r.reason || tpl.name,
            }),
          });
          applied += 1;
        } catch (err) {
          if (err instanceof ApiError && err.status === 409) {
            skippedFloor += 1;
          } else {
            throw err;
          }
        }
      }
      return { applied, skippedFloor };
    },
    onSuccess: ({ applied, skippedFloor }) => {
      setStep(4);
      pushToast(
        skippedFloor > 0
          ? `Applied ${applied} rule(s); ${skippedFloor} kept stricter global floor`
          : `Applied all ${applied} template rule(s)`,
        'allow'
      );
    },
    onError: (err) => pushToast(err instanceof ApiError ? err.message : 'Failed', 'block'),
  });

  const testSim = useMutation({
    mutationFn: () =>
      api<PolicySimulationResult>('/v1/policies/simulate', {
        method: 'POST',
        body: JSON.stringify({
          agentId: agentId.trim(),
          serverId: serverId.trim() || 'notes',
          toolName: 'search',
          args: { query: 'hello nexora' },
        }),
      }),
    onSuccess: (res) => setSimResult(res),
  });

  const curlSnippet = `curl -sS -X POST ${gatewayOrigin}/mcp/call \\
  -H "Authorization: Bearer ${createdToken ?? '$AGENT_TOKEN'}" \\
  -H "Content-Type: application/json" \\
  -d '{"sessionId":"onboarding-1","serverId":"${serverId || 'notes'}","toolName":"search","args":{"query":"hello"}}'`;

  const steps = [
    { n: 1, title: 'Create agent' },
    { n: 2, title: 'Connect MCP' },
    { n: 3, title: 'Pick policy' },
    { n: 4, title: 'Test call' },
  ];

  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Quickstart wizard</h1>
        <p className="mt-1 text-sm text-muted">
          Four steps to gate your first MCP agent with real gateway policies.
        </p>
      </div>

      <div className="flex flex-wrap gap-2">
        {steps.map((s) => (
          <button
            key={s.n}
            type="button"
            onClick={() => setStep(s.n)}
            className={cn(
              'flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium',
              step === s.n
                ? 'border-allow bg-allow/15 text-allow'
                : step > s.n
                  ? 'border-allow/40 bg-panel text-allow/80'
                  : 'border-line bg-panel text-muted'
            )}
          >
            {step > s.n ? <CheckCircle2 className="h-3.5 w-3.5" /> : <span className="font-mono">{s.n}</span>}
            {s.title}
          </button>
        ))}
      </div>

      {createdToken && (
        <div
          role="region"
          aria-label="One-time agent API key"
          className="rounded-md border border-review/40 bg-review/10 p-4 text-xs space-y-2"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-semibold text-review">
              One-time agent API key — save this now (shown only once, cleared when you leave this page)
            </div>
            <button
              type="button"
              onClick={() =>
                navigator.clipboard
                  .writeText(createdToken)
                  .then(() => pushToast('Copied agent token', 'allow'))
                  .catch(() => pushToast('Copy failed — select and copy manually', 'block'))
              }
              className="inline-flex items-center gap-1.5 rounded border border-review/40 bg-panel px-2.5 py-1 text-xs font-medium text-ink hover:bg-raised"
              aria-label="Copy agent token"
            >
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              Copy
            </button>
          </div>
          <code className="block font-mono break-all text-ink select-all">{createdToken}</code>
        </div>
      )}

      {step === 1 && (
        <Card className="space-y-4">
          <h2 className="text-sm font-semibold">Step 1: Register an agent identity</h2>
          <p className="text-xs text-muted">Agents authenticate with their own hashed API key — never a human cookie.</p>
          <div className="flex gap-3">
            <Input id="onboard-agent-id" aria-label="Agent ID" value={agentId} onChange={(e) => setAgentId(e.target.value)} className="font-mono text-xs" />
            <Button onClick={() => createAgent.mutate()} disabled={createAgent.isPending}>
              Create agent
            </Button>
          </div>
        </Card>
      )}

      {step === 2 && (
        <Card className="space-y-4">
          <h2 className="text-sm font-semibold">Step 2: Connect an MCP server (or skip to use existing stdio server)</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Input placeholder="server-id (e.g. notes)" value={serverId} onChange={(e) => setServerId(e.target.value)} className="font-mono text-xs" />
            <Input type="url" placeholder="https://mcp.example.com/mcp" value={serverUrl} onChange={(e) => setServerUrl(e.target.value)} className="font-mono text-xs" />
          </div>
          <div className="flex gap-2">
            <Button disabled={!serverUrl.trim() || connectUpstream.isPending} onClick={() => connectUpstream.mutate()}>
              Register upstream
            </Button>
            <Button variant="secondary" onClick={() => setStep(3)}>
              Skip (use existing)
            </Button>
          </div>
        </Card>
      )}

      {step === 3 && (
        <Card className="space-y-4">
          <h2 className="text-sm font-semibold">Step 3: Pick a starter policy template</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {(templatesData?.templates ?? []).map((tpl) => (
              <div key={tpl.id} className="rounded-md border border-line bg-bg p-3 space-y-2">
                <div className="text-sm font-medium text-ink">{tpl.name}</div>
                <p className="text-xs text-muted">{tpl.description}</p>
                <Button size="sm" variant="secondary" onClick={() => applyTemplate.mutate(tpl)}>
                  Apply template
                </Button>
              </div>
            ))}
          </div>
          <Button variant="ghost" size="sm" onClick={() => setStep(4)}>
            Skip policy step
          </Button>
        </Card>
      )}

      {step === 4 && (
        <Card className="space-y-4">
          <h2 className="text-sm font-semibold">Step 4: Send a test call & watch the live feed</h2>
          <div className="relative">
            <pre className="rounded-md border border-line bg-bg p-3 font-mono text-xs text-ink overflow-x-auto">
              {curlSnippet}
            </pre>
            <button
              type="button"
              onClick={() => navigator.clipboard.writeText(curlSnippet).then(() => pushToast('Copied curl command', 'allow'))}
              className="absolute top-2 right-2 rounded border border-line bg-panel p-1.5 text-muted hover:text-ink"
              aria-label="Copy curl command"
            >
              <Copy className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Button onClick={() => testSim.mutate()}>
              <Play className="h-3.5 w-3.5" /> Run dry-run simulation
            </Button>
            {simResult && (
              <Badge tone={decisionTone(simResult.predictedDecision)}>
                {simResult.predictedDecision}
              </Badge>
            )}
            <Link href="/app" className="text-xs text-allow hover:underline">
              Open Overview dashboard
            </Link>
          </div>
          {liveEvents.length > 0 && (
            <div className="border-t border-line pt-3 space-y-1.5">
              <div className="text-xs font-semibold text-allow">Live event received!</div>
              <pre className="rounded bg-bg border border-line p-2 font-mono text-[11px] overflow-x-auto">
                {JSON.stringify(liveEvents[0], null, 2)}
              </pre>
            </div>
          )}
        </Card>
      )}
    </div>
  );
}
