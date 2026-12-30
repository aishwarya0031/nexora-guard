'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery } from '@tanstack/react-query';
import { ArrowLeft, ArrowRight, CheckCircle2, Copy, Play } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import type { AgentView, PolicySimulationResult, PolicyTemplate } from '@/lib/types';
import { cn, decisionTone } from '@/lib/utils';
import { Badge, Button, Card, Input } from '@/components/ui/primitives';
import { PageHeader } from '@/components/ui/PageHeader';
import { useToast } from '@/components/Providers';
import { useAppSession } from '@/components/app/AppContext';
import { QueryError } from '@/components/app/QueryError';

export default function OnboardingPage() {
  const { pushToast } = useToast();
  const { liveEvents } = useAppSession();
  const [step, setStep] = useState(1);
  const [maxReachedStep, setMaxReachedStep] = useState(1);

  const [agentId, setAgentId] = useState('quickstart-agent');
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [serverId, setServerId] = useState('notes');
  const [serverUrl, setServerUrl] = useState('');
  const [simResult, setSimResult] = useState<PolicySimulationResult | null>(null);
  const [gatewayOrigin, setGatewayOrigin] = useState('<GATEWAY_URL>');

  // Never persist one-time agent API keys in storage or URL; clear on unmount.
  useEffect(() => {
    if (typeof window !== 'undefined') {
      setGatewayOrigin(`${window.location.origin}/gw`);
    }
    return () => {
      setCreatedToken(null);
    };
  }, []);

  function goToStep(next: number) {
    setStep(next);
    setMaxReachedStep((prev) => Math.max(prev, next));
  }

  const {
    data: templatesData,
    isError: templatesIsError,
    error: templatesError,
    refetch: refetchTemplates,
    isFetching: templatesFetching,
  } = useQuery({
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
      goToStep(2);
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
      goToStep(3);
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
      goToStep(4);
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
    onError: (err) =>
      pushToast(err instanceof ApiError ? err.message : 'Simulation failed', 'block'),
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
      <PageHeader
        title="Quickstart wizard"
        description="Four steps to gate your first MCP agent with real gateway policies."
      />

      <nav aria-label="Setup steps">
        <ol className="flex flex-wrap gap-2">
          {steps.map((s) => {
            const isCurrent = step === s.n;
            const isCompleted = maxReachedStep > s.n && step !== s.n;
            const isUnlocked = s.n <= maxReachedStep;
            return (
              <li key={s.n}>
                <button
                  type="button"
                  disabled={!isUnlocked}
                  aria-current={isCurrent ? 'step' : undefined}
                  onClick={() => {
                    if (isUnlocked) setStep(s.n);
                  }}
                  className={cn(
                    'flex min-h-[40px] items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium transition-colors',
                    isCurrent
                      ? 'border-allow bg-allow/15 text-allow'
                      : isCompleted
                        ? 'border-allow/40 bg-panel text-allow/90 hover:bg-raised'
                        : 'border-line bg-panel text-muted opacity-60 cursor-not-allowed'
                  )}
                >
                  {isCompleted ? (
                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <span className="font-mono">{s.n}</span>
                  )}
                  {s.title}
                </button>
              </li>
            );
          })}
        </ol>
      </nav>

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
              className="inline-flex min-h-[36px] items-center gap-1.5 rounded-control border border-review/40 bg-panel px-2.5 py-1 text-xs font-medium text-ink hover:bg-raised"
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
          <div>
            <h2 className="text-sm font-semibold text-ink">Step 1: Register an agent identity</h2>
            <p className="mt-1 text-xs text-muted">
              Agents authenticate with their own hashed API key — never a human cookie.
            </p>
          </div>
          <div className="flex flex-col sm:flex-row gap-3">
            <div className="flex-1">
              <label htmlFor="onboard-agent-id" className="block text-xs text-muted mb-1">
                Agent ID
              </label>
              <Input
                id="onboard-agent-id"
                aria-label="Agent ID"
                value={agentId}
                onChange={(e) => setAgentId(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
            <div className="flex items-end">
              <Button
                onClick={() => createAgent.mutate()}
                disabled={!agentId.trim()}
                loading={createAgent.isPending}
                className="w-full sm:w-auto min-h-[40px]"
              >
                Create agent
              </Button>
            </div>
          </div>
        </Card>
      )}

      {step === 2 && (
        <Card className="space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-ink">
              Step 2: Connect an MCP server (or skip to use an existing stdio server)
            </h2>
            <p className="mt-1 text-xs text-muted">
              Register a streamable HTTP MCP upstream so requests flow through NEXORA GUARD.
            </p>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="onboard-server-id" className="block text-xs text-muted mb-1">
                Server ID
              </label>
              <Input
                id="onboard-server-id"
                placeholder="notes"
                value={serverId}
                onChange={(e) => setServerId(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
            <div>
              <label htmlFor="onboard-server-url" className="block text-xs text-muted mb-1">
                Upstream URL
              </label>
              <Input
                id="onboard-server-url"
                type="url"
                placeholder="https://mcp.example.com/mcp"
                value={serverUrl}
                onChange={(e) => setServerUrl(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <Button variant="ghost" size="sm" onClick={() => setStep(1)}>
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> Back
            </Button>
            <div className="flex flex-wrap gap-2">
              <Button variant="secondary" onClick={() => goToStep(3)}>
                Skip (use existing)
              </Button>
              <Button
                disabled={!serverUrl.trim()}
                loading={connectUpstream.isPending}
                onClick={() => connectUpstream.mutate()}
              >
                Register upstream
              </Button>
            </div>
          </div>
        </Card>
      )}

      {step === 3 && (
        <Card className="space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-ink">Step 3: Pick a starter policy template</h2>
            <p className="mt-1 text-xs text-muted">
              Templates apply rules for <code className="font-mono text-ink">{agentId || 'your agent'}</code> without weakening stricter global floors.
            </p>
          </div>
          {templatesIsError ? (
            <QueryError
              compact
              title="Failed to load policy templates"
              error={templatesError}
              onRetry={() => refetchTemplates()}
              isRetrying={templatesFetching}
            />
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {(templatesData?.templates ?? []).map((tpl) => (
                <div key={tpl.id} className="rounded-md border border-line bg-bg p-3 space-y-2 flex flex-col">
                  <div className="text-sm font-medium text-ink">{tpl.name}</div>
                  <p className="text-xs text-muted flex-1">{tpl.description}</p>
                  <div>
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={applyTemplate.isPending}
                      onClick={() => applyTemplate.mutate(tpl)}
                    >
                      Apply template
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <Button variant="ghost" size="sm" onClick={() => setStep(2)}>
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> Back
            </Button>
            <Button variant="ghost" size="sm" onClick={() => goToStep(4)}>
              Skip policy step <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </Button>
          </div>
        </Card>
      )}

      {step === 4 && (
        <div className="space-y-4">
          <Card className="space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-ink">
                Step 4: Send a test call & watch the live feed
              </h2>
              <p className="mt-1 text-xs text-muted">
                Use the curl command below to test the gateway directly, or run the dry-run simulation first.
              </p>
            </div>
            <div className="relative">
              <pre className="rounded-md border border-line bg-bg p-3 pr-12 font-mono text-xs text-ink overflow-x-auto">
                {curlSnippet}
              </pre>
              <button
                type="button"
                onClick={() =>
                  navigator.clipboard
                    .writeText(curlSnippet)
                    .then(() => pushToast('Copied curl command', 'allow'))
                    .catch(() => pushToast('Copy failed — select and copy manually', 'block'))
                }
                className="absolute top-2 right-2 inline-flex h-8 w-8 items-center justify-center rounded-control border border-line bg-panel text-muted hover:text-ink"
                aria-label="Copy curl command"
              >
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>

            <div className="rounded-md border border-line/70 bg-bg p-3 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-medium text-ink">
                    Dry-run simulation (no tool call is executed)
                  </div>
                  <p className="text-[11px] text-muted">
                    Evaluates policies against a synthetic <code className="font-mono">search</code> request without contacting any upstream MCP server.
                  </p>
                </div>
                <Button size="sm" loading={testSim.isPending} onClick={() => testSim.mutate()}>
                  <Play className="h-3.5 w-3.5" aria-hidden="true" /> Run dry-run simulation
                </Button>
              </div>
              {simResult && (
                <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
                  <span className="text-muted">Predicted decision:</span>
                  <Badge tone={decisionTone(simResult.predictedDecision)}>
                    {simResult.predictedDecision}
                  </Badge>
                  {simResult.policy?.reason && (
                    <span className="text-muted">— {simResult.policy.reason}</span>
                  )}
                </div>
              )}
            </div>

            {liveEvents.length > 0 && (
              <div className="border-t border-line pt-3 space-y-1.5">
                <div className="text-xs font-semibold text-allow">Live event received!</div>
                <pre className="rounded bg-bg border border-line p-2 font-mono text-[11px] overflow-x-auto">
                  {JSON.stringify(liveEvents[0], null, 2)}
                </pre>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3">
              <Button variant="ghost" size="sm" onClick={() => setStep(3)}>
                <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> Back
              </Button>
            </div>
          </Card>

          <Card className="border-allow/40 bg-allow/5 p-4 space-y-3">
            <div className="flex items-start gap-2.5">
              <CheckCircle2 className="h-5 w-5 text-allow shrink-0 mt-0.5" aria-hidden="true" />
              <div className="space-y-1">
                <h3 className="text-sm font-semibold text-ink">
                  {simResult || liveEvents.length > 0
                    ? 'Setup complete — ready to monitor traffic'
                    : 'Next steps after saving your key'}
                </h3>
                <p className="text-xs text-muted">
                  Make sure you copied any one-time API key above before leaving this page. You can inspect decisions, review approvals, and manage agent keys anytime in the console.
                </p>
              </div>
            </div>
            <div className="flex flex-wrap gap-2 pl-7">
              <Link href="/app">
                <Button size="sm">Open Overview dashboard</Button>
              </Link>
              <Link href="/app/activity">
                <Button size="sm" variant="secondary">View Activity</Button>
              </Link>
              <Link href="/app/agents">
                <Button size="sm" variant="ghost">Manage Agents</Button>
              </Link>
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}
