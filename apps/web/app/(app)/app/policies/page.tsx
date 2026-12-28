'use client';

import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Play, Plus, Trash2 } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import type { PolicyRuleRecord, PolicySimulationResult, PolicyTemplate } from '@/lib/types';
import { decisionTone } from '@/lib/utils';
import { Badge, Button, Card, Input, Skeleton, Textarea } from '@/components/ui/primitives';
import { ConfirmDialog } from '@/components/ui/Dialog';
import { useToast } from '@/components/Providers';
import { useAppSession } from '@/components/app/AppContext';
import { QueryError } from '@/components/app/QueryError';

export default function PoliciesPage() {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();
  const { session } = useAppSession();
  const isAdmin = ['owner', 'admin'].includes(session.user.role);

  // Rule creator
  const [agentId, setAgentId] = useState('');
  const [server, setServer] = useState('notes');
  const [tool, setTool] = useState('search');
  const [action, setAction] = useState<'allow' | 'require_approval' | 'deny'>('allow');
  const [riskLevel, setRiskLevel] = useState('low');
  const [reason, setReason] = useState('');

  // Simulator
  const [simAgent, setSimAgent] = useState('notes-agent');
  const [simServer, setSimServer] = useState('notes');
  const [simTool, setSimTool] = useState('search');
  const [simArgs, setSimArgs] = useState('{"query":"quarterly roadmap"}');
  const [simResult, setSimResult] = useState<PolicySimulationResult | null>(null);
  const [confirmRevokeRule, setConfirmRevokeRule] = useState<PolicyRuleRecord | null>(null);
  const [confirmTemplate, setConfirmTemplate] = useState<PolicyTemplate | null>(null);

  const {
    data,
    isLoading,
    isError: policiesIsError,
    error: policiesError,
    refetch: refetchPolicies,
    isFetching: policiesFetching,
  } = useQuery({
    queryKey: ['policies'],
    queryFn: () =>
      api<{
        version: string;
        defaultAction: string;
        staticRules: PolicyRuleRecord[];
        rules: PolicyRuleRecord[];
      }>('/api/policies?includeDisabled=true'),
  });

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

  const createRule = useMutation({
    mutationFn: () =>
      api('/api/policies/rules', {
        method: 'POST',
        body: JSON.stringify({
          agentId: agentId.trim() || null,
          server: server.trim(),
          tool: tool.trim(),
          action,
          riskLevel,
          reason: reason.trim() || `Configured via console (${action})`,
        }),
      }),
    onSuccess: () => {
      setReason('');
      queryClient.invalidateQueries({ queryKey: ['policies'] });
      pushToast('Policy rule created', 'allow');
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to create rule', 'block');
    },
  });

  const revokeRule = useMutation({
    mutationFn: (id: string) =>
      api(`/api/policies/rules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => {
      setConfirmRevokeRule(null);
      queryClient.invalidateQueries({ queryKey: ['policies'] });
      pushToast('Policy rule revoked', 'review');
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to revoke rule', 'block');
    },
  });

  const simulateMutation = useMutation({
    mutationFn: async () => {
      let parsedArgs: Record<string, unknown> = {};
      try {
        parsedArgs = JSON.parse(simArgs || '{}') as Record<string, unknown>;
      } catch {
        throw new Error('Simulator args must be valid JSON.');
      }
      return api<PolicySimulationResult>('/v1/policies/simulate', {
        method: 'POST',
        body: JSON.stringify({
          agentId: simAgent.trim(),
          serverId: simServer.trim(),
          toolName: simTool.trim(),
          args: parsedArgs,
        }),
      });
    },
    onSuccess: (res) => setSimResult(res),
    onError: (err) => {
      pushToast(err instanceof Error ? err.message : 'Simulation failed', 'block');
    },
  });

  const applyFullTemplate = useMutation({
    mutationFn: async (tpl: PolicyTemplate) => {
      let applied = 0;
      let skippedFloor = 0;
      for (const r of tpl.rules) {
        try {
          await api('/api/policies/rules', {
            method: 'POST',
            body: JSON.stringify({
              agentId: agentId.trim() || null,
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
      return { name: tpl.name, applied, skippedFloor };
    },
    onSuccess: ({ name, applied, skippedFloor }) => {
      setConfirmTemplate(null);
      queryClient.invalidateQueries({ queryKey: ['policies'] });
      pushToast(
        skippedFloor > 0
          ? `Applied ${applied} rule(s) from "${name}"; ${skippedFloor} kept stricter global floor`
          : `Applied all ${applied} rule(s) from "${name}"`,
        'allow'
      );
    },
    onError: (err) => {
      pushToast(err instanceof ApiError ? err.message : 'Failed to apply template', 'block');
    },
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Policies & Simulator</h1>
          <p className="mt-1 text-sm text-muted">
            Default-deny deterministic policy enforcement. Agent-specific rules can never weaken a stricter global deny.
          </p>
        </div>
        <Badge tone="block">default: {data?.defaultAction ?? 'deny'}</Badge>
      </div>

      {/* Simulator */}
      <Card className="space-y-4">
        <h2 className="text-sm font-semibold">Dry-run Policy Simulator</h2>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            simulateMutation.mutate();
          }}
          className="grid grid-cols-1 md:grid-cols-3 gap-3"
        >
          <div>
            <label htmlFor="sim-agent" className="block text-xs text-muted mb-1">Agent ID</label>
            <Input id="sim-agent" required value={simAgent} onChange={(e) => setSimAgent(e.target.value)} className="font-mono text-xs" />
          </div>
          <div>
            <label htmlFor="sim-server" className="block text-xs text-muted mb-1">Server ID</label>
            <Input id="sim-server" required value={simServer} onChange={(e) => setSimServer(e.target.value)} className="font-mono text-xs" />
          </div>
          <div>
            <label htmlFor="sim-tool" className="block text-xs text-muted mb-1">Tool name</label>
            <Input id="sim-tool" required value={simTool} onChange={(e) => setSimTool(e.target.value)} className="font-mono text-xs" />
          </div>
          <div className="md:col-span-3">
            <label htmlFor="sim-args" className="block text-xs text-muted mb-1">Sample JSON arguments</label>
            <Textarea id="sim-args" rows={2} value={simArgs} onChange={(e) => setSimArgs(e.target.value)} className="font-mono text-xs" />
          </div>
          <div className="md:col-span-3 flex items-center gap-3">
            <Button type="submit" disabled={simulateMutation.isPending}>
              <Play className="h-3.5 w-3.5" /> Simulate call
            </Button>
            {simResult && (
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-muted">Predicted:</span>
                <Badge tone={decisionTone(simResult.predictedDecision)}>
                  {simResult.predictedDecision}
                </Badge>
                <span className="font-mono text-muted">risk: {simResult.policy.riskLevel}</span>
                <span className="text-muted">· {simResult.policy.reason}</span>
              </div>
            )}
          </div>
        </form>
        {simResult && simResult.guardrails.injectionFindings.length > 0 && (
          <div className="rounded-md border border-review/40 bg-review/10 p-3 text-xs space-y-1">
            <div className="font-semibold text-review">Heuristic input guardrail findings:</div>
            {simResult.guardrails.injectionFindings.map((f, i) => (
              <div key={i} className="font-mono text-ink">
                [{f.severity}] {f.ruleId}: {f.message}
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Templates */}
      {isAdmin && templatesIsError ? (
        <QueryError
          compact
          title="Failed to load policy templates"
          error={templatesError}
          onRetry={() => refetchTemplates()}
          isRetrying={templatesFetching}
        />
      ) : isAdmin && templatesData?.templates?.length ? (
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="text-muted">Apply full template (to agent above or global if blank):</span>
          {templatesData.templates.map((tpl) => (
            <button
              key={tpl.id}
              type="button"
              disabled={applyFullTemplate.isPending}
              onClick={() => setConfirmTemplate(tpl)}
              className="rounded-full border border-line bg-panel px-2.5 py-1 text-ink hover:border-allow/50 transition-colors disabled:opacity-50"
            >
              {tpl.name} ({tpl.rules.length} rules)
            </button>
          ))}
        </div>
      ) : null}

      {/* Create rule */}
      {isAdmin && (
        <Card>
          <h2 className="text-sm font-semibold mb-3">Add tenant policy rule</h2>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              createRule.mutate();
            }}
            className="grid grid-cols-1 sm:grid-cols-6 gap-3 items-end"
          >
            <div>
              <label htmlFor="pol-agent" className="block text-xs text-muted mb-1">Agent (blank = global)</label>
              <Input id="pol-agent" placeholder="*" value={agentId} onChange={(e) => setAgentId(e.target.value)} className="font-mono text-xs" />
            </div>
            <div>
              <label htmlFor="pol-server" className="block text-xs text-muted mb-1">Server</label>
              <Input id="pol-server" required value={server} onChange={(e) => setServer(e.target.value)} className="font-mono text-xs" />
            </div>
            <div>
              <label htmlFor="pol-tool" className="block text-xs text-muted mb-1">Tool</label>
              <Input id="pol-tool" required value={tool} onChange={(e) => setTool(e.target.value)} className="font-mono text-xs" />
            </div>
            <div>
              <label htmlFor="pol-action" className="block text-xs text-muted mb-1">Action</label>
              <select
                id="pol-action"
                value={action}
                onChange={(e) => setAction(e.target.value as 'allow' | 'require_approval' | 'deny')}
                className="w-full rounded-md border border-line bg-bg px-2.5 py-2 text-xs text-ink"
              >
                <option value="allow">allow</option>
                <option value="require_approval">require_approval</option>
                <option value="deny">deny</option>
              </select>
            </div>
            <div>
              <label htmlFor="pol-risk" className="block text-xs text-muted mb-1">Risk</label>
              <select
                id="pol-risk"
                value={riskLevel}
                onChange={(e) => setRiskLevel(e.target.value)}
                className="w-full rounded-md border border-line bg-bg px-2.5 py-2 text-xs text-ink"
              >
                <option value="low">low</option>
                <option value="medium">medium</option>
                <option value="high">high</option>
                <option value="critical">critical</option>
              </select>
            </div>
            <Button type="submit" disabled={createRule.isPending}>
              <Plus className="h-4 w-4" /> Add rule
            </Button>
            <div className="sm:col-span-6">
              <label htmlFor="pol-reason" className="block text-xs text-muted mb-1">Reason</label>
              <Input id="pol-reason" placeholder="Why this rule exists" value={reason} onChange={(e) => setReason(e.target.value)} />
            </div>
          </form>
        </Card>
      )}

      {/* Rules table */}
      {isLoading ? (
        <Skeleton className="h-64 w-full" />
      ) : policiesIsError ? (
        <QueryError
          title="Failed to load policies"
          error={policiesError}
          onRetry={() => refetchPolicies()}
          isRetrying={policiesFetching}
        />
      ) : (
        <div className="space-y-4">
          <Card className="p-0 overflow-hidden">
            <div className="border-b border-line px-4 py-2.5 text-xs font-semibold">
              Dynamic tenant rules ({data?.rules?.length ?? 0})
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="border-b border-line bg-bg/60 text-muted">
                  <tr>
                    <th className="px-3 py-2 text-left font-medium">Agent</th>
                    <th className="px-3 py-2 text-left font-medium">Target</th>
                    <th className="px-3 py-2 text-left font-medium">Action</th>
                    <th className="px-3 py-2 text-left font-medium">Risk</th>
                    <th className="px-3 py-2 text-left font-medium">Reason</th>
                    {isAdmin && <th className="px-3 py-2 text-right font-medium">Actions</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/60">
                  {(!data?.rules || data.rules.length === 0) ? (
                    <tr>
                      <td colSpan={isAdmin ? 6 : 5} className="px-3 py-8 text-center text-muted">
                        No dynamic tenant rules configured yet.
                      </td>
                    </tr>
                  ) : (
                    data.rules.map((r) => (
                      <tr key={r.id} className={r.enabled ? '' : 'opacity-50'}>
                        <td className="px-3 py-2 font-mono">{r.agentId || '* (global)'}</td>
                        <td className="px-3 py-2 font-mono">{r.server}:{r.tool}</td>
                        <td className="px-3 py-2">
                          <Badge tone={r.action === 'allow' ? 'allow' : r.action === 'require_approval' ? 'review' : 'block'}>
                            {r.action}
                          </Badge>
                        </td>
                        <td className="px-3 py-2 font-mono text-muted">{r.riskLevel}</td>
                        <td className="px-3 py-2 text-muted">{r.reason}</td>
                        {isAdmin && (
                          <td className="px-3 py-2 text-right">
                            {r.enabled && (
                              <Button
                                size="sm"
                                variant="danger"
                                onClick={() => setConfirmRevokeRule(r)}
                                aria-label={`Revoke rule ${r.id}`}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </Button>
                            )}
                          </td>
                        )}
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </Card>

          <Card className="p-0 overflow-hidden">
            <div className="border-b border-line px-4 py-2.5 text-xs font-semibold">
              Base static rules ({data?.staticRules?.length ?? 0})
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="border-b border-line bg-bg/60 text-muted">
                  <tr>
                    <th className="px-3 py-2 text-left font-medium">Agent</th>
                    <th className="px-3 py-2 text-left font-medium">Target</th>
                    <th className="px-3 py-2 text-left font-medium">Action</th>
                    <th className="px-3 py-2 text-left font-medium">Risk</th>
                    <th className="px-3 py-2 text-left font-medium">Reason</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/60">
                  {(data?.staticRules ?? []).map((r, i) => (
                    <tr key={r.id ?? i}>
                      <td className="px-3 py-2 font-mono text-muted">{r.agentId || '* (global)'}</td>
                      <td className="px-3 py-2 font-mono">{r.server}:{r.tool}</td>
                      <td className="px-3 py-2">
                        <Badge tone={r.action === 'allow' ? 'allow' : r.action === 'require_approval' ? 'review' : 'block'}>
                          {r.action}
                        </Badge>
                      </td>
                      <td className="px-3 py-2 font-mono text-muted">{r.riskLevel}</td>
                      <td className="px-3 py-2 text-muted">{r.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(confirmRevokeRule)}
        onClose={() => setConfirmRevokeRule(null)}
        onConfirm={() => {
          if (confirmRevokeRule) revokeRule.mutate(confirmRevokeRule.id);
        }}
        pending={revokeRule.isPending}
        tone="danger"
        title={
          confirmRevokeRule
            ? `Revoke rule ${confirmRevokeRule.server}:${confirmRevokeRule.tool}?`
            : 'Revoke policy rule?'
        }
        description={
          confirmRevokeRule
            ? `Scope: ${confirmRevokeRule.agentId || '* (global)'}. Action: ${confirmRevokeRule.action}. Calls matching this rule will fall back to remaining policies or default-deny.`
            : ''
        }
        confirmLabel="Confirm revoke"
      />

      <ConfirmDialog
        open={Boolean(confirmTemplate)}
        onClose={() => setConfirmTemplate(null)}
        onConfirm={() => {
          if (confirmTemplate) applyFullTemplate.mutate(confirmTemplate);
        }}
        pending={applyFullTemplate.isPending}
        tone="review"
        title={
          confirmTemplate
            ? `Apply template “${confirmTemplate.name}”?`
            : 'Apply policy template?'
        }
        description={
          confirmTemplate
            ? `This adds ${confirmTemplate.rules.length} rule(s) to ${
                agentId.trim() ? `agent “${agentId.trim()}”` : 'all agents (global)'
              }. Stricter global deny floors remain enforced.`
            : ''
        }
        confirmLabel="Apply template"
      />
    </div>
  );
}
