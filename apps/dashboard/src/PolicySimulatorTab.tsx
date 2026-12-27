import { useEffect, useState } from 'react';

interface Props {
  gatewayUrl: string;
  token: string;
}

interface PolicyTemplate {
  id: string;
  name: string;
  description: string;
  rules: Array<{ server: string; tool: string; action: string; riskLevel: string; reason?: string }>;
}

interface SimulationResult {
  dryRun: boolean;
  executed: boolean;
  predictedDecision: string;
  policy: { action: string; riskLevel: string; reason: string; matchedRule: string };
  guardrails: {
    blockedByInputGuardrail: boolean;
    injectionFindings: Array<{ ruleId: string; severity: string; action: string; message: string }>;
    redactionSummary: { count: number; categories: Record<string, number> };
    argsRedacted: unknown;
  };
}

export default function PolicySimulatorTab({ gatewayUrl, token }: Props) {
  const [agentId, setAgentId] = useState('notes-agent');
  const [serverId, setServerId] = useState('notes');
  const [toolName, setToolName] = useState('search');
  const [argsText, setArgsText] = useState('{"query":"Q1 roadmap"}');
  const [templates, setTemplates] = useState<PolicyTemplate[]>([]);
  const [result, setResult] = useState<SimulationResult | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!token) {
      setTemplates([]);
      return;
    }
    fetch(`${gatewayUrl}/v1/policies/templates`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((r) => (r.ok ? r.json() : { templates: [] }))
      .then((d) => setTemplates(Array.isArray(d.templates) ? d.templates : []))
      .catch(() => setTemplates([]));
  }, [gatewayUrl, token]);

  const runSimulation = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setResult(null);
    if (!token) {
      setError('Connect with an admin token first.');
      return;
    }
    let parsedArgs: Record<string, unknown> = {};
    try {
      const candidate = JSON.parse(argsText || '{}');
      if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
        throw new Error('Arguments must be a JSON object');
      }
      parsedArgs = candidate;
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid JSON arguments');
      return;
    }

    setBusy(true);
    try {
      const res = await fetch(`${gatewayUrl}/v1/policies/simulate`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ agentId, serverId, toolName, args: parsedArgs }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data?.error || `HTTP ${res.status}`);
        return;
      }
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Simulation failed');
    } finally {
      setBusy(false);
    }
  };

  const badgeColor = (decision: string) =>
    decision === 'allowed'
      ? '#2de2b1'
      : decision === 'pending_approval'
        ? '#f5b544'
        : '#ff5c6c';

  return (
    <section>
      <div className="card">
        <h2 style={{ marginTop: 0 }}>Visual Policy Simulator (Dry Run)</h2>
        <p style={{ color: '#94a3b8', fontSize: '0.9rem' }}>
          Preview policy decision, inbound prompt-injection findings, and PII/secret redaction without executing any upstream tool.
        </p>
        <form onSubmit={runSimulation} style={{ display: 'grid', gap: 12, maxWidth: 680 }}>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 10 }}>
            <input className="input" value={agentId} onChange={(e) => setAgentId(e.target.value)} placeholder="agentId" />
            <input className="input" value={serverId} onChange={(e) => setServerId(e.target.value)} placeholder="serverId" />
            <input className="input" value={toolName} onChange={(e) => setToolName(e.target.value)} placeholder="toolName" />
          </div>
          <textarea
            className="input"
            rows={4}
            value={argsText}
            onChange={(e) => setArgsText(e.target.value)}
            style={{ fontFamily: 'monospace', width: '100%' }}
          />
          <div>
            <button className="btn btn-primary" type="submit" disabled={busy}>
              {busy ? 'Simulating…' : 'Simulate Tool Call'}
            </button>
          </div>
        </form>
        {error && <div style={{ color: '#ff5c6c', marginTop: 10 }}>{error}</div>}
      </div>

      {result && (
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <strong>Predicted Decision</strong>
            <span
              style={{
                padding: '4px 10px',
                borderRadius: 6,
                fontWeight: 700,
                color: '#0b1118',
                backgroundColor: badgeColor(result.predictedDecision),
              }}
            >
              {result.predictedDecision}
            </span>
          </div>
          <p style={{ color: '#cbd5e1', fontSize: '0.9rem' }}>
            Matched rule: <code>{result.policy.matchedRule}</code> · Risk: <strong>{result.policy.riskLevel}</strong> · {result.policy.reason}
          </p>
          <p style={{ color: '#94a3b8', fontSize: '0.85rem' }}>
            Redactions: {result.guardrails.redactionSummary.count} · Input injection flags: {result.guardrails.injectionFindings.length}
          </p>
          {result.guardrails.injectionFindings.length > 0 && (
            <pre>{JSON.stringify(result.guardrails.injectionFindings, null, 2)}</pre>
          )}
          <pre>{JSON.stringify(result.guardrails.argsRedacted, null, 2)}</pre>
        </div>
      )}

      {templates.length > 0 && (
        <div className="card">
          <h3 style={{ marginTop: 0 }}>Shipped Policy Templates</h3>
          <div style={{ display: 'grid', gap: 10 }}>
            {templates.map((t) => (
              <div key={t.id} style={{ padding: 12, border: '1px solid #2b3a4a', borderRadius: 8 }}>
                <strong>{t.name}</strong> <code style={{ color: '#94a3b8' }}>({t.id})</code>
                <div style={{ color: '#94a3b8', fontSize: '0.85rem', marginTop: 4 }}>{t.description}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
