import { useCallback, useEffect, useState } from 'react';

interface SystemInfo {
  status: string;
  environment: string;
  mode: string;
  policyVersion: string;
  defaultAction: string;
  defaultRiskLevel: string;
  defaultRateLimit: { maxRequests: number; windowSeconds: number };
  approvalTtlMs: number;
  mcpRequestTimeoutMs: number;
  mcpMaxResponseBytes: number;
  mcpMaxToolsPerServer: number;
  allowedOrigins: string[];
  backends: Record<string, string>;
  auth: {
    agentAuthConfigured: boolean;
    adminAuthConfigured: boolean;
    insecureDevAuth: boolean;
  };
  nodeVersion: string;
  uptimeSeconds: number;
}

interface SettingsTabProps {
  gatewayUrl: string;
  token: string;
  refreshNonce: number;
  unauthorizedNonce: number;
  authRejected: boolean;
  onUnauthorized: (message: string) => void;
}

export default function SettingsTab({
  gatewayUrl,
  token,
  refreshNonce,
  unauthorizedNonce,
  authRejected,
  onUnauthorized,
}: SettingsTabProps) {
  const [info, setInfo] = useState<SystemInfo | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setInfo(null);
    setError('');
  }, [token, unauthorizedNonce]);

  const fetchInfo = useCallback(async () => {
    if (!token || authRejected) return;
    setLoading(true);
    setError('');
    try {
      const res = await fetch(`${gatewayUrl}/api/system/info`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.status === 401) {
        setInfo(null);
        onUnauthorized('Unauthorized: valid admin Bearer token required to view system configuration.');
        return;
      }
      if (!res.ok) {
        setError(`Failed to load system settings (HTTP ${res.status}).`);
        return;
      }
      setInfo(await res.json());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reach gateway.');
    } finally {
      setLoading(false);
    }
  }, [gatewayUrl, token, authRejected, onUnauthorized]);

  useEffect(() => {
    fetchInfo();
  }, [fetchInfo, refreshNonce]);

  if (!token) {
    return (
      <section className="card muted">
        Enter an admin Bearer token above to view non-secret runtime configuration and system limits.
      </section>
    );
  }

  if (authRejected) {
    return (
      <section className="card muted">
        Authentication failed. Update the admin Bearer token above and click Refresh.
      </section>
    );
  }

  return (
    <section>
      {error && <div className="card card-error">{error}</div>}
      <div className="card">
        <div className="detail-header" style={{ marginBottom: 10 }}>
          <div>
            <strong>Runtime System Configuration</strong>
            <div className="muted" style={{ fontSize: '0.8rem', marginTop: 2 }}>
              Read-only operational parameters. Secrets, token hashes, and connection URLs are never exposed here.
            </div>
          </div>
          {loading && <span className="muted" style={{ fontSize: '0.78rem' }}>Loading…</span>}
        </div>
        {!info ? (
          <div className="muted" style={{ fontSize: '0.84rem' }}>
            {loading ? 'Fetching system info…' : 'No data loaded.'}
          </div>
        ) : (
          <div className="table-scroll">
            <table>
              <tbody>
                <tr><th>Environment</th><td className="mono">{info.environment}</td></tr>
                <tr><th>Upstream Mode</th><td className="mono">{info.mode}</td></tr>
                <tr><th>Node.js / Uptime</th><td className="mono">{info.nodeVersion} · {info.uptimeSeconds}s</td></tr>
                <tr><th>Policy Version</th><td className="mono">v{info.policyVersion} (default: {info.defaultAction}, risk: {info.defaultRiskLevel})</td></tr>
                <tr><th>Default Rate Limit</th><td className="mono">{info.defaultRateLimit.maxRequests} / {info.defaultRateLimit.windowSeconds}s</td></tr>
                <tr><th>Approval TTL</th><td className="mono">{Math.round(info.approvalTtlMs / 1000)}s</td></tr>
                <tr><th>MCP Request Timeout</th><td className="mono">{info.mcpRequestTimeoutMs} ms</td></tr>
                <tr><th>MCP Max Response Size</th><td className="mono">{info.mcpMaxResponseBytes.toLocaleString()} bytes</td></tr>
                <tr><th>MCP Max Tools / Server</th><td className="mono">{info.mcpMaxToolsPerServer}</td></tr>
                <tr><th>Allowed CORS Origins</th><td className="mono">{info.allowedOrigins.join(', ') || '—'}</td></tr>
                <tr>
                  <th>Auth Configuration</th>
                  <td className="mono">
                    admin={String(info.auth.adminAuthConfigured)} · agentEnv={String(info.auth.agentAuthConfigured)} · insecureDev={String(info.auth.insecureDevAuth)}
                  </td>
                </tr>
                <tr>
                  <th>Storage Backends</th>
                  <td className="mono">
                    {Object.entries(info.backends)
                      .map(([k, v]) => `${k}=${v}`)
                      .join(' · ')}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
