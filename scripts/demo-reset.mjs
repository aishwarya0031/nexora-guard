import { execFileSync } from 'node:child_process';

/**
 * Safe demo cleanup helper.
 *
 * SAFETY INVARIANTS:
 * - NEVER resets or deletes the main `agent-gateway` PostgreSQL volume.
 * - NEVER deletes audit_logs or session_traces.
 * - In default mode, explains that `npm run demo:full` uses isolated in-memory state.
 * - With `--live-revoke`, disables and revokes ONLY agents prefixed with `demo-research-`
 *   or `demo-finance-` on the local gateway (preserving immutable audit/session history).
 */
const args = new Set(process.argv.slice(2));

if (args.has('--live-revoke')) {
  const base = process.env.NEXORA_GATEWAY_URL || 'http://127.0.0.1:8080';
  const adminToken =
    (process.env.NEXORA_ADMIN_TOKEN || '').trim() ||
    (process.platform === 'darwin'
      ? execFileSync(
          'security',
          ['find-generic-password', '-s', 'nexora-guard-local', '-a', 'admin-alice', '-w'],
          { encoding: 'utf8' }
        ).trim()
      : '');

  if (!adminToken) {
    console.error('Set NEXORA_ADMIN_TOKEN to run --live-revoke.');
    process.exit(1);
  }

  const adminH = { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` };
  const listRes = await fetch(`${base}/api/agents`, { headers: adminH });
  if (!listRes.ok) {
    console.error(`Failed to list agents (HTTP ${listRes.status})`);
    process.exit(1);
  }
  const { agents = [] } = await listRes.json();
  const demoAgents = agents.filter(
    (a) =>
      a.source === 'registry' &&
      (a.agentId.startsWith('demo-research-') || a.agentId.startsWith('demo-finance-'))
  );

  let touched = 0;
  for (const a of demoAgents) {
    if (a.status !== 'disabled') {
      await fetch(`${base}/api/agents/${encodeURIComponent(a.agentId)}/status`, {
        method: 'POST',
        headers: adminH,
        body: JSON.stringify({ status: 'disabled' }),
      });
    }
    if (a.hasToken) {
      await fetch(`${base}/api/agents/${encodeURIComponent(a.agentId)}/revoke-token`, {
        method: 'POST',
        headers: adminH,
      });
    }
    touched += 1;
  }
  console.log(`Safely disabled/revoked ${touched} temporary demo agent(s). No audit logs or traces deleted.`);
} else {
  console.log('Isolated demo mode (`npm run demo:full`) runs completely in memory with a temporary stdio MCP child process.');
  console.log('No PostgreSQL records or volumes are modified, so no database reset is needed.');
  console.log('If you ran `node scripts/demo-full-product.mjs --live`, pass `--live-revoke` to disable/revoke any demo-research-* / demo-finance-* agents.');
}
