/**
 * NEXORA GUARD — Multi-Tenant Mixed Workload Load Test (k6)
 *
 * NOTE: k6 is NOT installed in the local development machine where Phase 4 was authored,
 * so NO k6 numbers are fabricated or reported in this repository. Run this against your
 * staging stack (never against production customer data without approval):
 *
 *   GATEWAY_URL=https://staging.example.com \
 *   AGENT_TOKEN_A=ngk_live_... \
 *   AGENT_TOKEN_B=ngk_live_... \
 *   k6 run scripts/loadtest-k6.js
 */
import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  stages: [
    { duration: '30s', target: 10 },
    { duration: '1m', target: 30 },
    { duration: '30s', target: 0 },
  ],
  thresholds: {
    http_req_duration: ['p(95)<250', 'p(99)<500'],
    checks: ['rate>0.99'],
  },
};

const BASE = __ENV.GATEWAY_URL || 'http://127.0.0.1:8080';
const TOKENS = [__ENV.AGENT_TOKEN_A || '', __ENV.AGENT_TOKEN_B || ''].filter(Boolean);

export default function () {
  if (TOKENS.length === 0) {
    throw new Error('Set AGENT_TOKEN_A (and optionally AGENT_TOKEN_B)');
  }
  const token = TOKENS[__VU % TOKENS.length];
  const headers = {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
  };
  const sessionId = `k6-vu-${__VU}-${__ITER}`;

  const roll = Math.random();
  let toolName = 'search';
  let expectedStatus = [200, 429];
  if (roll < 0.2) {
    toolName = 'exec_shell'; // expected default-deny 403
    expectedStatus = [403, 429];
  } else if (roll < 0.35) {
    toolName = 'delete_note'; // expected human approval 202 (or 403 if denied)
    expectedStatus = [202, 403, 429];
  }

  const res = http.post(
    `${BASE}/mcp/call`,
    JSON.stringify({
      sessionId,
      serverId: 'notes',
      toolName,
      args: { query: 'quarterly roadmap' },
    }),
    { headers }
  );

  check(res, {
    'expected status': (r) => expectedStatus.includes(r.status),
  });
  sleep(0.1);
}
