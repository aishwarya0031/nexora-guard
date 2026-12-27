import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { loadConfig, loadPolicyFromFile } from '../apps/gateway/src/config.mjs';
import { createAuthenticatorFromMaps } from '../apps/gateway/src/auth.mjs';
import { PolicyEngine } from '../apps/gateway/src/policy.mjs';
import { InMemoryAuditStore, verifyAuditChain } from '../apps/gateway/src/audit.mjs';
import { ApprovalInbox } from '../apps/gateway/src/approvals.mjs';
import { PostgresSessionRecorder, SessionOwnershipError, SessionRecorder } from '../apps/gateway/src/replay.mjs';
import { SecurityGateway } from '../apps/gateway/src/gateway.mjs';
import { createGatewayServer } from '../apps/gateway/src/server.mjs';
import { createRuntimeStores } from '../apps/gateway/src/stores.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const policy = loadPolicyFromFile(path.resolve(__dirname, '../apps/gateway/policy.example.json'));

/**
 * Contract mock implementing transactional `FOR UPDATE` locking and JSONB append
 * semantics for `session_traces` (explicitly NOT a live PostgreSQL test).
 */
function createMockSessionPool({ failNextUpdate = false } = {}) {
  /** @type {Map<string, { session_id: string; agent_id: string; recorded_at: Date; label: string | null; events: any[]; event_count: number }>} */
  const rows = new Map();
  /** @type {Map<string, Array<{ idx: number; ts: string; agent_id: string; payload: any }>>} */
  const eventRows = new Map();
  let lockChain = Promise.resolve();
  let shouldFailUpdate = failNextUpdate;
  let rollbacks = 0;
  /** @type {Map<string, Promise<void>>} */
  const pendingPkLocks = new Map();
  /** @type {Map<string, () => void>} */
  const pendingPkResolvers = new Map();

  /**
   * Simulates PostgreSQL Read Committed unique-key lock behavior for
   * `INSERT ... ON CONFLICT (session_id) DO NOTHING`: a competing uncommitted
   * transaction on the same `session_id` waits until the first transaction
   * commits or rolls back, then sees the winning row on its next statement.
   */
  async function queryImpl(sql, params = [], txState = null) {
    if (sql.includes('set_config')) return { rows: [] };
    if (sql.includes('INSERT INTO session_traces')) {
      const [_tenantId, sessionId, agentId, recordedAt] = params;
      const sid = String(sessionId);
      if (txState && pendingPkLocks.has(sid) && !txState.heldPkLocks.has(sid)) {
        await pendingPkLocks.get(sid);
      }
      if (!rows.has(sid) && !(txState && txState.uncommittedRows.has(sid))) {
        const newRow = {
          session_id: sid,
          agent_id: String(agentId),
          recorded_at: new Date(String(recordedAt)),
          label: null,
          events: [],
          event_count: 0,
        };
        if (txState) {
          txState.uncommittedRows.set(sid, newRow);
          txState.heldPkLocks.add(sid);
          const lockPromise = new Promise((resolve) => {
            pendingPkResolvers.set(sid, resolve);
          });
          pendingPkLocks.set(sid, lockPromise);
        } else {
          rows.set(sid, newRow);
        }
      }
      return { rows: [] };
    }
    if (sql.includes('FOR UPDATE')) {
      const sid = String(params[0]);
      const row = (txState && txState.uncommittedRows.get(sid)) || rows.get(sid);
      return {
        rows: row ? [{ agent_id: row.agent_id, event_count: row.events.length }] : [],
      };
    }
    if (sql.startsWith('SELECT agent_id FROM session_traces WHERE session_id = $1')) {
      const sid = String(params[0]);
      const row = (txState && txState.uncommittedRows.get(sid)) || rows.get(sid);
      return { rows: row ? [{ agent_id: row.agent_id }] : [] };
    }
    if (sql.includes('SET event_count = event_count + 1')) {
      const sid = String(params[0]);
      const aid = String(params[1]);
      const row = (txState && txState.uncommittedRows.get(sid)) || rows.get(sid);
      if (!row || row.agent_id !== aid) return { rows: [] };
      row.event_count = (row.event_count || 0) + 1;
      return { rows: [{ next_idx: row.event_count - 1 }] };
    }
    if (sql.includes('INSERT INTO session_events')) {
      if (shouldFailUpdate) {
        shouldFailUpdate = false;
        throw new Error('simulated database write failure');
      }
      const sid = String(params[1]);
      const idx = Number(params[2]);
      const ts = String(params[3]);
      const aid = String(params[4]);
      const payload = JSON.parse(String(params[5]));
      const list = eventRows.get(sid) || [];
      list.push({ idx, ts, agent_id: aid, payload });
      eventRows.set(sid, list);
      const row = (txState && txState.uncommittedRows.get(sid)) || rows.get(sid);
      if (row) row.events = [...row.events, payload];
      return { rows: [] };
    }
    if (sql.includes('FROM session_events WHERE session_id = $1 ORDER BY idx ASC')) {
      const sid = String(params[0]);
      const list = (eventRows.get(sid) || []).sort((a, b) => a.idx - b.idx);
      return { rows: list.map((e) => ({ payload: structuredClone(e.payload) })) };
    }
    if (sql.includes('SET events = events ||')) {
      if (shouldFailUpdate) {
        shouldFailUpdate = false;
        throw new Error('simulated database write failure');
      }
      const sid = String(params[0]);
      const row = (txState && txState.uncommittedRows.get(sid)) || rows.get(sid);
      if (!row) return { rows: [] };
      const appended = JSON.parse(String(params[1]));
      row.events = [...row.events, ...appended];
      return { rows: [] };
    }
    if (sql.startsWith('SELECT session_id, agent_id, recorded_at, label, events FROM session_traces')) {
      const row = rows.get(String(params[0]));
      return { rows: row ? [structuredClone(row)] : [] };
    }
    if (sql.includes('COUNT(*)::int AS total FROM session_traces') || sql.includes('AS event_count')) {
      const isCount = sql.includes('COUNT(*)::int AS total FROM session_traces');
      let list = Array.from(rows.values());
      const likeToRegExp = (pattern) => {
        const inner = String(pattern).replace(/\\(.)|([.*+?^${}()|[\]])/g, (_, esc, special) =>
          esc ? esc.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : `\\${special}`
        );
        return new RegExp(inner.replace(/(^|[^\\])%/g, '$1.*').replace(/(^|[^\\])_/g, '$1.'), 'i');
      };
      // Match placeholders dynamically in SQL order
      const condMatches = [...sql.matchAll(/(agent_id = \$\d+|session_id = \$\d+|agent_id ILIKE \$\d+ ESCAPE|session_id ILIKE \$\d+ ESCAPE|\(session_id ILIKE \$\d+ ESCAPE.*?\)|recorded_at >= \$\d+)/g)];
      let pIdx = 0;
      for (const m of condMatches) {
        const cond = m[0];
        const val = params[pIdx++];
        if (cond.startsWith('agent_id =')) {
          list = list.filter((r) => r.agent_id === String(val));
        } else if (cond.startsWith('session_id =')) {
          list = list.filter((r) => r.session_id === String(val));
        } else if (cond.startsWith('agent_id ILIKE')) {
          const re = likeToRegExp(val);
          list = list.filter((r) => re.test(r.agent_id));
        } else if (cond.startsWith('session_id ILIKE')) {
          const re = likeToRegExp(val);
          list = list.filter((r) => re.test(r.session_id));
        } else if (cond.startsWith('(session_id ILIKE')) {
          const re = likeToRegExp(val);
          list = list.filter((r) => re.test(r.session_id) || re.test(r.agent_id));
        } else if (cond.startsWith('recorded_at >=')) {
          const ms = Date.parse(String(val));
          list = list.filter((r) => r.recorded_at.getTime() >= ms);
        }
      }
      if (isCount) {
        return { rows: [{ total: list.length }] };
      }
      const limit = Number(params[pIdx++]);
      const offset = Number(params[pIdx++]);
      list.sort(
        (a, b) =>
          b.recorded_at.getTime() - a.recorded_at.getTime() ||
          a.session_id.localeCompare(b.session_id)
      );
      return {
        rows: list.slice(offset, offset + limit).map((r) => {
          const lastEv = r.events.length > 0 ? r.events[r.events.length - 1] : null;
          return {
            session_id: r.session_id,
            agent_id: r.agent_id,
            recorded_at: r.recorded_at,
            last_activity_at: lastEv?.timestamp || r.recorded_at.toISOString(),
            label: r.label,
            event_count: r.events.length,
          };
        }),
      };
    }
    throw new Error(`Unexpected SQL: ${sql}`);
  }

  return {
    rows,
    getRollbacks: () => rollbacks,
    setFailNextUpdate: (v) => {
      shouldFailUpdate = v;
    },
    async query(sql, params = []) {
      if (sql === 'SELECT 1') return { rows: [{ '?column?': 1 }] };
      return queryImpl(sql, params);
    },
    async connect() {
      /** @type {(() => void) | null} */
      let releaseLock = null;
      let txChain = null;
      /** @type {{ uncommittedRows: Map<string, any>; heldPkLocks: Set<string>; acquiredRowLock: boolean }} */
      let txState = { uncommittedRows: new Map(), heldPkLocks: new Set(), acquiredRowLock: false };

      function finishPkLocks(commit) {
        if (commit) {
          for (const [sid, r] of txState.uncommittedRows.entries()) {
            if (!rows.has(sid)) rows.set(sid, r);
          }
        }
        txState.uncommittedRows.clear();
        for (const sid of txState.heldPkLocks) {
          const resolve = pendingPkResolvers.get(sid);
          pendingPkResolvers.delete(sid);
          pendingPkLocks.delete(sid);
          if (resolve) resolve();
        }
        txState.heldPkLocks.clear();
      }

      function releaseRowLock() {
        if (releaseLock) {
          releaseLock();
          releaseLock = null;
        }
        txState.acquiredRowLock = false;
      }

      return {
        async query(sql, params = []) {
          if (sql === 'BEGIN') {
            txState = { uncommittedRows: new Map(), heldPkLocks: new Set(), acquiredRowLock: false };
            return { rows: [] };
          }
          if (sql.includes('FOR UPDATE')) {
            if (!txState.acquiredRowLock) {
              txChain = lockChain;
              lockChain = new Promise((resolve) => {
                releaseLock = resolve;
              });
              await txChain;
              txState.acquiredRowLock = true;
            }
            return queryImpl(sql, params, txState);
          }
          if (sql === 'COMMIT') {
            finishPkLocks(true);
            releaseRowLock();
            return { rows: [] };
          }
          if (sql === 'ROLLBACK') {
            rollbacks += 1;
            finishPkLocks(false);
            releaseRowLock();
            return { rows: [] };
          }
          return queryImpl(sql, params, txState);
        },
        release() {
          finishPkLocks(false);
          releaseRowLock();
        },
      };
    },
    async end() {},
  };
}

function dispatchHttp(server, urlPath, init = {}) {
  const method = (init.method || 'GET').toUpperCase();
  const rawBody =
    init.body === undefined
      ? ''
      : typeof init.body === 'string'
        ? init.body
        : JSON.stringify(init.body);
  const reqHeaders = { host: '127.0.0.1:8080' };
  for (const [k, v] of Object.entries(init.headers || {})) {
    reqHeaders[k.toLowerCase()] = v;
  }
  const req = Readable.from(rawBody ? [Buffer.from(rawBody, 'utf8')] : []);
  req.method = method;
  req.url = urlPath;
  req.headers = reqHeaders;

  return new Promise((resolve) => {
    let status = 200;
    const chunks = [];
    const res = {
      setHeader() {},
      writeHead(code) {
        status = code;
      },
      end(chunk) {
        if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({ status, text, json: async () => JSON.parse(text) });
      },
    };
    server.emit('request', req, res);
  });
}

test('PostgresSessionRecorder: persistence, restart recovery, ordering, and secret redaction (mocked pg)', async () => {
  const pool = createMockSessionPool();
  const recorder1 = new PostgresSessionRecorder(pool);
  const secret = 'sk-proj-TracePersistSecret0000000000000';
  const bearer = 'Bearer live-bearer-should-not-persist-12345';

  await recorder1.recordEvent({
    sessionId: 'sess-restart',
    agentId: 'notes-agent',
    serverId: 'notes',
    toolName: 'search',
    args: { query: 'hello', authorization: bearer, password: 'pw-secret' },
    recordedOutput: { body: `Leaked ${secret} and ${bearer}` },
    expectedDecision: 'allowed',
    expectedGuardrailRuleIds: ['REDACT_OPENAI_API_KEY'],
    expectedRedactionCount: 1,
    expectedRedactionCategories: { openai_api_key: 1 },
    metadata: { authToken: 'raw-meta-token' },
  });
  await recorder1.recordEvent({
    sessionId: 'sess-restart',
    agentId: 'notes-agent',
    serverId: 'notes',
    toolName: 'delete_note',
    args: { id: 'note-1' },
    expectedDecision: 'pending_approval',
    expectedGuardrailRuleIds: [],
    expectedRedactionCount: 0,
  });

  // Simulate gateway restart with a brand-new PostgresSessionRecorder instance
  const recorder2 = new PostgresSessionRecorder(pool);
  const recovered = await recorder2.get('sess-restart');
  assert.ok(recovered);
  assert.equal(recovered.agentId, 'notes-agent');
  assert.equal(recovered.events.length, 2);
  assert.equal(recovered.events[0].index, 0);
  assert.equal(recovered.events[1].index, 1);

  const serialized = JSON.stringify(recovered);
  assert.equal(serialized.includes(secret), false);
  assert.equal(serialized.includes('live-bearer-should-not-persist-12345'), false);
  assert.equal(serialized.includes('pw-secret'), false);
  assert.equal(serialized.includes('raw-meta-token'), false);

  // Cross-agent append to existing session is refused with typed SessionOwnershipError
  await assert.rejects(
    () =>
      recorder2.recordEvent({
        sessionId: 'sess-restart',
        agentId: 'attacker-agent',
        serverId: 'notes',
        toolName: 'search',
        args: { query: 'x' },
        expectedDecision: 'allowed',
        expectedGuardrailRuleIds: [],
        expectedRedactionCount: 0,
      }),
    (err) => {
      assert.ok(err instanceof SessionOwnershipError);
      assert.equal(err.code, 'SESSION_OWNERSHIP_CONFLICT');
      assert.equal(err.statusCode, 403);
      assert.equal(err.ownerAgentId, 'notes-agent');
      assert.equal(err.requesterAgentId, 'attacker-agent');
      assert.equal(err.message.includes('notes-agent'), false);
      return true;
    }
  );
  await assert.rejects(
    () => recorder2.assertSessionOwner('sess-restart', 'attacker-agent'),
    (err) => err instanceof SessionOwnershipError && err.statusCode === 403
  );
});

test('PostgresSessionRecorder: concurrent writes preserve all events with contiguous ordering (mocked pg)', async () => {
  const pool = createMockSessionPool();
  const recorder = new PostgresSessionRecorder(pool);

  await Promise.all(
    Array.from({ length: 10 }, (_, i) =>
      recorder.recordEvent({
        sessionId: 'sess-conc',
        agentId: 'notes-agent',
        serverId: 'notes',
        toolName: 'search',
        args: { query: `q-${i}` },
        expectedDecision: 'allowed',
        expectedGuardrailRuleIds: [],
        expectedRedactionCount: 0,
      })
    )
  );

  const trace = await recorder.get('sess-conc');
  assert.equal(trace.events.length, 10);
  assert.deepEqual(
    trace.events.map((e) => e.index),
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
  );
});

test('PostgresSessionRecorder: pagination, filtering, DB error rollback, and audit chain isolation (mocked pg)', async () => {
  const pool = createMockSessionPool();
  const recorder = new PostgresSessionRecorder(pool);
  const auditStore = new InMemoryAuditStore();

  for (let i = 0; i < 3; i += 1) {
    await recorder.recordEvent({
      sessionId: `sess-a-${i}`,
      agentId: 'agent-a',
      serverId: 'notes',
      toolName: 'search',
      args: { query: 'ok' },
      expectedDecision: 'allowed',
      expectedGuardrailRuleIds: [],
      expectedRedactionCount: 0,
    });
  }
  await recorder.recordEvent({
    sessionId: 'sess-b-0',
    agentId: 'agent-b',
    serverId: 'notes',
    toolName: 'search',
    args: { query: 'ok' },
    expectedDecision: 'allowed',
    expectedGuardrailRuleIds: [],
    expectedRedactionCount: 0,
  });

  const page = await recorder.list({ agentId: 'agent-a', limit: 2, offset: 0 });
  assert.equal(page.length, 2);
  assert.ok(page.every((s) => s.agentId === 'agent-a'));

  const page2 = await recorder.list({ agentId: 'agent-a', limit: 2, offset: 2 });
  assert.equal(page2.length, 1);

  // Trigger simulated DB error during gateway.handleToolCall -> rolls back, never corrupts audit chain
  pool.setFailNextUpdate(true);
  const gateway = new SecurityGateway({
    policyEngine: new PolicyEngine(policy),
    auditStore,
    sessionRecorder: recorder,
  });
  await assert.rejects(
    () =>
      gateway.handleToolCall({
        sessionId: 'sess-fail',
        agentId: 'notes-agent',
        serverId: 'notes',
        toolName: 'search',
        args: { query: 'boom' },
      }),
    /simulated database write failure/
  );
  assert.ok(pool.getRollbacks() >= 1);
  assert.equal(verifyAuditChain(await auditStore.allOrdered()).valid, true);
});

test('createRuntimeStores wires PostgresSessionRecorder when DATABASE_URL is configured (mocked pg)', async () => {
  const pool = createMockSessionPool();
  const stores = await createRuntimeStores(
    loadConfig({ NODE_ENV: 'development', DATABASE_URL: 'postgres://u:p@localhost/db' }),
    { pgFactory: async () => pool }
  );
  try {
    assert.equal(stores.backends.sessionRecorder, 'postgres');
    assert.ok(stores.sessionRecorder instanceof PostgresSessionRecorder);
  } finally {
    await stores.close();
  }
});

test('Admin-authenticated GET /api/sessions and GET /api/sessions/:id inspect paginated traces and replay works', async () => {
  const pool = createMockSessionPool();
  const sessionRecorder = new PostgresSessionRecorder(pool);
  const auditStore = new InMemoryAuditStore();
  const policyEngine = new PolicyEngine(policy);
  const authenticator = createAuthenticatorFromMaps({
    agents: { 'notes-agent': 'agent-token-trace-123456' },
    admins: { alice: 'admin-token-trace-123456' },
  });
  const gateway = new SecurityGateway({
    policyEngine,
    auditStore,
    sessionRecorder,
    defaultUpstreamExecutor: async () => ({ count: 1, notes: [{ id: 'note-1' }] }),
  });
  const server = createGatewayServer({
    config: {
      nodeEnv: 'test',
      isProduction: false,
      allowInsecureDevAuth: false,
      requirePersistence: false,
      allowedOrigins: [],
      upstreamMode: 'mock',
    },
    policy,
    policyEngine,
    authenticator,
    auditStore,
    approvalInbox: new ApprovalInbox(),
    sessionRecorder,
    gateway,
  });

  // Record 2 calls via /mcp/call
  for (const q of ['onboarding', 'planning']) {
    const r = await dispatchHttp(server, '/mcp/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer agent-token-trace-123456' },
      body: { sessionId: 'sess-api-1', serverId: 'notes', toolName: 'search', args: { query: q } },
    });
    assert.equal(r.status, 200);
  }

  // Unauthenticated & agent token denied on /api/sessions and /api/sessions/:id
  assert.equal((await dispatchHttp(server, '/api/sessions')).status, 401);
  assert.equal(
    (
      await dispatchHttp(server, '/api/sessions/sess-api-1', {
        headers: { Authorization: 'Bearer agent-token-trace-123456' },
      })
    ).status,
    401
  );

  // Admin can list & inspect paginated events
  const listRes = await dispatchHttp(server, '/api/sessions?limit=10&offset=0&agentId=notes-agent', {
    headers: { Authorization: 'Bearer admin-token-trace-123456' },
  });
  assert.equal(listRes.status, 200);
  const listBody = await listRes.json();
  assert.equal(listBody.sessions.length, 1);
  assert.equal(listBody.sessions[0].eventCount, 2);
  assert.equal(listBody.total, 1);
  assert.equal(listBody.hasMore, false);
  assert.ok(listBody.sessions[0].lastActivityAt);

  // Substring search filters work and escape SQL LIKE wildcards safely
  const searchHit = await dispatchHttp(server, '/api/sessions?sessionQuery=api-1&agentQuery=notes', {
    headers: { Authorization: 'Bearer admin-token-trace-123456' },
  });
  assert.equal(searchHit.status, 200);
  assert.equal((await searchHit.json()).sessions.length, 1);

  const wildcardMiss = await dispatchHttp(server, '/api/sessions?sessionQuery=%25', {
    headers: { Authorization: 'Bearer admin-token-trace-123456' },
  });
  assert.equal(wildcardMiss.status, 200);
  assert.equal((await wildcardMiss.json()).sessions.length, 0);

  // SQLi payloads and extreme pagination offsets never trigger HTTP 500
  const sqliRes = await dispatchHttp(
    server,
    `/api/sessions?sessionQuery=${encodeURIComponent("' OR 1=1 --")}&agentQuery=${encodeURIComponent("'; DROP TABLE session_traces; --")}`,
    { headers: { Authorization: 'Bearer admin-token-trace-123456' } }
  );
  assert.equal(sqliRes.status, 200);
  assert.equal((await sqliRes.json()).total, 0);

  const hugeOffsetRes = await dispatchHttp(server, '/api/sessions?limit=2&offset=1e20', {
    headers: { Authorization: 'Bearer admin-token-trace-123456' },
  });
  assert.equal(hugeOffsetRes.status, 200);
  const hugeOffsetBody = await hugeOffsetRes.json();
  assert.equal(hugeOffsetBody.offset, 1_000_000);
  assert.equal(hugeOffsetBody.sessions.length, 0);

  const nullByteRes = await dispatchHttp(server, '/api/sessions?sessionQuery=test%00null', {
    headers: { Authorization: 'Bearer admin-token-trace-123456' },
  });
  assert.equal(nullByteRes.status, 400);

  const detailRes = await dispatchHttp(server, '/api/sessions/sess-api-1?eventsLimit=1&eventsOffset=1', {
    headers: { Authorization: 'Bearer admin-token-trace-123456' },
  });
  assert.equal(detailRes.status, 200);
  const detailBody = await detailRes.json();
  assert.equal(detailBody.eventCount, 2);
  assert.equal(detailBody.events.length, 1);
  assert.equal(detailBody.events[0].index, 1);
  assert.ok(detailBody.events[0].timestamp);
  assert.equal(typeof detailBody.events[0].latencyMs, 'number');
  assert.equal(typeof detailBody.events[0].riskLevel, 'string');

  const hugeEvOffsetRes = await dispatchHttp(
    server,
    '/api/sessions/sess-api-1?eventsLimit=25&eventsOffset=1e20',
    { headers: { Authorization: 'Bearer admin-token-trace-123456' } }
  );
  assert.equal(hugeEvOffsetRes.status, 200);
  assert.equal((await hugeEvOffsetRes.json()).eventsOffset, 1_000_000);

  // Missing session -> 404; malformed ID -> 400
  assert.equal(
    (
      await dispatchHttp(server, '/api/sessions/missing-id', {
        headers: { Authorization: 'Bearer admin-token-trace-123456' },
      })
    ).status,
    404
  );
  assert.equal(
    (
      await dispatchHttp(server, '/api/sessions/%E0%A4%A', {
        headers: { Authorization: 'Bearer admin-token-trace-123456' },
      })
    ).status,
    400
  );

  // Unauthenticated & agent tokens denied on replay endpoint as well
  assert.equal(
    (await dispatchHttp(server, '/api/sessions/sess-api-1/replay', { method: 'POST' })).status,
    401
  );
  assert.equal(
    (
      await dispatchHttp(server, '/api/sessions/sess-api-1/replay', {
        method: 'POST',
        headers: { Authorization: 'Bearer agent-token-trace-123456' },
      })
    ).status,
    401
  );

  // Replay works with async PostgresSessionRecorder
  const replayRes = await dispatchHttp(server, '/api/sessions/sess-api-1/replay', {
    method: 'POST',
    headers: { Authorization: 'Bearer admin-token-trace-123456' },
  });
  assert.equal(replayRes.status, 200);
  assert.equal((await replayRes.json()).passed, true);

  // In-memory SessionRecorder cross-agent guard throws typed SessionOwnershipError
  const mem = new SessionRecorder();
  mem.recordEvent({
    sessionId: 'm1',
    agentId: 'a1',
    serverId: 'notes',
    toolName: 'search',
    args: {},
    expectedDecision: 'allowed',
    expectedGuardrailRuleIds: [],
    expectedRedactionCount: 0,
  });
  assert.throws(
    () =>
      mem.recordEvent({
        sessionId: 'm1',
        agentId: 'a2',
        serverId: 'notes',
        toolName: 'search',
        args: {},
        expectedDecision: 'allowed',
        expectedGuardrailRuleIds: [],
        expectedRedactionCount: 0,
      }),
    (err) => {
      assert.ok(err instanceof SessionOwnershipError);
      assert.equal(err.code, 'SESSION_OWNERSHIP_CONFLICT');
      assert.equal(err.statusCode, 403);
      assert.equal(err.message.includes('a1'), false);
      return true;
    }
  );
  assert.throws(
    () => mem.assertSessionOwner('m1', 'a2'),
    (err) => err instanceof SessionOwnershipError && err.statusCode === 403
  );
  assert.doesNotThrow(() => mem.assertSessionOwner('m1', 'a1'));
  assert.doesNotThrow(() => mem.assertSessionOwner('new-session', 'a2'));
});

test('POST /mcp/call returns HTTP 403 on cross-agent session write without polluting audit or traces', async () => {
  const pool = createMockSessionPool();
  const sessionRecorder = new PostgresSessionRecorder(pool);
  const auditStore = new InMemoryAuditStore();
  const policyEngine = new PolicyEngine(policy);
  const authenticator = createAuthenticatorFromMaps({
    agents: {
      'notes-agent': 'agent-a-token-ownership-123456',
      'other-agent': 'agent-b-token-ownership-123456',
    },
    admins: { alice: 'admin-token-ownership-123456' },
  });

  let upstreamCalls = 0;
  const gateway = new SecurityGateway({
    policyEngine,
    auditStore,
    sessionRecorder,
    defaultUpstreamExecutor: async () => {
      upstreamCalls += 1;
      return { count: 1, notes: [{ id: 'note-1' }] };
    },
  });
  const server = createGatewayServer({
    config: {
      nodeEnv: 'test',
      isProduction: false,
      allowInsecureDevAuth: false,
      requirePersistence: false,
      allowedOrigins: [],
      upstreamMode: 'mock',
    },
    policy,
    policyEngine,
    authenticator,
    auditStore,
    approvalInbox: new ApprovalInbox(),
    sessionRecorder,
    gateway,
  });

  // Agent A creates the session
  const first = await dispatchHttp(server, '/mcp/call', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer agent-a-token-ownership-123456' },
    body: { sessionId: 'sess-owned-by-a', serverId: 'notes', toolName: 'search', args: { query: 'private' } },
  });
  assert.equal(first.status, 200);
  assert.equal(upstreamCalls, 1);

  const auditCountBefore = (await auditStore.allOrdered()).length;
  const traceBefore = await sessionRecorder.get('sess-owned-by-a');
  assert.equal(traceBefore.events.length, 1);

  // Agent B attempts to write into Agent A's session -> HTTP 403, zero audit/trace pollution, zero upstream calls
  const hijack = await dispatchHttp(server, '/mcp/call', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer agent-b-token-ownership-123456' },
    body: { sessionId: 'sess-owned-by-a', serverId: 'notes', toolName: 'search', args: { query: 'inject' } },
  });
  assert.equal(hijack.status, 403);
  const hijackBody = await hijack.json();
  assert.match(hijackBody.error, /owned by a different agent/i);
  assert.equal(hijackBody.error.includes('notes-agent'), false);

  assert.equal(upstreamCalls, 1);
  const auditAfter = await auditStore.allOrdered();
  assert.equal(auditAfter.length, auditCountBefore);
  assert.equal(auditAfter.some((e) => e.agentId === 'other-agent'), false);

  const traceAfter = await sessionRecorder.get('sess-owned-by-a');
  assert.equal(traceAfter.agentId, 'notes-agent');
  assert.equal(traceAfter.events.length, 1);
  assert.equal(verifyAuditChain(auditAfter).valid, true);
});

test('Atomic first-write session ownership claim prevents concurrent cross-agent race and losing audit writes', async () => {
  const basePool = createMockSessionPool();

  // Deterministically hold Agent A right after its INSERT (before COMMIT) so Agent B
  // arrives concurrently against the exact same brand-new sessionId.
  let signalAInserted;
  const aInserted = new Promise((resolve) => {
    signalAInserted = resolve;
  });
  let releaseACommit;
  const allowACommit = new Promise((resolve) => {
    releaseACommit = resolve;
  });
  let heldOnce = false;
  let bSawInsert = false;

  const racingPool = {
    query: (...args) => basePool.query(...args),
    end: () => basePool.end(),
    async connect() {
      const client = await basePool.connect();
      let isAgentA = false;
      return {
        async query(sql, params = []) {
          if (sql.includes('INSERT INTO session_traces') && params[1] === 'race-sess-1') {
            if (params[2] === 'notes-agent' && !heldOnce) {
              isAgentA = true;
              heldOnce = true;
              const res = await client.query(sql, params);
              signalAInserted();
              await allowACommit;
              return res;
            }
            if (params[2] === 'other-agent') {
              bSawInsert = true;
            }
          }
          if (isAgentA && sql === 'COMMIT') {
            isAgentA = false;
            return client.query(sql, params);
          }
          return client.query(sql, params);
        },
        release: () => client.release(),
      };
    },
  };

  const sessionRecorder = new PostgresSessionRecorder(racingPool);
  const auditStore = new InMemoryAuditStore();
  const basePolicyEngine = new PolicyEngine(policy);
  const rateLimitAgents = [];
  const policyAgents = [];
  const upstreamAgents = [];

  const spyPolicyEngine = {
    evaluate(req) {
      policyAgents.push(req.agentId);
      return basePolicyEngine.evaluate(req);
    },
  };
  const spyRateLimiter = {
    async check(key) {
      rateLimitAgents.push(key.split(':')[0]);
      return { allowed: true, remaining: 99, retryAfterMs: 0 };
    },
  };

  const authenticator = createAuthenticatorFromMaps({
    agents: {
      'notes-agent': 'race-agent-a-token-123456',
      'other-agent': 'race-agent-b-token-123456',
    },
    admins: { alice: 'race-admin-token-123456' },
  });

  const gateway = new SecurityGateway({
    policyEngine: /** @type {any} */ (spyPolicyEngine),
    rateLimiter: /** @type {any} */ (spyRateLimiter),
    auditStore,
    sessionRecorder,
    defaultUpstreamExecutor: async (req) => {
      upstreamAgents.push(req.agentId);
      return { ok: true, count: 0, notes: [] };
    },
  });

  const server = createGatewayServer({
    config: {
      nodeEnv: 'test',
      isProduction: false,
      allowInsecureDevAuth: false,
      requirePersistence: false,
      allowedOrigins: [],
      upstreamMode: 'mock',
    },
    policy,
    policyEngine: /** @type {any} */ (spyPolicyEngine),
    authenticator,
    auditStore,
    approvalInbox: new ApprovalInbox(),
    sessionRecorder,
    gateway,
  });

  const reqA = dispatchHttp(server, '/mcp/call', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer race-agent-a-token-123456' },
    body: { sessionId: 'race-sess-1', serverId: 'notes', toolName: 'search', args: { query: 'first' } },
  });

  // Wait until Agent A has inserted uncommitted row and holds the PK lock.
  await aInserted;

  // Launch Agent B concurrently against the exact same brand-new sessionId.
  const reqB = dispatchHttp(server, '/mcp/call', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer race-agent-b-token-123456' },
    body: { sessionId: 'race-sess-1', serverId: 'notes', toolName: 'search', args: { query: 'hijack' } },
  });

  // Give microtasks a tick so Agent B enters INSERT and blocks on Agent A's PK lock.
  await new Promise((resolve) => setTimeout(resolve, 25));
  assert.equal(bSawInsert, true);
  // While Agent A is still uncommitted, Agent B must NOT have progressed to rate limit, policy, upstream, or audit!
  assert.deepEqual(rateLimitAgents, []);
  assert.deepEqual(policyAgents, []);
  assert.deepEqual(upstreamAgents, []);
  assert.equal((await auditStore.allOrdered()).length, 0);

  // Release Agent A to commit its ownership claim.
  releaseACommit();
  const [resA, resB] = await Promise.all([reqA, reqB]);

  assert.equal(resA.status, 200);
  assert.equal(resB.status, 403);
  const bodyB = await resB.json();
  assert.match(bodyB.error, /owned by a different agent/i);
  assert.equal(bodyB.error.includes('notes-agent'), false);

  // Losing agent MUST NOT have hit rate limiter, policy, upstream, audit, or session trace.
  assert.deepEqual(rateLimitAgents, ['notes-agent']);
  assert.deepEqual(policyAgents, ['notes-agent']);
  assert.deepEqual(upstreamAgents, ['notes-agent']);

  const allAudit = await auditStore.allOrdered();
  assert.equal(allAudit.length, 1);
  assert.equal(allAudit[0].agentId, 'notes-agent');
  assert.equal(verifyAuditChain(allAudit).valid, true);

  const trace = await sessionRecorder.get('race-sess-1');
  assert.ok(trace);
  assert.equal(trace.agentId, 'notes-agent');
  assert.equal(trace.events.length, 1);
  assert.equal(trace.events[0].index, 0);

  // Verify legitimate concurrent first writes from the SAME agent all succeed.
  const sameAgentCalls = await Promise.all(
    Array.from({ length: 5 }, (_, i) =>
      dispatchHttp(server, '/mcp/call', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer race-agent-a-token-123456' },
        body: { sessionId: 'same-agent-first-race', serverId: 'notes', toolName: 'search', args: { query: `ok-${i}` } },
      })
    )
  );
  assert.ok(sameAgentCalls.every((r) => r.status === 200));
  const sameTrace = await sessionRecorder.get('same-agent-first-race');
  assert.equal(sameTrace.agentId, 'notes-agent');
  assert.equal(sameTrace.events.length, 5);
  assert.deepEqual(sameTrace.events.map((e) => e.index), [0, 1, 2, 3, 4]);
});
