# NEXORA GUARD — Performance Benchmarks

> **Honesty disclaimer:** Every number below was actually measured on the listed hardware and software versions. In-process results and local Docker Desktop results are clearly separated from cloud deployments (which have **not** been benchmarked yet).

## Environment (Phase 0 Live Benchmark)

- **Hardware:** Apple M1 (`darwin arm64`, 8 CPUs, 8 GB RAM)
- **Runtime:** Node.js `v20.17.0`
- **Database:** PostgreSQL `16.16` (`postgres:16-alpine`, disposable container, connected as least-privilege role `nexora_app`)
- **Cache / Pub-Sub:** Redis `7.4.12` (`redis:7-alpine`, disposable container)
- **Load Generator:** `autocannon` (`v9.0.0`, 20 connections, 10s duration)
- **Command:** `node scripts/benchmark-gateway.mjs --live` and `LIVE_INFRA_TEST=1 node --test tests/integration/live-infra.test.mjs`

## Before (v1.0.0) vs. After (Phase 0 Foundations)

| Workload | Before (v1.0.0) | After (Phase 0) | Improvement |
| --- | --- | --- | --- |
| Agent auth lookup (5,000 agents, cold DB) | `p50 = 25 ms` (full `registry.list()` scan per request) | `p50 = 0.431 ms`, `p95 = 2.299 ms`, `p99 = 6.415 ms` (indexed `key_prefix` + HMAC-SHA256) | **~58x faster p50** |
| Agent auth lookup (warm 30s LRU cache) | N/A (no cache) | `p50 = 0.002 ms`, `p95 = 0.003 ms`, `p99 = 0.004 ms` | In-memory fast path with Redis pub/sub invalidation |
| `session_events` append latency (event 1 -> 1,000/2,000) | `3.9 ms` (event 1), `30 ms` (event 500), `109 ms` (event 1,000) — O(N) JSONB array rewrite | `p50 = 1.55 ms`, `p95_first100 = 3.02 ms`, `p95_last100 = 2.60 ms`, `p99 = 5.35 ms` (`ratio = 0.86x` over 2,000 events) — O(1) insert | **~42x faster p95 at scale**, flat O(1) |
| Audit chain verification (`/api/audit/verify`) | Unbounded `SELECT * FROM audit_logs` into RAM | Keyset-paginated batches (`batchSize = 500`): **5,231 entries verified in `101.4 ms`** (`valid: true`) | Bounded constant memory |
| Cross-replica policy propagation | Reloaded only on the replica handling the write | Redis pub/sub `ng:policy:changed` + 30s poll fallback: **converged in `27.6 ms`** | Target `< 2,000 ms` met |

## Live End-to-End `POST /mcp/call` Throughput (`autocannon`)

Full Fastify pipeline: `ngk_live_*` agent authentication (5,000 seeded agents) → Redis Lua sliding-window rate limit → `PolicyEngine` → inbound guardrails → mock upstream execution → outbound guardrails/redaction → PostgreSQL `audit_logs` hash-chain append → PostgreSQL `session_events` O(1) append.

| Metric | Measured Value |
| --- | --- |
| Connections | `20` |
| Duration | `10 s` |
| Total requests | `5,224` (`5,224` HTTP 200, `0` non-2xx, `0` errors) |
| Avg throughput | **`474.91 req/s`** |
| Latency `p50` | **`39 ms`** |
| Latency `p95` (`p97.5` bucket in autocannon) | **`64 ms`** |
| Latency `p99` | **`92 ms`** |
| Latency `max` | `156 ms` |
| Streaming audit verify after load (`5,231` entries) | `valid: true`, **`101.4 ms`** |

> **Known bottleneck (addressed in Phase 1):** `PostgresAuditStore.append()` still holds a single global `pg_advisory_xact_lock(741852963)` across all audit writes. That serializes multi-tenant throughput at ~475 req/s on one local Postgres instance. Phase 1 (`phase1/multitenancy`) replaces this with per-tenant `audit_chain_heads` row locks (`SELECT ... FOR UPDATE`).

## In-Process Eval Latency (`npm run eval`)

In-memory stores, mock upstream, Node `v20.17.0` (CPU/policy/redaction/hashing overhead only — no network, Postgres, or Redis):

- `p50`: `0.089 ms`
- `p95`: `1.554 ms`
- `p99`: `5.876 ms`

## Not Yet Verified

- Cloud deployment latency (RDS PostgreSQL + ElastiCache Redis + ALB across AZs).
- Sustained multi-replica load tests (2+ gateway containers behind Caddy/ALB). A ready-to-run k6 script is provided at [scripts/loadtest-k6.js](../scripts/loadtest-k6.js), but `k6` is **not** installed locally so no k6 numbers are claimed or fabricated.
- Very large audit chains (1M+ rows) streaming verification time.
