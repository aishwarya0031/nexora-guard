import { Counter, Gauge, Histogram, Registry } from 'prom-client';

/**
 * Creates an isolated Prometheus metrics registry per gateway instance.
 * Metric names follow the `ng_*` NEXORA GUARD convention.
 * @param {{ getPoolStats?: () => { total: number; idle: number; waiting: number } | null }} [options]
 */
export function createMetricsRegistry(options = {}) {
  const register = new Registry();

  const toolCallsTotal = new Counter({
    name: 'ng_tool_calls_total',
    help: 'Total number of MCP tool calls processed by NEXORA GUARD',
    labelNames: ['decision'],
    registers: [register],
  });

  const gatewayLatencySeconds = new Histogram({
    name: 'ng_gateway_latency_seconds',
    help: 'End-to-end gateway interception latency in seconds',
    buckets: [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5],
    registers: [register],
  });

  const auditAppendSeconds = new Histogram({
    name: 'ng_audit_append_seconds',
    help: 'Latency to append an entry to the tamper-evident audit store',
    buckets: [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1],
    registers: [register],
  });

  const dbPoolTotal = new Gauge({
    name: 'ng_db_pool_total',
    help: 'Total clients in the PostgreSQL connection pool',
    registers: [register],
    collect() {
      const s = options.getPoolStats?.();
      this.set(s ? s.total : 0);
    },
  });

  const dbPoolIdle = new Gauge({
    name: 'ng_db_pool_idle',
    help: 'Idle clients in the PostgreSQL connection pool',
    registers: [register],
    collect() {
      const s = options.getPoolStats?.();
      this.set(s ? s.idle : 0);
    },
  });

  const dbPoolWaiting = new Gauge({
    name: 'ng_db_pool_waiting',
    help: 'Requests waiting for a PostgreSQL pool connection',
    registers: [register],
    collect() {
      const s = options.getPoolStats?.();
      this.set(s ? s.waiting : 0);
    },
  });

  const redisErrorsTotal = new Counter({
    name: 'ng_redis_errors_total',
    help: 'Total Redis operation errors observed by the gateway',
    registers: [register],
  });

  const rateLimitedTotal = new Counter({
    name: 'ng_rate_limited_total',
    help: 'Total requests rejected by sliding-window rate limiting',
    registers: [register],
  });

  const auditCheckpointPersistFailuresTotal = new Counter({
    name: 'ng_audit_checkpoint_persist_failures_total',
    help: 'Total failures persisting per-tenant audit verification checkpoints',
    registers: [register],
  });

  return {
    register,
    toolCallsTotal,
    gatewayLatencySeconds,
    auditAppendSeconds,
    dbPoolTotal,
    dbPoolIdle,
    dbPoolWaiting,
    redisErrorsTotal,
    rateLimitedTotal,
    auditCheckpointPersistFailuresTotal,
  };
}
