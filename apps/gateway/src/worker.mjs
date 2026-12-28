import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { loadConfig, validateConfig } from './config.mjs';
import { createRuntimeStores } from './stores.mjs';
import { WebhookDeliveryWorker } from './webhooks.mjs';
import { AuditCheckpointWorker } from './audit-checkpoints.mjs';

/**
 * Dedicated background worker process for webhook delivery and Ed25519 audit checkpoint signing.
 * Separating workers from stateless HTTP gateway replicas avoids duplicate signing/delivery loops
 * when running `gateway` behind a reverse proxy or load balancer.
 */
async function startWorker() {
  const config = loadConfig();
  validateConfig(config);
  const stores = await createRuntimeStores(config);

  const webhookWorker = new WebhookDeliveryWorker({
    webhookStore: stores.webhookStore,
    intervalMs: config.webhookWorkerIntervalMs,
    timeoutMs: config.webhookTimeoutMs,
    ssrfAllowlist: config.ssrfAllowlistHosts || [],
    allowHttp: !config.isProduction,
    onError: (err, tenantId) => {
      console.error(
        JSON.stringify({
          level: 'error',
          msg: 'webhook_worker_error',
          tenantId: tenantId || null,
          error: err instanceof Error ? err.message : 'unknown error',
        })
      );
    },
  });
  webhookWorker.start();

  const checkpointWorker = stores.checkpointSigner?.canSign
    ? new AuditCheckpointWorker({
        checkpointStore: stores.checkpointStore,
        auditStore: stores.auditStore,
        signer: stores.checkpointSigner,
        intervalMs: config.auditCheckpointIntervalMs,
        onError: (err, tenantId) => {
          console.error(
            JSON.stringify({
              level: 'error',
              msg: 'audit_checkpoint_worker_error',
              tenantId: tenantId || null,
              error: err instanceof Error ? err.message : 'unknown error',
            })
          );
        },
      })
    : null;
  checkpointWorker?.start();

  const healthPort = Number(process.env.WORKER_HEALTH_PORT || 8081);
  const healthServer = http.createServer((req, res) => {
    if (req.url === '/healthz' || req.url === '/readyz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'ok',
          role: 'worker',
          webhooks: true,
          checkpoints: Boolean(checkpointWorker),
        })
      );
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });
  await new Promise((resolve) => {
    healthServer.listen(healthPort, '127.0.0.1', () => resolve(undefined));
  });

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    const forceTimer = setTimeout(() => process.exit(1), 10_000);
    forceTimer.unref?.();
    await webhookWorker.stop().catch(() => {});
    await checkpointWorker?.stop().catch(() => {});
    await new Promise((resolve) => {
      healthServer.close(() => resolve(undefined));
    });
    await stores.close().catch(() => {});
    clearTimeout(forceTimer);
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startWorker().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
