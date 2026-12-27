import pino from 'pino';

/**
 * Structured JSON logger with strict secret redaction.
 * Never logs Authorization headers, bearer tokens, API keys, passwords, or secrets.
 * @param {{ level?: string; enabled?: boolean }} [options]
 */
export function createLogger(options = {}) {
  return pino({
    level: options.level || process.env.LOG_LEVEL || 'info',
    enabled: options.enabled !== undefined ? options.enabled : process.env.NODE_ENV !== 'test',
    base: { service: 'nexora-guard-gateway' },
    redact: {
      paths: [
        'req.headers.authorization',
        'req.headers.cookie',
        'req.headers["x-api-key"]',
        'headers.authorization',
        '*.authorization',
        '*.authToken',
        '*.token',
        '*.apiKey',
        '*.password',
        '*.secret',
        '*.keyHash',
        '*.tokenHash',
        '*.databaseUrl',
        '*.redisUrl',
      ],
      censor: '[REDACTED]',
    },
  });
}
