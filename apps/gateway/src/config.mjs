import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseCredentialMap, sha256Digest } from './auth.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const defaultPolicyPath = path.resolve(__dirname, '../policy.example.json');

const WEAK_PLACEHOLDER_TOKENS = new Set([
  'dev-admin-token',
  'dev-agent-token',
  'changeme',
  'change-me',
  'change-me-in-prod',
  'admin',
  'secret',
  'password',
  'test',
]);

const MIN_PROD_TOKEN_LENGTH = 16;

/**
 * Loads runtime configuration from environment variables.
 */
export function loadConfig(env = process.env) {
  const nodeEnv = String(env.NODE_ENV || env.GATEWAY_ENV || 'development').trim().toLowerCase();
  const isProduction = nodeEnv === 'production';

  const adminCredentials = [
    ...parseCredentialMap(env.GATEWAY_ADMIN_TOKENS, 'GATEWAY_ADMIN_TOKENS'),
    ...parseCredentialMap(env.GATEWAY_ADMIN_TOKEN_HASHES, 'GATEWAY_ADMIN_TOKEN_HASHES', { isHash: true }),
  ];

  // Backward-compatible single admin token mapped to principal id 'admin'
  const legacyAdminToken = String(env.GATEWAY_ADMIN_TOKEN || '').trim();
  if (legacyAdminToken) {
    adminCredentials.push({
      id: 'admin',
      digest: sha256Digest(legacyAdminToken),
      authMethod: 'bearer_token',
      rawLength: legacyAdminToken.length,
    });
  }

  const agentCredentials = [
    ...parseCredentialMap(env.GATEWAY_AGENT_TOKENS, 'GATEWAY_AGENT_TOKENS'),
    ...parseCredentialMap(env.GATEWAY_AGENT_TOKEN_HASHES, 'GATEWAY_AGENT_TOKEN_HASHES', { isHash: true }),
  ];

  return {
    nodeEnv,
    isProduction,
    port: Number(env.PORT || 8080),
    host: env.HOST || '127.0.0.1',
    policyPath: env.POLICY_PATH || defaultPolicyPath,
    databaseUrl: String(env.DATABASE_URL || '').trim(),
    redisUrl: String(env.REDIS_URL || '').trim(),
    auditFilePath: String(env.AUDIT_FILE_PATH || '').trim(),
    approvalTtlMs: Number(env.APPROVAL_TTL_MS || 5 * 60 * 1000),
    // Retain raw presence check only; never expose credentials in responses or logs.
    adminCredentials,
    agentCredentials,
    allowInsecureDevAuth: env.ALLOW_INSECURE_DEV_AUTH === 'true',
    requirePersistence: env.REQUIRE_PERSISTENCE === 'true' || isProduction,
    allowedOrigins: (env.ALLOWED_ORIGINS || 'http://localhost:5173,http://127.0.0.1:5173')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    upstreamMode: env.UPSTREAM_MODE || 'mock',
  };
}

/**
 * Validates security-critical configuration before binding the server socket.
 * Fails closed on startup in production when required credentials or persistence are missing.
 * @param {ReturnType<typeof loadConfig>} config
 * @param {NodeJS.ProcessEnv} [env]
 */
export function validateConfig(config, env = process.env) {
  const errors = [];

  if (!Number.isInteger(config.port) || config.port < 0 || config.port > 65535) {
    errors.push(`Invalid PORT: ${config.port}`);
  }
  if (!Number.isFinite(config.approvalTtlMs) || config.approvalTtlMs <= 0) {
    errors.push(`Invalid APPROVAL_TTL_MS: ${config.approvalTtlMs}`);
  }

  if (config.isProduction) {
    if (config.allowInsecureDevAuth) {
      errors.push('ALLOW_INSECURE_DEV_AUTH cannot be enabled in production');
    }
    if (config.adminCredentials.length === 0) {
      errors.push(
        'Missing mandatory admin credentials in production. Set GATEWAY_ADMIN_TOKENS, GATEWAY_ADMIN_TOKEN_HASHES, or GATEWAY_ADMIN_TOKEN.'
      );
    }
    if (config.agentCredentials.length === 0) {
      errors.push(
        'Missing mandatory agent credentials in production. Set GATEWAY_AGENT_TOKENS or GATEWAY_AGENT_TOKEN_HASHES.'
      );
    }
    if (config.allowedOrigins.includes('*')) {
      errors.push('Wildcard ALLOWED_ORIGINS (*) is not allowed in production');
    }

    // Reject short or known placeholder plaintext tokens in production
    for (const cred of config.adminCredentials) {
      if (cred.authMethod === 'bearer_token' && (cred.rawLength ?? 0) < MIN_PROD_TOKEN_LENGTH) {
        errors.push(
          `Admin credential for '${cred.id}' is too short for production (minimum ${MIN_PROD_TOKEN_LENGTH} chars).`
        );
      }
    }
    for (const cred of config.agentCredentials) {
      if (cred.authMethod === 'bearer_token' && (cred.rawLength ?? 0) < MIN_PROD_TOKEN_LENGTH) {
        errors.push(
          `Agent credential for '${cred.id}' is too short for production (minimum ${MIN_PROD_TOKEN_LENGTH} chars).`
        );
      }
    }

    const legacyAdmin = String(env.GATEWAY_ADMIN_TOKEN || '').trim().toLowerCase();
    if (legacyAdmin && WEAK_PLACEHOLDER_TOKENS.has(legacyAdmin)) {
      errors.push('GATEWAY_ADMIN_TOKEN uses a known placeholder value; rotate before running in production.');
    }
    for (const [envName, creds] of [
      ['GATEWAY_ADMIN_TOKENS', config.adminCredentials],
      ['GATEWAY_AGENT_TOKENS', config.agentCredentials],
    ]) {
      if (!env[envName]) continue;
      const rawMap = JSON.parse(env[envName]);
      for (const [id, tok] of Object.entries(rawMap)) {
        if (typeof tok === 'string' && WEAK_PLACEHOLDER_TOKENS.has(tok.trim().toLowerCase())) {
          errors.push(`${envName} entry '${id}' uses a known placeholder token.`);
        }
      }
      // Keep reference used for linter clarity
      void creds;
    }
  }

  if (config.requirePersistence) {
    if (!config.databaseUrl) {
      errors.push('DATABASE_URL is required when running in production or with REQUIRE_PERSISTENCE=true.');
    }
    if (!config.redisUrl) {
      errors.push('REDIS_URL is required when running in production or with REQUIRE_PERSISTENCE=true.');
    }
  }

  if (errors.length > 0) {
    throw new Error(`Gateway startup configuration error:\n- ${errors.join('\n- ')}`);
  }
}

/**
 * Loads a JSON policy document from disk.
 * @param {string} policyPath
 * @returns {import('./types.d.ts').PolicyConfig}
 */
export function loadPolicyFromFile(policyPath) {
  const raw = fs.readFileSync(policyPath, 'utf8');
  return JSON.parse(raw);
}
