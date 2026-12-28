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
const SAFE_SERVER_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;
const FORBIDDEN_ENV_FORWARD_RE =
  /^(GATEWAY_|DATABASE_URL$|REDIS_URL$|POSTGRES_|ALLOW_INSECURE_DEV_AUTH$)/i;

/**
 * Parses `MCP_UPSTREAM_SERVERS` JSON array configuration without leaking secret values.
 * @param {string | undefined} rawJson
 * @returns {import('./types.d.ts').McpUpstreamServerConfig[]}
 */
export function parseMcpUpstreamServers(rawJson) {
  if (!rawJson || !rawJson.trim()) return [];
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error('Invalid JSON in MCP_UPSTREAM_SERVERS');
  }
  if (!Array.isArray(parsed)) {
    throw new Error('MCP_UPSTREAM_SERVERS must be a JSON array');
  }
  return parsed.map((entry, idx) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`MCP_UPSTREAM_SERVERS[${idx}] must be an object`);
    }
    return /** @type {import('./types.d.ts').McpUpstreamServerConfig} */ ({
      id: typeof entry.id === 'string' ? entry.id.trim() : '',
      transport: entry.transport,
      command: typeof entry.command === 'string' ? entry.command.trim() : undefined,
      args: Array.isArray(entry.args) ? entry.args.map(String) : undefined,
      cwd: typeof entry.cwd === 'string' ? entry.cwd.trim() : undefined,
      url: typeof entry.url === 'string' ? entry.url.trim() : undefined,
      timeoutMs: entry.timeoutMs !== undefined ? Number(entry.timeoutMs) : undefined,
      envAllowlist: Array.isArray(entry.envAllowlist) ? entry.envAllowlist.map(String) : undefined,
    });
  });
}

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
    pgPoolMax: Number(env.PG_POOL_MAX || 20),
    pgIdleTimeoutMs: Number(env.PG_IDLE_TIMEOUT_MS || 30_000),
    pgConnectTimeoutMs: Number(env.PG_CONNECT_TIMEOUT_MS || 5_000),
    pgStatementTimeoutMs: Number(env.PG_STATEMENT_TIMEOUT_MS || 15_000),
    pgSsl: String(env.PG_SSL || '').trim().toLowerCase(),
    apiKeyPepper: String(env.API_KEY_PEPPER || '').trim(),
    credentialsEncryptionKey: String(env.CREDENTIALS_ENCRYPTION_KEY || '').trim(),
    ssrfAllowlistHosts: String(env.SSRF_ALLOWLIST_HOSTS || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
    metricsToken: String(env.METRICS_TOKEN || '').trim(),
    auditFilePath: String(env.AUDIT_FILE_PATH || '').trim(),
    approvalTtlMs: Number(env.APPROVAL_TTL_MS || 5 * 60 * 1000),
    // Retain raw presence check only; never expose credentials in responses or logs.
    adminCredentials,
    agentCredentials,
    allowInsecureDevAuth: env.ALLOW_INSECURE_DEV_AUTH === 'true',
    allowSelfSignup:
      env.ALLOW_SELF_SIGNUP !== undefined && String(env.ALLOW_SELF_SIGNUP).trim() !== ''
        ? String(env.ALLOW_SELF_SIGNUP).trim().toLowerCase() === 'true'
        : !isProduction,
    sessionTtlMs: Number(env.SESSION_TTL_MS || 7 * 24 * 60 * 60 * 1000),
    requirePersistence: env.REQUIRE_PERSISTENCE === 'true' || isProduction,
    allowedOrigins: (env.ALLOWED_ORIGINS || 'http://localhost:3000,http://localhost:5173,http://127.0.0.1:5173')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    emailDriver: String(env.EMAIL_DRIVER || 'console').trim().toLowerCase(),
    emailFrom: String(env.EMAIL_FROM || 'NEXORA GUARD <no-reply@nexora-guard.local>').trim(),
    resendApiKey: String(env.RESEND_API_KEY || '').trim(),
    appBaseUrl: String(env.APP_BASE_URL || 'http://localhost:3000').trim(),
    maxSseConnectionsPerTenant: Number(env.MAX_SSE_CONNECTIONS_PER_TENANT || 10),
    trustProxy: env.TRUST_PROXY === 'true',
    loginAccountCeiling: Number(env.LOGIN_ACCOUNT_CEILING || 20),
    classifierUrl: String(env.CLASSIFIER_URL || '').trim(),
    classifierTimeoutMs: Number(env.CLASSIFIER_TIMEOUT_MS || 2_000),
    classifierFailMode: String(env.CLASSIFIER_FAIL_MODE || 'closed').trim().toLowerCase() === 'open' ? 'open' : 'closed',
    classifierApiKey: String(env.CLASSIFIER_API_KEY || '').trim(),
    upstreamMode: String(env.UPSTREAM_MODE || 'mock').trim().toLowerCase(),
    mcpRequestTimeoutMs: Number(env.MCP_REQUEST_TIMEOUT_MS || 10_000),
    mcpMaxResponseBytes: Number(env.MCP_MAX_RESPONSE_BYTES || 262_144),
    mcpMaxToolsPerServer: Number(env.MCP_MAX_TOOLS_PER_SERVER || 200),
    mcpUpstreamServers: parseMcpUpstreamServers(env.MCP_UPSTREAM_SERVERS),
    webhookWorkerEnabled: env.WEBHOOK_WORKER_ENABLED !== 'false',
    webhookWorkerIntervalMs: Number(env.WEBHOOK_WORKER_INTERVAL_MS || 5_000),
    webhookTimeoutMs: Number(env.WEBHOOK_TIMEOUT_MS || 5_000),
    webhookDashboardUrl: String(env.WEBHOOK_DASHBOARD_URL || 'http://localhost:5173').trim(),
    auditSigningKeyId: String(env.AUDIT_SIGNING_KEY_ID || 'k1').trim(),
    auditSigningPrivateKeyPem: String(env.AUDIT_SIGNING_PRIVATE_KEY_PEM || ''),
    auditVerifyPublicKeys: (() => {
      const raw = String(env.AUDIT_VERIFY_PUBLIC_KEYS_JSON || '').trim();
      if (!raw) return {};
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('must be a JSON object');
        }
        return parsed;
      } catch {
        throw new Error('Invalid JSON in AUDIT_VERIFY_PUBLIC_KEYS_JSON');
      }
    })(),
    auditCheckpointIntervalMs: Number(env.AUDIT_CHECKPOINT_INTERVAL_MS || 300_000),
    billingEnforced: env.BILLING_ENFORCED === 'true',
    planLimitFree: Number(env.PLAN_LIMIT_FREE || 10_000),
    planLimitTeam: Number(env.PLAN_LIMIT_TEAM || 250_000),
    stripeEnabled: env.STRIPE_ENABLED === 'true',
    stripeSecretKey: String(env.STRIPE_SECRET_KEY || '').trim(),
    stripeWebhookSecret: String(env.STRIPE_WEBHOOK_SECRET || '').trim(),
    stripePriceTeam: String(env.STRIPE_PRICE_TEAM || '').trim(),
    stripePriceEnterprise: String(env.STRIPE_PRICE_ENTERPRISE || '').trim(),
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
  if (!Number.isFinite(config.mcpRequestTimeoutMs) || config.mcpRequestTimeoutMs <= 0) {
    errors.push(`Invalid MCP_REQUEST_TIMEOUT_MS: ${config.mcpRequestTimeoutMs}`);
  }
  if (!Number.isInteger(config.mcpMaxResponseBytes) || config.mcpMaxResponseBytes <= 0) {
    errors.push(`Invalid MCP_MAX_RESPONSE_BYTES: ${config.mcpMaxResponseBytes}`);
  }
  if (!Number.isInteger(config.mcpMaxToolsPerServer) || config.mcpMaxToolsPerServer <= 0) {
    errors.push(`Invalid MCP_MAX_TOOLS_PER_SERVER: ${config.mcpMaxToolsPerServer}`);
  }
  if (!Number.isFinite(config.webhookWorkerIntervalMs) || config.webhookWorkerIntervalMs < 100) {
    errors.push(`Invalid WEBHOOK_WORKER_INTERVAL_MS: ${config.webhookWorkerIntervalMs}`);
  }
  if (!Number.isFinite(config.webhookTimeoutMs) || config.webhookTimeoutMs < 50) {
    errors.push(`Invalid WEBHOOK_TIMEOUT_MS: ${config.webhookTimeoutMs}`);
  }
  if (!Number.isFinite(config.auditCheckpointIntervalMs) || config.auditCheckpointIntervalMs < 1000) {
    errors.push(`Invalid AUDIT_CHECKPOINT_INTERVAL_MS: ${config.auditCheckpointIntervalMs}`);
  }
  if (!['mock', 'mcp'].includes(config.upstreamMode)) {
    errors.push(`Invalid UPSTREAM_MODE '${config.upstreamMode}': expected 'mock' or 'mcp'`);
  }
  if (!Number.isInteger(config.pgPoolMax) || config.pgPoolMax < 1 || config.pgPoolMax > 200) {
    errors.push(`Invalid PG_POOL_MAX: ${config.pgPoolMax}`);
  }
  if (!['', 'disable', 'require', 'verify-full'].includes(config.pgSsl)) {
    errors.push(`Invalid PG_SSL '${config.pgSsl}': expected disable, require, or verify-full`);
  }
  if (config.upstreamMode === 'mcp' && config.mcpUpstreamServers.length === 0) {
    errors.push('UPSTREAM_MODE=mcp requires at least one server in MCP_UPSTREAM_SERVERS');
  }

  const seenServerIds = new Set();
  for (const srv of config.mcpUpstreamServers) {
    if (!SAFE_SERVER_ID_RE.test(srv.id)) {
      errors.push(`Invalid upstream MCP server id '${srv.id}'`);
      continue;
    }
    if (seenServerIds.has(srv.id)) {
      errors.push(`Duplicate upstream MCP server id '${srv.id}'`);
    }
    seenServerIds.add(srv.id);
    if (!['stdio', 'streamable_http'].includes(srv.transport)) {
      errors.push(`Upstream '${srv.id}' has unsupported transport '${String(srv.transport)}'`);
    }
    if (srv.transport === 'stdio' && !srv.command) {
      errors.push(`Upstream '${srv.id}' stdio transport requires 'command'`);
    }
    if (srv.transport === 'streamable_http') {
      try {
        const parsed = new URL(srv.url || '');
        if (!['http:', 'https:'].includes(parsed.protocol)) {
          errors.push(`Upstream '${srv.id}' URL must use http: or https:`);
        }
        if (parsed.username || parsed.password) {
          errors.push(`Upstream '${srv.id}' URL must not contain embedded credentials`);
        }
      } catch {
        errors.push(`Upstream '${srv.id}' streamable_http transport requires a valid 'url'`);
      }
    }
    if (srv.timeoutMs !== undefined && (!Number.isFinite(srv.timeoutMs) || srv.timeoutMs <= 0)) {
      errors.push(`Upstream '${srv.id}' has invalid timeoutMs: ${srv.timeoutMs}`);
    }
    for (const key of srv.envAllowlist || []) {
      const trimmed = String(key).trim();
      if (FORBIDDEN_ENV_FORWARD_RE.test(trimmed)) {
        errors.push(`Upstream '${srv.id}' envAllowlist cannot forward sensitive variable '${trimmed}'`);
      }
    }
  }

  if (config.isProduction) {
    if (config.apiKeyPepper && config.apiKeyPepper.length < MIN_PROD_TOKEN_LENGTH) {
      errors.push(`API_KEY_PEPPER must be at least ${MIN_PROD_TOKEN_LENGTH} chars in production.`);
    }
    if (!config.apiKeyPepper && env.REQUIRE_API_KEY_PEPPER !== 'false') {
      errors.push('Missing mandatory API_KEY_PEPPER in production (required for HMAC-SHA256 ngk_live_* API keys).');
    }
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
    for (const envName of ['GATEWAY_ADMIN_TOKENS', 'GATEWAY_AGENT_TOKENS']) {
      const rawValue = env[envName];
      if (!rawValue) continue;
      const rawMap = JSON.parse(rawValue);
      for (const [id, tok] of Object.entries(rawMap)) {
        if (typeof tok === 'string' && WEAK_PLACEHOLDER_TOKENS.has(tok.trim().toLowerCase())) {
          errors.push(`${envName} entry '${id}' uses a known placeholder token.`);
        }
      }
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
