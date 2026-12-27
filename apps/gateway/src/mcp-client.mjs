import { redactSensitiveData } from './guardrails.mjs';
import { sha256Canonical } from './policy.mjs';

/**
 * Real upstream MCP Client Connector powered by `@modelcontextprotocol/sdk`.
 *
 * Security invariants:
 * - Direct calls to `callTool()` outside `SecurityGateway.handleToolCall()` are blocked.
 *   Use `createGatewayExecutor(gateway)` so every upstream execution requires a live,
 *   short-lived, single-call execution ticket issued after rate-limit, policy, guardrail,
 *   and approval checks pass. (Note: in-process JS isolation is an API-boundary control,
 *   not OS-level process isolation against arbitrary malicious code in the same runtime.)
 * - Never forwards gateway/infrastructure credentials (`Authorization`, `authToken`, `GATEWAY_*`,
 *   `DATABASE_URL`, `REDIS_URL`, `POSTGRES_*`) to upstream servers.
 * - Disallows `.` in `serverId` so `<serverId>.<toolName>` namespacing is unambiguous.
 * - Enforces configurable max response byte limits & nesting depth before processing payloads.
 * - Performs atomic tool-catalog swaps with schema-hash drift detection on refresh.
 * - Redacts upstream error messages so secrets/URLs cannot leak into audit logs or HTTP responses.
 */

const SAFE_SERVER_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;
const SAFE_TOOL_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const SAFE_BASE_ENV_KEYS = ['PATH', 'HOME', 'TMPDIR', 'TEMP', 'TMP', 'LANG', 'LC_ALL', 'NODE_ENV'];
const FORBIDDEN_ENV_RE = /^(GATEWAY_|DATABASE_URL$|REDIS_URL$|POSTGRES_|ALLOW_INSECURE_DEV_AUTH$)/i;
const SENSITIVE_ARG_KEY_RE =
  /^(authorization|proxy-authorization|auth[_-]?token|cookie|set-cookie|x-api-key|x-gateway-.*|gateway[_-]?token|gateway[_-]?admin[_-]?token|gateway[_-]?agent[_-]?token|__proto__|constructor|prototype)$/i;

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_RESPONSE_BYTES = 262_144; // 256 KiB
const DEFAULT_MAX_TOOLS_PER_SERVER = 200;
const MAX_PAYLOAD_DEPTH = 32;
const MAX_ERROR_MESSAGE_LEN = 300;

/** Module-private symbol guarding internal execution methods against accidental direct calls. */
const INTERNAL_EXEC_TOKEN = Symbol('nexora.mcp.internalExec');

/**
 * Redacts potential secrets/PII and truncates upstream error strings before logging or returning.
 * @param {unknown} raw
 * @returns {string}
 */
function sanitizeErrorMessage(raw) {
  const text = raw instanceof Error ? raw.message : String(raw || 'unknown upstream error');
  const redacted = String(redactSensitiveData(text, 'output').redacted);
  return redacted.length > MAX_ERROR_MESSAGE_LEN
    ? `${redacted.slice(0, MAX_ERROR_MESSAGE_LEN)}...`
    : redacted;
}

export class McpUpstreamError extends Error {
  /**
   * @param {string} message
   * @param {string} code
   * @param {number} [statusCode]
   */
  constructor(message, code, statusCode = 502) {
    super(message);
    this.name = 'McpUpstreamError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

/**
 * Computes a bounded UTF-8 byte size estimate for an arbitrary JSON-like payload
 * without running an unbounded `JSON.stringify()` first. Throws `RESPONSE_TOO_LARGE`
 * or `MALFORMED_RESPONSE` immediately once limits are breached.
 * @param {unknown} value
 * @param {number} maxBytes
 * @param {string} label
 */
export function assertPayloadWithinLimit(value, maxBytes, label) {
  let bytes = 0;
  const seen = new WeakSet();

  const addBytes = (n) => {
    bytes += n;
    if (bytes > maxBytes) {
      throw new McpUpstreamError(
        `Upstream response for ${label} exceeds maxResponseBytes limit (${maxBytes} bytes)`,
        'RESPONSE_TOO_LARGE',
        502
      );
    }
  };

  /**
   * @param {unknown} node
   * @param {number} depth
   */
  function walk(node, depth) {
    if (depth > MAX_PAYLOAD_DEPTH) {
      throw new McpUpstreamError(
        `Upstream response for ${label} exceeds maximum nesting depth (${MAX_PAYLOAD_DEPTH})`,
        'MALFORMED_RESPONSE',
        502
      );
    }
    if (node === null || node === undefined) {
      addBytes(4);
      return;
    }
    if (typeof node === 'string') {
      addBytes(Buffer.byteLength(node, 'utf8') + 2);
      return;
    }
    if (typeof node === 'number' || typeof node === 'boolean') {
      addBytes(String(node).length);
      return;
    }
    if (typeof node !== 'object') {
      throw new McpUpstreamError(
        `Upstream response for ${label} contains unsupported value type '${typeof node}'`,
        'MALFORMED_RESPONSE',
        502
      );
    }
    if (seen.has(node)) {
      throw new McpUpstreamError(
        `Upstream response for ${label} contains circular reference`,
        'MALFORMED_RESPONSE',
        502
      );
    }
    seen.add(node);
    if (Array.isArray(node)) {
      addBytes(2);
      for (let i = 0; i < node.length; i += 1) {
        if (i > 0) addBytes(1);
        walk(node[i], depth + 1);
      }
      return;
    }
    const keys = Object.keys(node);
    addBytes(2);
    for (let i = 0; i < keys.length; i += 1) {
      if (i > 0) addBytes(1);
      addBytes(Buffer.byteLength(keys[i], 'utf8') + 3);
      walk(/** @type {Record<string, unknown>} */ (node)[keys[i]], depth + 1);
    }
  }

  walk(value, 0);
  return bytes;
}

/**
 * Validates an upstream serverId (no dots, preventing `<serverId>.<toolName>` namespace confusion).
 * @param {string} value
 */
export function assertSafeServerId(value) {
  if (typeof value !== 'string' || !SAFE_SERVER_ID_RE.test(value)) {
    throw new McpUpstreamError(
      `Invalid serverId: must match ${SAFE_SERVER_ID_RE.source}`,
      'INVALID_TOOL_NAME',
      400
    );
  }
}

/**
 * Validates an upstream toolName to reject control chars, colons, whitespace, or traversal.
 * @param {string} value
 * @param {string} [label]
 */
export function assertSafeIdentifier(value, label = 'toolName') {
  const re = label.toLowerCase().includes('server') ? SAFE_SERVER_ID_RE : SAFE_TOOL_NAME_RE;
  if (typeof value !== 'string' || !re.test(value)) {
    throw new McpUpstreamError(
      `Invalid ${label}: must match ${re.source}`,
      'INVALID_TOOL_NAME',
      400
    );
  }
}

/**
 * Builds a minimal, secret-free environment object for stdio upstream subprocesses.
 * Gateway and infrastructure secrets (`GATEWAY_*`, `DATABASE_URL`, `REDIS_URL`, `POSTGRES_*`)
 * are always stripped and refused in `envAllowlist`.
 * @param {string[]} [envAllowlist]
 * @param {NodeJS.ProcessEnv} [sourceEnv]
 */
export function buildSanitizedChildEnv(envAllowlist = [], sourceEnv = process.env) {
  /** @type {Record<string, string>} */
  const clean = {};
  const allowed = new Set(SAFE_BASE_ENV_KEYS);
  for (const key of envAllowlist) {
    const cleanKey = String(key || '').trim();
    if (!cleanKey) continue;
    if (FORBIDDEN_ENV_RE.test(cleanKey)) {
      throw new McpUpstreamError(
        `Refusing to forward sensitive variable '${cleanKey}' to upstream MCP server`,
        'FORBIDDEN_ENV_FORWARD',
        400
      );
    }
    allowed.add(cleanKey);
  }
  for (const key of allowed) {
    if (typeof sourceEnv[key] === 'string') {
      clean[key] = sourceEnv[key];
    }
  }
  return clean;
}

/**
 * Recursively strips credential-bearing and prototype-pollution keys before forwarding upstream.
 * Guards against circular references.
 * @param {unknown} args
 * @returns {Record<string, unknown>}
 */
export function sanitizeUpstreamArgs(args) {
  if (args === undefined || args === null) return {};
  if (typeof args !== 'object' || Array.isArray(args)) {
    throw new McpUpstreamError('Tool arguments must be a plain object', 'INVALID_TOOL_ARGS', 400);
  }

  const seen = new WeakSet();
  /**
   * @param {unknown} node
   * @returns {unknown}
   */
  function strip(node) {
    if (node === null || typeof node !== 'object') return node;
    if (seen.has(node)) {
      throw new McpUpstreamError('Circular reference detected in tool arguments', 'INVALID_TOOL_ARGS', 400);
    }
    seen.add(node);
    if (Array.isArray(node)) {
      return node.map(strip);
    }
    /** @type {Record<string, unknown>} */
    const out = {};
    for (const [k, v] of Object.entries(node)) {
      if (SENSITIVE_ARG_KEY_RE.test(k)) {
        continue;
      }
      out[k] = strip(v);
    }
    return out;
  }

  return /** @type {Record<string, unknown>} */ (strip(args));
}

/**
 * Races a promise against a timeout and clears the timer on settle.
 * @template T
 * @param {Promise<T>} promise
 * @param {number} timeoutMs
 * @param {string} label
 * @returns {Promise<T>}
 */
async function withTimeout(promise, timeoutMs, label) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          reject(new McpUpstreamError(`${label} timed out after ${timeoutMs}ms`, 'TIMEOUT', 504));
        }, timeoutMs);
        timer.unref?.();
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Validates, size-checks, and normalizes an MCP `tools/call` result returned by an upstream server.
 * @param {unknown} rawResult
 * @param {string} fullToolName
 * @param {number} [maxResponseBytes]
 */
export function normalizeMcpToolResult(
  rawResult,
  fullToolName,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES
) {
  if (!rawResult || typeof rawResult !== 'object' || Array.isArray(rawResult)) {
    throw new McpUpstreamError(
      `Upstream returned malformed non-object response for ${fullToolName}`,
      'MALFORMED_RESPONSE',
      502
    );
  }

  // Enforce byte & nesting depth limits before inspecting or parsing JSON text blocks.
  assertPayloadWithinLimit(rawResult, maxResponseBytes, fullToolName);

  const obj = /** @type {Record<string, any>} */ (rawResult);
  if (obj.content !== undefined && !Array.isArray(obj.content)) {
    throw new McpUpstreamError(
      `Upstream returned malformed content field (expected array) for ${fullToolName}`,
      'MALFORMED_RESPONSE',
      502
    );
  }

  const content = Array.isArray(obj.content) ? obj.content : [];
  for (const block of content) {
    if (!block || typeof block !== 'object' || typeof block.type !== 'string') {
      throw new McpUpstreamError(
        `Upstream returned malformed content block for ${fullToolName}`,
        'MALFORMED_RESPONSE',
        502
      );
    }
  }

  if (obj.isError === true) {
    const errText = content
      .filter((c) => c.type === 'text' && typeof c.text === 'string')
      .map((c) => c.text)
      .join(' ')
      .trim();
    throw new McpUpstreamError(
      sanitizeErrorMessage(errText || `Upstream tool ${fullToolName} returned an error`),
      'TOOL_EXECUTION_ERROR',
      502
    );
  }

  if (obj.structuredContent !== undefined) {
    return obj.structuredContent;
  }

  if (content.length === 1 && content[0].type === 'text' && typeof content[0].text === 'string') {
    const trimmed = content[0].text.trim();
    if (
      (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
      (trimmed.startsWith('[') && trimmed.endsWith(']'))
    ) {
      try {
        return JSON.parse(trimmed);
      } catch {
        return content[0].text;
      }
    }
    return content[0].text;
  }

  return { content };
}

/**
 * Default loader importing the real `@modelcontextprotocol/sdk` client & transports.
 */
async function loadRealMcpSdk() {
  const [{ Client }, { StdioClientTransport }, { StreamableHTTPClientTransport }] = await Promise.all([
    import('@modelcontextprotocol/sdk/client/index.js'),
    import('@modelcontextprotocol/sdk/client/stdio.js'),
    import('@modelcontextprotocol/sdk/client/streamableHttp.js'),
  ]);
  return { Client, StdioClientTransport, StreamableHTTPClientTransport };
}

/**
 * Verifies a live `SecurityGateway` execution ticket matches the requested tool call.
 * @param {any} gateway
 * @param {any} ticket
 * @param {{ agentId: string; serverId: string; toolName: string }} req
 */
function assertAuthorizedGatewayTicket(gateway, ticket, req) {
  if (!gateway || typeof gateway.hasActiveAuthorization !== 'function') {
    throw new McpUpstreamError(
      'Direct upstream tool execution outside SecurityGateway is forbidden',
      'GATEWAY_BYPASS_BLOCKED',
      403
    );
  }
  if (!gateway.hasActiveAuthorization(ticket)) {
    throw new McpUpstreamError(
      'Direct upstream tool execution blocked: missing or expired SecurityGateway execution ticket',
      'GATEWAY_BYPASS_BLOCKED',
      403
    );
  }
  if (
    ticket.agentId !== req.agentId ||
    ticket.serverId !== req.serverId ||
    ticket.toolName !== req.toolName
  ) {
    throw new McpUpstreamError(
      'Upstream execution ticket mismatch: ticket does not match requested call',
      'GATEWAY_BYPASS_BLOCKED',
      403
    );
  }
}

/**
 * Single upstream MCP server connection wrapper.
 */
export class McpUpstreamClient {
  /**
   * @param {import('./types.d.ts').McpUpstreamServerConfig} serverConfig
   * @param {{ defaultTimeoutMs?: number; maxResponseBytes?: number; maxToolsPerServer?: number; sdkLoader?: typeof loadRealMcpSdk; clientName?: string; clientVersion?: string }} [options]
   */
  constructor(serverConfig, options = {}) {
    assertSafeServerId(serverConfig?.id);
    this.config = serverConfig;
    this.id = serverConfig.id;
    this.timeoutMs = serverConfig.timeoutMs ?? options.defaultTimeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    this.maxToolsPerServer = options.maxToolsPerServer ?? DEFAULT_MAX_TOOLS_PER_SERVER;
    this.sdkLoader = options.sdkLoader || loadRealMcpSdk;
    this.clientName = options.clientName || 'nexora-guard-gateway';
    this.clientVersion = options.clientVersion || '0.2.0';

    /** @type {any} */
    this.client = null;
    /** @type {any} */
    this.transport = null;
    this.connected = false;
    /** @type {Promise<void> | null} */
    this._connectPromise = null;
    /** @type {Promise<any> | null} */
    this._refreshPromise = null;
    this._closing = false;
    this.catalogVersion = 0;
    /** @type {string | null} */
    this.lastRefreshedAt = null;
    /** @type {Map<string, { name: string; serverId: string; toolName: string; description: string; inputSchema: Record<string, unknown>; schemaHash: string }>} */
    this.tools = new Map();
  }

  async connect() {
    if (this.connected) return;
    if (this._connectPromise) return this._connectPromise;

    this._closing = false;
    this._connectPromise = this._connectInternal();
    try {
      await this._connectPromise;
    } finally {
      this._connectPromise = null;
    }
  }

  async _connectInternal() {
    const { Client, StdioClientTransport, StreamableHTTPClientTransport } = await this.sdkLoader();

    if (this.config.transport === 'stdio') {
      if (!this.config.command || typeof this.config.command !== 'string') {
        throw new McpUpstreamError(
          `Upstream '${this.id}' stdio transport requires a command`,
          'INVALID_CONFIG',
          500
        );
      }
      this.transport = new StdioClientTransport({
        command: this.config.command,
        args: Array.isArray(this.config.args) ? this.config.args.map(String) : [],
        cwd: this.config.cwd || undefined,
        env: buildSanitizedChildEnv(this.config.envAllowlist),
        stderr: 'pipe',
      });
      // Drain child stderr so the OS pipe buffer can never fill up and deadlock the upstream server.
      if (this.transport.stderr && typeof this.transport.stderr.on === 'function') {
        this.transport.stderr.on('data', () => {});
      }
    } else if (this.config.transport === 'streamable_http') {
      if (!this.config.url || typeof this.config.url !== 'string') {
        throw new McpUpstreamError(
          `Upstream '${this.id}' streamable_http transport requires a url`,
          'INVALID_CONFIG',
          500
        );
      }
      const parsedUrl = new URL(this.config.url);
      if (!['http:', 'https:'].includes(parsedUrl.protocol)) {
        throw new McpUpstreamError(
          `Upstream '${this.id}' URL must use http: or https:`,
          'INVALID_CONFIG',
          500
        );
      }
      if (parsedUrl.username || parsedUrl.password) {
        throw new McpUpstreamError(
          `Upstream '${this.id}' URL must not embed credentials`,
          'INVALID_CONFIG',
          500
        );
      }
      // Explicitly omit any gateway auth headers when connecting to upstream servers.
      this.transport = new StreamableHTTPClientTransport(parsedUrl);
    } else {
      throw new McpUpstreamError(
        `Unsupported MCP transport '${String(this.config.transport)}' for upstream '${this.id}'`,
        'INVALID_CONFIG',
        500
      );
    }

    this.client = new Client(
      { name: this.clientName, version: this.clientVersion },
      { capabilities: {} }
    );

    const markDisconnected = () => {
      this.connected = false;
    };
    this.client.onclose = markDisconnected;
    if (this.transport) {
      this.transport.onclose = markDisconnected;
    }

    try {
      await withTimeout(
        this.client.connect(this.transport),
        this.timeoutMs,
        `MCP connect(${this.id})`
      );
      if (this._closing) {
        await this.close().catch(() => {});
        throw new McpUpstreamError(
          `Connection to upstream '${this.id}' aborted during shutdown`,
          'CONNECTION_FAILED',
          503
        );
      }
      this.connected = true;
    } catch (err) {
      await this.close().catch(() => {});
      if (err instanceof McpUpstreamError) throw err;
      throw new McpUpstreamError(
        `Failed to connect to upstream MCP server '${this.id}': ${sanitizeErrorMessage(err)}`,
        'CONNECTION_FAILED',
        502
      );
    }
  }

  /**
   * Atomically refreshes discovered tools & schemas with single-flight locking.
   * Never mutates the existing catalog until the entire response passes validation.
   * Returns `{ tools, diff: { serverId, version, added, removed, changed } }`.
   */
  async refreshTools() {
    if (this._refreshPromise) return this._refreshPromise;
    this._refreshPromise = this._refreshToolsInternal();
    try {
      return await this._refreshPromise;
    } finally {
      this._refreshPromise = null;
    }
  }

  async _refreshToolsInternal() {
    if (!this.connected || !this.client) {
      throw new McpUpstreamError(`Upstream '${this.id}' is not connected`, 'NOT_CONNECTED', 503);
    }

    let response;
    try {
      response = await withTimeout(
        this.client.listTools(undefined, { timeout: this.timeoutMs }),
        this.timeoutMs,
        `MCP listTools(${this.id})`
      );
    } catch (err) {
      if (err instanceof McpUpstreamError) throw err;
      throw new McpUpstreamError(
        `Failed to list tools from upstream '${this.id}': ${sanitizeErrorMessage(err)}`,
        'DISCOVERY_FAILED',
        502
      );
    }

    assertPayloadWithinLimit(response, this.maxResponseBytes, `listTools(${this.id})`);

    if (!response || typeof response !== 'object' || !Array.isArray(response.tools)) {
      throw new McpUpstreamError(
        `Upstream '${this.id}' returned malformed listTools response`,
        'MALFORMED_RESPONSE',
        502
      );
    }
    if (response.tools.length > this.maxToolsPerServer) {
      throw new McpUpstreamError(
        `Upstream '${this.id}' returned ${response.tools.length} tools (limit: ${this.maxToolsPerServer})`,
        'RESPONSE_TOO_LARGE',
        502
      );
    }

    // Build and fully validate into a brand-new Map before swapping atomically.
    const nextTools = new Map();
    const discovered = [];
    for (const tool of response.tools) {
      if (!tool || typeof tool !== 'object' || typeof tool.name !== 'string') {
        throw new McpUpstreamError(
          `Upstream '${this.id}' returned malformed tool entry`,
          'MALFORMED_RESPONSE',
          502
        );
      }
      assertSafeIdentifier(tool.name, 'upstream tool name');
      if (nextTools.has(tool.name)) {
        throw new McpUpstreamError(
          `Upstream '${this.id}' returned duplicate tool '${tool.name}'`,
          'MALFORMED_RESPONSE',
          502
        );
      }
      const description = typeof tool.description === 'string' ? tool.description : '';
      const inputSchema =
        tool.inputSchema && typeof tool.inputSchema === 'object' && !Array.isArray(tool.inputSchema)
          ? tool.inputSchema
          : { type: 'object', properties: {} };
      const schemaHash = sha256Canonical({ name: tool.name, description, inputSchema });
      const entry = Object.freeze({
        serverId: this.id,
        toolName: tool.name,
        name: `${this.id}.${tool.name}`,
        description,
        inputSchema,
        schemaHash,
      });
      nextTools.set(tool.name, entry);
      discovered.push(entry);
    }

    // Compute drift diff against the previous snapshot (detects added/removed/rug-pull changes).
    const added = [];
    const removed = [];
    const changed = [];
    for (const [name, entry] of nextTools.entries()) {
      const prev = this.tools.get(name);
      if (!prev) {
        added.push(entry.name);
      } else if (prev.schemaHash !== entry.schemaHash) {
        changed.push(entry.name);
      }
    }
    for (const [name, prev] of this.tools.entries()) {
      if (!nextTools.has(name)) {
        removed.push(prev.name);
      }
    }

    this.tools = nextTools;
    this.catalogVersion += 1;
    this.lastRefreshedAt = new Date().toISOString();

    return {
      tools: discovered,
      diff: {
        serverId: this.id,
        version: this.catalogVersion,
        lastRefreshedAt: this.lastRefreshedAt,
        added: added.sort(),
        removed: removed.sort(),
        changed: changed.sort(),
      },
    };
  }

  /**
   * Backward-compatible alias returning discovered tools array.
   */
  async discoverTools() {
    const { tools } = await this.refreshTools();
    return tools;
  }

  /**
   * Direct calls outside SecurityGateway are intentionally blocked.
   */
  async callTool() {
    throw new McpUpstreamError(
      'Direct upstream tool execution outside SecurityGateway is forbidden. Use createGatewayExecutor(gateway).',
      'GATEWAY_BYPASS_BLOCKED',
      403
    );
  }

  /**
   * Internal execution method gated by the module-private `INTERNAL_EXEC_TOKEN`.
   * @param {symbol} internalToken
   * @param {string} toolName
   * @param {Record<string, unknown>} args
   */
  async _executeAuthorized(internalToken, toolName, args) {
    if (internalToken !== INTERNAL_EXEC_TOKEN) {
      throw new McpUpstreamError(
        'Direct upstream tool execution outside SecurityGateway is forbidden',
        'GATEWAY_BYPASS_BLOCKED',
        403
      );
    }
    assertSafeIdentifier(toolName, 'toolName');
    if (!this.connected || !this.client) {
      throw new McpUpstreamError(`Upstream '${this.id}' is not connected`, 'NOT_CONNECTED', 503);
    }
    if (!this.tools.has(toolName)) {
      throw new McpUpstreamError(
        `Unknown tool '${this.id}.${toolName}' (not discovered on upstream '${this.id}')`,
        'TOOL_NOT_FOUND',
        404
      );
    }

    const cleanArgs = sanitizeUpstreamArgs(args);
    let rawResult;
    try {
      rawResult = await withTimeout(
        this.client.callTool(
          { name: toolName, arguments: cleanArgs },
          undefined,
          { timeout: this.timeoutMs }
        ),
        this.timeoutMs,
        `MCP callTool(${this.id}.${toolName})`
      );
    } catch (err) {
      if (err instanceof McpUpstreamError) throw err;
      throw new McpUpstreamError(
        `Upstream call failed for '${this.id}.${toolName}': ${sanitizeErrorMessage(err)}`,
        'CALL_FAILED',
        502
      );
    }

    return normalizeMcpToolResult(rawResult, `${this.id}.${toolName}`, this.maxResponseBytes);
  }

  async close() {
    this._closing = true;
    this.connected = false;
    const client = this.client;
    const transport = this.transport;
    this.client = null;
    this.transport = null;
    if (client && typeof client.close === 'function') {
      await client.close().catch(() => {});
    } else if (transport && typeof transport.close === 'function') {
      await transport.close().catch(() => {});
    }
  }
}

/**
 * Manages multiple upstream MCP server connections behind the gateway.
 */
export class McpUpstreamManager {
  /**
   * @param {import('./types.d.ts').McpUpstreamServerConfig[]} [serverConfigs]
   * @param {{ defaultTimeoutMs?: number; maxResponseBytes?: number; maxToolsPerServer?: number; sdkLoader?: typeof loadRealMcpSdk }} [options]
   */
  constructor(serverConfigs = [], options = {}) {
    /** @type {Map<string, McpUpstreamClient>} */
    this.clients = new Map();
    this.options = options;

    for (const cfg of serverConfigs) {
      if (this.clients.has(cfg.id)) {
        throw new McpUpstreamError(
          `Duplicate upstream MCP server ID: '${cfg.id}'`,
          'INVALID_CONFIG',
          500
        );
      }
      this.clients.set(cfg.id, new McpUpstreamClient(cfg, options));
    }
  }

  /**
   * Connects to all configured upstream servers and discovers their tools.
   * Cleans up any opened connections if any server fails startup.
   */
  async connectAll() {
    const discovered = [];
    try {
      for (const client of this.clients.values()) {
        await client.connect();
        const tools = await client.discoverTools();
        discovered.push(...tools);
      }
    } catch (err) {
      await this.closeAll();
      throw err;
    }
    return discovered;
  }

  /**
   * Safely refreshes tool catalogs for all connected servers using atomic snapshot swaps.
   * If one server fails refresh, its previous valid catalog remains untouched.
   */
  async refreshAllTools() {
    const diffs = [];
    const errors = [];
    for (const client of this.clients.values()) {
      try {
        const { diff } = await client.refreshTools();
        diffs.push(diff);
      } catch (err) {
        errors.push({
          serverId: client.id,
          code: err instanceof McpUpstreamError ? err.code : 'DISCOVERY_FAILED',
          error: sanitizeErrorMessage(err),
        });
      }
    }
    return {
      diffs,
      errors,
      status: this.status(),
      tools: this.listTools(),
    };
  }

  /**
   * Returns all discovered tools in namespaced MCP format (`<serverId>.<toolName>`).
   */
  listTools() {
    const all = [];
    for (const client of this.clients.values()) {
      for (const tool of client.tools.values()) {
        all.push(tool);
      }
    }
    return all;
  }

  /**
   * Direct calls outside SecurityGateway are intentionally blocked.
   */
  async callTool() {
    throw new McpUpstreamError(
      'Direct upstream tool execution outside SecurityGateway is forbidden. Use createGatewayExecutor(gateway).',
      'GATEWAY_BYPASS_BLOCKED',
      403
    );
  }

  /**
   * Creates an upstream executor bound to a specific `SecurityGateway` instance.
   * Only executes when invoked with a live, matching execution ticket issued by
   * `SecurityGateway.handleToolCall()`.
   * @param {import('./gateway.mjs').SecurityGateway} gateway
   */
  createGatewayExecutor(gateway) {
    return async (req, executionTicket) => {
      assertAuthorizedGatewayTicket(gateway, executionTicket, req);
      assertSafeServerId(req.serverId);
      assertSafeIdentifier(req.toolName, 'toolName');
      const client = this.clients.get(req.serverId);
      if (!client) {
        throw new McpUpstreamError(
          `Unknown upstream MCP server '${req.serverId}'`,
          'UPSTREAM_NOT_FOUND',
          404
        );
      }
      return client._executeAuthorized(INTERNAL_EXEC_TOKEN, req.toolName, req.args ?? {});
    };
  }

  /**
   * Health summary containing only connection status, version, and tool counts (no secrets or args).
   */
  status() {
    return Array.from(this.clients.values()).map((c) => ({
      id: c.id,
      transport: c.config.transport,
      connected: c.connected,
      toolCount: c.tools.size,
      catalogVersion: c.catalogVersion,
      lastRefreshedAt: c.lastRefreshedAt,
    }));
  }

  async closeAll() {
    await Promise.allSettled(Array.from(this.clients.values()).map((c) => c.close()));
  }
}

/**
 * Lightweight per-upstream circuit breaker (`closed` -> `open` -> `half_open`)
 * with exponential backoff cooldown to prevent cascading timeouts when an
 * upstream MCP server degrades.
 */
export class UpstreamCircuitBreaker {
  /** @param {{ failureThreshold?: number; baseCooldownMs?: number; maxCooldownMs?: number }} [opts] */
  constructor({ failureThreshold = 3, baseCooldownMs = 5_000, maxCooldownMs = 60_000 } = {}) {
    this.failureThreshold = failureThreshold;
    this.baseCooldownMs = baseCooldownMs;
    this.maxCooldownMs = maxCooldownMs;
    /** @type {'closed' | 'open' | 'half_open'} */
    this.state = 'closed';
    this.failures = 0;
    this.openCount = 0;
    this.nextAttemptAt = 0;
  }

  /** @param {number} [nowMs] */
  canExecute(nowMs = Date.now()) {
    if (this.state === 'closed') return true;
    if (this.state === 'open' && nowMs >= this.nextAttemptAt) {
      this.state = 'half_open';
      return true;
    }
    return this.state === 'half_open';
  }

  recordSuccess() {
    this.failures = 0;
    this.openCount = 0;
    this.state = 'closed';
    this.nextAttemptAt = 0;
  }

  /** @param {number} [nowMs] */
  recordFailure(nowMs = Date.now()) {
    this.failures += 1;
    if (this.state === 'half_open' || this.failures >= this.failureThreshold) {
      this.state = 'open';
      this.openCount += 1;
      const cooldown = Math.min(this.baseCooldownMs * Math.pow(2, this.openCount - 1), this.maxCooldownMs);
      this.nextAttemptAt = nowMs + cooldown;
    }
  }
}
