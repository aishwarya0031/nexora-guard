import crypto from 'node:crypto';
import { sha256Canonical } from './policy.mjs';
import { DEFAULT_TENANT_ID, DEFAULT_WORKSPACE_ID, assertValidTenantId, withTenant } from './tenant-db.mjs';

export const ROLE_RANK = Object.freeze({
  viewer: 1,
  reviewer: 2,
  admin: 3,
  owner: 4,
});

export const VALID_ROLES = Object.freeze(['viewer', 'reviewer', 'admin', 'owner']);
export const VALID_PLANS = Object.freeze(['free', 'team', 'enterprise']);

const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const SERVER_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export class TenancyError extends Error {
  /**
   * @param {string} message
   * @param {number} [statusCode]
   * @param {string} [code]
   */
  constructor(message, statusCode = 400, code = 'TENANCY_ERROR') {
    super(message);
    this.name = 'TenancyError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

/**
 * Checks whether `userRole` satisfies at least `minRole`.
 * @param {string | null | undefined} userRole
 * @param {'viewer' | 'reviewer' | 'admin' | 'owner'} minRole
 */
export function hasRole(userRole, minRole) {
  if (!userRole || !(userRole in ROLE_RANK)) return false;
  return ROLE_RANK[/** @type {keyof typeof ROLE_RANK} */ (userRole)] >= ROLE_RANK[minRole];
}

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;

function scryptAsync(password, salt, keylen, options) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, keylen, options, (err, derived) => {
      if (err) reject(err);
      else resolve(derived);
    });
  });
}

/**
 * Hashes a user password asynchronously using scrypt (`scrypt2:N:r:p:salt:hash`)
 * so the Node.js event loop stays responsive under concurrent logins.
 * @param {string} password
 * @returns {Promise<string>}
 */
export async function hashPasswordAsync(password) {
  if (typeof password !== 'string' || password.length < 10) {
    throw new TenancyError('Password must be at least 10 characters long', 400, 'WEAK_PASSWORD');
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = /** @type {Buffer} */ (
    await scryptAsync(password, salt, SCRYPT_KEYLEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P })
  );
  return `scrypt2:${SCRYPT_N}:${SCRYPT_R}:${SCRYPT_P}:${salt}:${derived.toString('hex')}`;
}

/**
 * Constant-time async password verification supporting BOTH upgraded
 * `scrypt2:<N>:<r>:<p>:<salt>:<hash>` and legacy `scrypt:<salt>:<hash>` hashes.
 * @param {string} password
 * @param {string | null | undefined} stored
 * @returns {Promise<boolean>}
 */
export async function verifyPasswordAsync(password, stored) {
  if (typeof password !== 'string' || typeof stored !== 'string') return false;
  const parts = stored.split(':');
  if (parts.length === 3 && parts[0] === 'scrypt') {
    const [, salt, expectedHex] = parts;
    if (!salt || !/^[a-f0-9]{128}$/i.test(expectedHex)) return false;
    const derived = /** @type {Buffer} */ (await scryptAsync(password, salt, 64, {}));
    const expected = Buffer.from(expectedHex, 'hex');
    return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
  }
  if (parts.length === 6 && parts[0] === 'scrypt2') {
    const n = Number(parts[1]);
    const r = Number(parts[2]);
    const p = Number(parts[3]);
    const salt = parts[4];
    const expectedHex = parts[5];
    if (!Number.isInteger(n) || !Number.isInteger(r) || !Number.isInteger(p) || !salt || !/^[a-f0-9]{128}$/i.test(expectedHex)) {
      return false;
    }
    const derived = /** @type {Buffer} */ (await scryptAsync(password, salt, 64, { N: n, r, p }));
    const expected = Buffer.from(expectedHex, 'hex');
    return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
  }
  return false;
}

/** @param {string | null | undefined} stored */
export function needsPasswordRehash(stored) {
  return typeof stored === 'string' && stored.startsWith('scrypt:');
}

/**
 * Hashes a user password with scrypt + 16-byte random salt (sync legacy helper).
 * @param {string} password
 * @returns {string}
 */
export function hashPassword(password) {
  if (typeof password !== 'string' || password.length < 10) {
    throw new TenancyError('Password must be at least 10 characters long', 400, 'WEAK_PASSWORD');
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt:${salt}:${derived}`;
}

/**
 * Constant-time password verification against `scrypt:<salt>:<hash>`.
 * @param {string} password
 * @param {string | null | undefined} stored
 * @returns {boolean}
 */
export function verifyPassword(password, stored) {
  if (typeof password !== 'string' || typeof stored !== 'string') return false;
  const parts = stored.split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, expectedHex] = parts;
  if (!salt || !/^[a-f0-9]{128}$/i.test(expectedHex)) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

/**
 * SHA-256 hex digest for session/CSRF tokens (CSPRNG 256-bit tokens).
 * @param {string} raw
 * @returns {string}
 */
export function hashSessionSecret(raw) {
  return crypto.createHash('sha256').update(String(raw), 'utf8').digest('hex');
}

/** @param {string} value */
function assertSlug(value, label = 'slug') {
  const s = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (!SLUG_RE.test(s)) {
    throw new TenancyError(
      `Invalid ${label}: must be lowercase alphanumeric/hyphens (1-63 chars)`,
      400,
      'INVALID_SLUG'
    );
  }
  return s;
}

/** @param {string} value */
function assertEmail(value) {
  const e = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (!EMAIL_RE.test(e) || e.length > 254) {
    throw new TenancyError('Invalid email address', 400, 'INVALID_EMAIL');
  }
  return e;
}

/** @param {string} role */
function assertRole(role) {
  if (!VALID_ROLES.includes(/** @type {any} */ (role))) {
    throw new TenancyError(`Invalid role: expected one of ${VALID_ROLES.join(', ')}`, 400, 'INVALID_ROLE');
  }
  return /** @type {'owner' | 'admin' | 'reviewer' | 'viewer'} */ (role);
}

/** @param {Record<string, unknown>} r */
function mapTenant(r) {
  return {
    id: String(r.id),
    slug: String(r.slug),
    name: String(r.name),
    plan: String(r.plan || 'free'),
    status: String(r.status || 'active'),
    settings: r.settings && typeof r.settings === 'object' ? r.settings : {},
    createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at || ''),
    updatedAt: r.updated_at instanceof Date ? r.updated_at.toISOString() : String(r.updated_at || ''),
  };
}

/** @param {Record<string, unknown>} r */
function mapWorkspace(r) {
  return {
    id: String(r.id),
    tenantId: String(r.tenant_id),
    slug: String(r.slug),
    name: String(r.name),
    description: String(r.description || ''),
    createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at || ''),
    updatedAt: r.updated_at instanceof Date ? r.updated_at.toISOString() : String(r.updated_at || ''),
  };
}

/** @param {Record<string, unknown>} r */
function mapUser(r) {
  return {
    id: String(r.id),
    email: String(r.email),
    name: String(r.name),
    status: String(r.status || 'active'),
    createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at || ''),
    updatedAt: r.updated_at instanceof Date ? r.updated_at.toISOString() : String(r.updated_at || ''),
  };
}

/** @param {Record<string, unknown>} r */
function mapUpstreamServer(r) {
  return {
    tenantId: String(r.tenant_id),
    id: String(r.id),
    workspaceId: r.workspace_id ? String(r.workspace_id) : null,
    transport: /** @type {'stdio' | 'streamable_http'} */ (String(r.transport)),
    command: r.command ? String(r.command) : null,
    args: Array.isArray(r.args) ? r.args : [],
    url: r.url ? String(r.url) : null,
    config: r.config && typeof r.config === 'object' ? r.config : {},
    status: String(r.status || 'active'),
    createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at || ''),
    updatedAt: r.updated_at instanceof Date ? r.updated_at.toISOString() : String(r.updated_at || ''),
  };
}

/** @param {Record<string, unknown>} r */
function mapUpstreamTool(r) {
  return {
    tenantId: String(r.tenant_id),
    serverId: String(r.server_id),
    toolName: String(r.tool_name),
    description: String(r.description || ''),
    inputSchema: r.input_schema && typeof r.input_schema === 'object' ? r.input_schema : {},
    schemaHash: String(r.schema_hash),
    status: String(r.status || 'active'),
    discoveredAt: r.discovered_at instanceof Date ? r.discovered_at.toISOString() : String(r.discovered_at || ''),
    updatedAt: r.updated_at instanceof Date ? r.updated_at.toISOString() : String(r.updated_at || ''),
  };
}

/**
 * In-memory tenant store for isolated unit tests & local dev without Postgres.
 */
export class InMemoryTenantStore {
  constructor() {
    const now = new Date().toISOString();
    this.tenants = new Map([
      [
        DEFAULT_TENANT_ID,
        {
          id: DEFAULT_TENANT_ID,
          slug: 'default',
          name: 'Default Organization',
          plan: 'free',
          status: 'active',
          settings: {},
          createdAt: now,
          updatedAt: now,
        },
      ],
    ]);
    this.workspaces = new Map([
      [
        DEFAULT_WORKSPACE_ID,
        {
          id: DEFAULT_WORKSPACE_ID,
          tenantId: DEFAULT_TENANT_ID,
          slug: 'default',
          name: 'Default Workspace',
          description: 'Default workspace',
          createdAt: now,
          updatedAt: now,
        },
      ],
    ]);
    /** @type {Map<string, any>} */
    this.users = new Map();
    /** @type {Map<string, any>} */
    this.memberships = new Map();
    /** @type {Map<string, any>} */
    this.sessions = new Map();
    /** @type {Map<string, any>} */
    this.upstreamServers = new Map();
    /** @type {Map<string, any>} */
    this.upstreamTools = new Map();
  }

  /** @param {{ slug: string; name: string; plan?: string; settings?: Record<string, unknown> }} input */
  async createTenant(input) {
    const slug = assertSlug(input.slug, 'slug');
    const name = String(input.name || '').trim();
    if (!name) throw new TenancyError('Organization name is required', 400, 'INVALID_NAME');
    for (const t of this.tenants.values()) {
      if (t.slug === slug) throw new TenancyError(`Organization slug '${slug}' already exists`, 409, 'SLUG_EXISTS');
    }
    const plan = input.plan && VALID_PLANS.includes(/** @type {any} */ (input.plan)) ? input.plan : 'free';
    const now = new Date().toISOString();
    const tenant = {
      id: crypto.randomUUID(),
      slug,
      name: name.slice(0, 120),
      plan,
      status: 'active',
      settings: input.settings || {},
      createdAt: now,
      updatedAt: now,
    };
    this.tenants.set(tenant.id, tenant);
    const ws = {
      id: crypto.randomUUID(),
      tenantId: tenant.id,
      slug: 'default',
      name: 'Default Workspace',
      description: 'Default workspace',
      createdAt: now,
      updatedAt: now,
    };
    this.workspaces.set(ws.id, ws);
    return { ...tenant };
  }

  /** @param {string} tenantId */
  async getTenant(tenantId) {
    const t = this.tenants.get(tenantId);
    return t ? { ...t } : null;
  }

  /** @param {string} slug */
  async getTenantBySlug(slug) {
    const s = String(slug || '').trim().toLowerCase();
    for (const t of this.tenants.values()) {
      if (t.slug === s) return { ...t };
    }
    return null;
  }

  async listAllTenants() {
    return Array.from(this.tenants.values()).map((t) => ({ ...t }));
  }

  /** @param {string} userId */
  async listTenantsForUser(userId) {
    const out = [];
    for (const m of this.memberships.values()) {
      if (m.userId === userId) {
        const t = this.tenants.get(m.tenantId);
        if (t) out.push({ ...t, role: m.role });
      }
    }
    return out;
  }

  /** @param {string} tenantId @param {{ name?: string; plan?: string; status?: string; settings?: Record<string, unknown> }} patch */
  async updateTenant(tenantId, patch) {
    const t = this.tenants.get(tenantId);
    if (!t) throw new TenancyError('Organization not found', 404, 'TENANT_NOT_FOUND');
    if (patch.name !== undefined) t.name = String(patch.name).trim().slice(0, 120) || t.name;
    if (patch.plan !== undefined && VALID_PLANS.includes(/** @type {any} */ (patch.plan))) t.plan = patch.plan;
    if (patch.status === 'active' || patch.status === 'suspended') t.status = patch.status;
    if (patch.settings && typeof patch.settings === 'object') t.settings = patch.settings;
    t.updatedAt = new Date().toISOString();
    return { ...t };
  }

  /** @param {string} tenantId @param {{ slug: string; name: string; description?: string }} input */
  async createWorkspace(tenantId, input) {
    const tid = assertValidTenantId(tenantId);
    if (!this.tenants.has(tid)) throw new TenancyError('Organization not found', 404, 'TENANT_NOT_FOUND');
    const slug = assertSlug(input.slug, 'workspace slug');
    const name = String(input.name || '').trim();
    if (!name) throw new TenancyError('Workspace name is required', 400, 'INVALID_NAME');
    for (const w of this.workspaces.values()) {
      if (w.tenantId === tid && w.slug === slug) {
        throw new TenancyError(`Workspace slug '${slug}' already exists in this organization`, 409, 'SLUG_EXISTS');
      }
    }
    const now = new Date().toISOString();
    const ws = {
      id: crypto.randomUUID(),
      tenantId: tid,
      slug,
      name: name.slice(0, 120),
      description: String(input.description || '').slice(0, 500),
      createdAt: now,
      updatedAt: now,
    };
    this.workspaces.set(ws.id, ws);
    return { ...ws };
  }

  /** @param {string} tenantId */
  async listWorkspaces(tenantId) {
    const tid = assertValidTenantId(tenantId);
    return Array.from(this.workspaces.values())
      .filter((w) => w.tenantId === tid)
      .map((w) => ({ ...w }));
  }

  /** @param {{ email: string; name: string; password?: string }} input */
  async createUser(input) {
    const email = assertEmail(input.email);
    for (const u of this.users.values()) {
      if (u.email === email) throw new TenancyError('Email is already registered', 409, 'EMAIL_EXISTS');
    }
    const name = String(input.name || email.split('@')[0]).trim().slice(0, 120);
    const passwordHash = input.password ? hashPassword(input.password) : null;
    const now = new Date().toISOString();
    const user = { id: crypto.randomUUID(), email, name, passwordHash, status: 'active', createdAt: now, updatedAt: now };
    this.users.set(user.id, user);
    const { passwordHash: _omit, ...pub } = user;
    return pub;
  }

  /** @param {string} email */
  async getUserByEmail(email) {
    const e = String(email || '').trim().toLowerCase();
    for (const u of this.users.values()) {
      if (u.email === e) return { ...u };
    }
    return null;
  }

  /** @param {string} userId @param {string} newHash */
  async updateUserPasswordHash(userId, newHash) {
    const u = this.users.get(userId);
    if (!u) return false;
    u.passwordHash = newHash;
    u.updatedAt = new Date().toISOString();
    return true;
  }

  /** @param {string} userId */
  async getUserById(userId) {
    const u = this.users.get(userId);
    if (!u) return null;
    const { passwordHash: _omit, ...pub } = u;
    return pub;
  }

  /** @param {string} tenantId @param {string} userId @param {string} role */
  async addMember(tenantId, userId, role) {
    const tid = assertValidTenantId(tenantId);
    const safeRole = assertRole(role);
    const key = `${tid}:${userId}`;
    const now = new Date().toISOString();
    const existing = this.memberships.get(key);
    const m = { tenantId: tid, userId, role: safeRole, createdAt: existing?.createdAt || now, updatedAt: now };
    this.memberships.set(key, m);
    return { ...m };
  }

  /** @param {string} tenantId @param {string} userId */
  async getMembership(tenantId, userId) {
    const m = this.memberships.get(`${tenantId}:${userId}`);
    return m ? { ...m } : null;
  }

  /** @param {string} tenantId */
  async listMembers(tenantId) {
    const tid = assertValidTenantId(tenantId);
    const out = [];
    for (const m of this.memberships.values()) {
      if (m.tenantId === tid) {
        const u = this.users.get(m.userId);
        if (u) {
          out.push({
            userId: u.id,
            email: u.email,
            name: u.name,
            status: u.status,
            role: m.role,
            createdAt: m.createdAt,
            updatedAt: m.updatedAt,
          });
        }
      }
    }
    return out;
  }

  /** @param {string} tenantId @param {string} userId @param {string} role */
  async updateMemberRole(tenantId, userId, role) {
    const tid = assertValidTenantId(tenantId);
    const safeRole = assertRole(role);
    const key = `${tid}:${userId}`;
    const m = this.memberships.get(key);
    if (!m) throw new TenancyError('Membership not found', 404, 'MEMBERSHIP_NOT_FOUND');
    if (m.role === 'owner' && safeRole !== 'owner') {
      const owners = Array.from(this.memberships.values()).filter((x) => x.tenantId === tid && x.role === 'owner');
      if (owners.length <= 1) {
        throw new TenancyError('Cannot demote the last owner of an organization', 409, 'LAST_OWNER');
      }
    }
    m.role = safeRole;
    m.updatedAt = new Date().toISOString();
    return { ...m };
  }

  /** @param {string} tenantId @param {string} userId */
  async removeMember(tenantId, userId) {
    const tid = assertValidTenantId(tenantId);
    const key = `${tid}:${userId}`;
    const m = this.memberships.get(key);
    if (!m) throw new TenancyError('Membership not found', 404, 'MEMBERSHIP_NOT_FOUND');
    if (m.role === 'owner') {
      const owners = Array.from(this.memberships.values()).filter((x) => x.tenantId === tid && x.role === 'owner');
      if (owners.length <= 1) {
        throw new TenancyError('Cannot remove the last owner of an organization', 409, 'LAST_OWNER');
      }
    }
    this.memberships.delete(key);
    return { removed: true };
  }

  /** @param {string} userId @param {string} tenantId @param {number} [ttlMs] */
  async createSession(userId, tenantId, ttlMs = 7 * 24 * 60 * 60 * 1000) {
    const rawToken = `ngs_${crypto.randomBytes(32).toString('base64url')}`;
    const csrfToken = crypto.randomBytes(24).toString('base64url');
    const tokenHash = hashSessionSecret(rawToken);
    const csrfTokenHash = hashSessionSecret(csrfToken);
    const now = Date.now();
    const session = {
      id: crypto.randomUUID(),
      userId,
      tenantId: assertValidTenantId(tenantId),
      tokenHash,
      csrfTokenHash,
      expiresAt: new Date(now + ttlMs).toISOString(),
      revokedAt: null,
      createdAt: new Date(now).toISOString(),
      lastSeenAt: new Date(now).toISOString(),
    };
    this.sessions.set(tokenHash, session);
    return { rawToken, csrfToken, session: { id: session.id, userId, tenantId: session.tenantId, expiresAt: session.expiresAt } };
  }

  /** @param {string} rawToken */
  async authenticateSession(rawToken) {
    if (!rawToken) return null;
    const tokenHash = hashSessionSecret(rawToken);
    const s = this.sessions.get(tokenHash);
    if (!s || s.revokedAt) return null;
    if (Date.parse(s.expiresAt) <= Date.now()) return null;
    const user = this.users.get(s.userId);
    if (!user || user.status !== 'active') return null;
    const m = this.memberships.get(`${s.tenantId}:${s.userId}`);
    if (!m) return null;
    s.lastSeenAt = new Date().toISOString();
    return {
      sessionId: s.id,
      userId: user.id,
      email: user.email,
      name: user.name,
      tenantId: s.tenantId,
      role: m.role,
      csrfTokenHash: s.csrfTokenHash,
    };
  }

  /** @param {string} sessionId @param {string} tenantId */
  async switchSessionTenant(sessionId, tenantId) {
    const tid = assertValidTenantId(tenantId);
    for (const s of this.sessions.values()) {
      if (s.id === sessionId && !s.revokedAt) {
        const m = this.memberships.get(`${tid}:${s.userId}`);
        if (!m) throw new TenancyError('Forbidden: user is not a member of the target organization', 403, 'NOT_A_MEMBER');
        s.tenantId = tid;
        return { tenantId: tid, role: m.role };
      }
    }
    throw new TenancyError('Session not found', 404, 'SESSION_NOT_FOUND');
  }

  /** @param {string} rawToken */
  async revokeSession(rawToken) {
    if (!rawToken) return;
    const s = this.sessions.get(hashSessionSecret(rawToken));
    if (s) s.revokedAt = new Date().toISOString();
  }

  /** @param {string} tenantId @param {any} input */
  async registerUpstreamServer(tenantId, input) {
    const tid = assertValidTenantId(tenantId);
    const id = String(input.id || '').trim();
    if (!SERVER_ID_RE.test(id)) throw new TenancyError('Invalid server id', 400, 'INVALID_SERVER_ID');
    const transport = input.transport;
    if (transport !== 'stdio' && transport !== 'streamable_http') {
      throw new TenancyError("transport must be 'stdio' or 'streamable_http'", 400, 'INVALID_TRANSPORT');
    }
    const key = `${tid}:${id}`;
    if (this.upstreamServers.has(key)) {
      throw new TenancyError(`Upstream server '${id}' already exists in this organization`, 409, 'SERVER_EXISTS');
    }
    const now = new Date().toISOString();
    const row = {
      tenantId: tid,
      id,
      workspaceId: input.workspaceId || null,
      transport,
      command: input.command || null,
      args: Array.isArray(input.args) ? input.args.map(String) : [],
      url: input.url || null,
      config: input.config && typeof input.config === 'object' ? input.config : {},
      status: 'active',
      createdAt: now,
      updatedAt: now,
    };
    this.upstreamServers.set(key, row);
    return { ...row };
  }

  /** @param {string} tenantId */
  async listUpstreamServers(tenantId) {
    const tid = assertValidTenantId(tenantId);
    return Array.from(this.upstreamServers.values())
      .filter((s) => s.tenantId === tid)
      .map((s) => ({ ...s }));
  }

  /** @param {string} tenantId @param {string} serverId @param {any} patch */
  async updateUpstreamServer(tenantId, serverId, patch) {
    const tid = assertValidTenantId(tenantId);
    const s = this.upstreamServers.get(`${tid}:${serverId}`);
    if (!s) throw new TenancyError(`Upstream server '${serverId}' not found`, 404, 'SERVER_NOT_FOUND');
    if (patch.status === 'active' || patch.status === 'disabled' || patch.status === 'error') s.status = patch.status;
    if (patch.url !== undefined) s.url = patch.url;
    if (patch.config && typeof patch.config === 'object') s.config = patch.config;
    s.updatedAt = new Date().toISOString();
    return { ...s };
  }

  /** @param {string} tenantId @param {string} serverId */
  async removeUpstreamServer(tenantId, serverId) {
    const tid = assertValidTenantId(tenantId);
    const key = `${tid}:${serverId}`;
    if (!this.upstreamServers.delete(key)) {
      throw new TenancyError(`Upstream server '${serverId}' not found`, 404, 'SERVER_NOT_FOUND');
    }
    for (const [tk, tv] of this.upstreamTools.entries()) {
      if (tv.tenantId === tid && tv.serverId === serverId) this.upstreamTools.delete(tk);
    }
    return { deleted: true };
  }

  /** @param {string} tenantId @param {string} serverId @param {Array<{ toolName: string; description?: string; inputSchema?: Record<string, unknown> }>} tools */
  async upsertUpstreamTools(tenantId, serverId, tools) {
    const tid = assertValidTenantId(tenantId);
    if (!this.upstreamServers.has(`${tid}:${serverId}`)) {
      throw new TenancyError(`Upstream server '${serverId}' not found`, 404, 'SERVER_NOT_FOUND');
    }
    const now = new Date().toISOString();
    const out = [];
    for (const t of tools) {
      const schemaHash = sha256Canonical({ name: t.toolName, description: t.description || '', inputSchema: t.inputSchema || {} });
      const row = {
        tenantId: tid,
        serverId,
        toolName: String(t.toolName),
        description: String(t.description || ''),
        inputSchema: t.inputSchema || {},
        schemaHash,
        status: 'active',
        discoveredAt: now,
        updatedAt: now,
      };
      this.upstreamTools.set(`${tid}:${serverId}:${row.toolName}`, row);
      out.push({ ...row });
    }
    return out;
  }

  /** @param {string} tenantId @param {string} [serverId] */
  async listUpstreamTools(tenantId, serverId) {
    const tid = assertValidTenantId(tenantId);
    return Array.from(this.upstreamTools.values())
      .filter((t) => t.tenantId === tid && (!serverId || t.serverId === serverId))
      .map((t) => ({ ...t }));
  }
}

/**
 * PostgreSQL-backed multi-tenant store enforcing RLS via `withTenant()`.
 */
export class PostgresTenantStore {
  /** @param {any} pool */
  constructor(pool) {
    this.pool = pool;
  }

  /** @param {{ slug: string; name: string; plan?: string; settings?: Record<string, unknown> }} input */
  async createTenant(input) {
    const slug = assertSlug(input.slug, 'slug');
    const name = String(input.name || '').trim();
    if (!name) throw new TenancyError('Organization name is required', 400, 'INVALID_NAME');
    const plan = input.plan && VALID_PLANS.includes(/** @type {any} */ (input.plan)) ? input.plan : 'free';
    const tenantId = crypto.randomUUID();
    try {
      const res = await this.pool.query(
        `INSERT INTO tenants (id, slug, name, plan, status, settings)
         VALUES ($1, $2, $3, $4, 'active', $5::jsonb)
         RETURNING *`,
        [tenantId, slug, name.slice(0, 120), plan, JSON.stringify(input.settings || {})]
      );
      await withTenant(this.pool, tenantId, async (client) => {
        await client.query(
          `INSERT INTO workspaces (id, tenant_id, slug, name, description)
           VALUES ($1, $2, 'default', 'Default Workspace', 'Default workspace')
           ON CONFLICT (tenant_id, slug) DO NOTHING`,
          [crypto.randomUUID(), tenantId]
        );
        await client.query(
          `INSERT INTO audit_chain_heads (tenant_id, seq, head_hash)
           VALUES ($1, 0, repeat('0', 64))
           ON CONFLICT (tenant_id) DO NOTHING`,
          [tenantId]
        );
      });
      return mapTenant(res.rows[0]);
    } catch (err) {
      if (/** @type {any} */ (err)?.code === '23505') {
        throw new TenancyError(`Organization slug '${slug}' already exists`, 409, 'SLUG_EXISTS');
      }
      throw err;
    }
  }

  /** @param {string} tenantId */
  async getTenant(tenantId) {
    const tid = assertValidTenantId(tenantId);
    const res = await this.pool.query('SELECT * FROM tenants WHERE id = $1', [tid]);
    return res.rows.length > 0 ? mapTenant(res.rows[0]) : null;
  }

  /** @param {string} slug */
  async getTenantBySlug(slug) {
    const res = await this.pool.query('SELECT * FROM tenants WHERE slug = $1', [
      String(slug || '').trim().toLowerCase(),
    ]);
    return res.rows.length > 0 ? mapTenant(res.rows[0]) : null;
  }

  async listAllTenants() {
    const res = await this.pool.query('SELECT * FROM tenants ORDER BY created_at ASC');
    return res.rows.map(mapTenant);
  }

  /** @param {string} userId */
  async listTenantsForUser(userId) {
    const res = await this.pool.query(
      `SELECT t.*, m.role
       FROM tenants t
       JOIN memberships m ON m.tenant_id = t.id
       WHERE m.user_id = $1
       ORDER BY t.created_at ASC`,
      [userId]
    );
    return res.rows.map((r) => ({ ...mapTenant(r), role: String(r.role) }));
  }

  /** @param {string} tenantId @param {{ name?: string; plan?: string; status?: string; settings?: Record<string, unknown> }} patch */
  async updateTenant(tenantId, patch) {
    const tid = assertValidTenantId(tenantId);
    const sets = ['updated_at = NOW()'];
    /** @type {unknown[]} */
    const params = [tid];
    if (patch.name !== undefined) {
      params.push(String(patch.name).trim().slice(0, 120));
      sets.push(`name = $${params.length}`);
    }
    if (patch.plan !== undefined && VALID_PLANS.includes(/** @type {any} */ (patch.plan))) {
      params.push(patch.plan);
      sets.push(`plan = $${params.length}`);
    }
    if (patch.status === 'active' || patch.status === 'suspended') {
      params.push(patch.status);
      sets.push(`status = $${params.length}`);
    }
    if (patch.settings && typeof patch.settings === 'object') {
      params.push(JSON.stringify(patch.settings));
      sets.push(`settings = $${params.length}::jsonb`);
    }
    const res = await this.pool.query(
      `UPDATE tenants SET ${sets.join(', ')} WHERE id = $1 RETURNING *`,
      params
    );
    if (res.rows.length === 0) throw new TenancyError('Organization not found', 404, 'TENANT_NOT_FOUND');
    return mapTenant(res.rows[0]);
  }

  /** @param {string} tenantId @param {{ slug: string; name: string; description?: string }} input */
  async createWorkspace(tenantId, input) {
    const tid = assertValidTenantId(tenantId);
    const slug = assertSlug(input.slug, 'workspace slug');
    const name = String(input.name || '').trim();
    if (!name) throw new TenancyError('Workspace name is required', 400, 'INVALID_NAME');
    try {
      return await withTenant(this.pool, tid, async (client) => {
        const res = await client.query(
          `INSERT INTO workspaces (id, tenant_id, slug, name, description)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING *`,
          [crypto.randomUUID(), tid, slug, name.slice(0, 120), String(input.description || '').slice(0, 500)]
        );
        return mapWorkspace(res.rows[0]);
      });
    } catch (err) {
      if (/** @type {any} */ (err)?.code === '23505') {
        throw new TenancyError(`Workspace slug '${slug}' already exists in this organization`, 409, 'SLUG_EXISTS');
      }
      throw err;
    }
  }

  /** @param {string} tenantId */
  async listWorkspaces(tenantId) {
    return withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query('SELECT * FROM workspaces ORDER BY created_at ASC');
      return res.rows.map(mapWorkspace);
    });
  }

  /** @param {{ email: string; name: string; password?: string }} input */
  async createUser(input) {
    const email = assertEmail(input.email);
    const name = String(input.name || email.split('@')[0]).trim().slice(0, 120);
    const passwordHash = input.password ? hashPassword(input.password) : null;
    try {
      const res = await this.pool.query(
        `INSERT INTO users (id, email, name, password_hash, status)
         VALUES ($1, $2, $3, $4, 'active')
         RETURNING id, email, name, status, created_at, updated_at`,
        [crypto.randomUUID(), email, name, passwordHash]
      );
      return mapUser(res.rows[0]);
    } catch (err) {
      if (/** @type {any} */ (err)?.code === '23505') {
        throw new TenancyError('Email is already registered', 409, 'EMAIL_EXISTS');
      }
      throw err;
    }
  }

  /** @param {string} email */
  async getUserByEmail(email) {
    const res = await this.pool.query(
      'SELECT id, email, name, password_hash, status, created_at, updated_at FROM users WHERE email = $1',
      [String(email || '').trim().toLowerCase()]
    );
    if (res.rows.length === 0) return null;
    const r = res.rows[0];
    return { ...mapUser(r), passwordHash: r.password_hash ? String(r.password_hash) : null };
  }

  /** @param {string} userId @param {string} newHash */
  async updateUserPasswordHash(userId, newHash) {
    const res = await this.pool.query(
      'UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1 RETURNING id',
      [userId, newHash]
    );
    return res.rows.length > 0;
  }

  /** @param {string} userId */
  async getUserById(userId) {
    const res = await this.pool.query(
      'SELECT id, email, name, status, created_at, updated_at FROM users WHERE id = $1',
      [userId]
    );
    return res.rows.length > 0 ? mapUser(res.rows[0]) : null;
  }

  /** @param {string} tenantId @param {string} userId @param {string} role */
  async addMember(tenantId, userId, role) {
    const tid = assertValidTenantId(tenantId);
    const safeRole = assertRole(role);
    return withTenant(this.pool, tid, async (client) => {
      const res = await client.query(
        `INSERT INTO memberships (tenant_id, user_id, role)
         VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, user_id) DO UPDATE
         SET role = EXCLUDED.role, updated_at = NOW()
         RETURNING tenant_id, user_id, role, created_at, updated_at`,
        [tid, userId, safeRole]
      );
      const r = res.rows[0];
      return {
        tenantId: String(r.tenant_id),
        userId: String(r.user_id),
        role: String(r.role),
        createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
        updatedAt: r.updated_at instanceof Date ? r.updated_at.toISOString() : String(r.updated_at),
      };
    });
  }

  /** @param {string} tenantId @param {string} userId */
  async getMembership(tenantId, userId) {
    const tid = assertValidTenantId(tenantId);
    return withTenant(this.pool, tid, async (client) => {
      const res = await client.query(
        'SELECT tenant_id, user_id, role, created_at, updated_at FROM memberships WHERE user_id = $1',
        [userId]
      );
      if (res.rows.length === 0) return null;
      const r = res.rows[0];
      return {
        tenantId: String(r.tenant_id),
        userId: String(r.user_id),
        role: String(r.role),
        createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
        updatedAt: r.updated_at instanceof Date ? r.updated_at.toISOString() : String(r.updated_at),
      };
    });
  }

  /** @param {string} tenantId */
  async listMembers(tenantId) {
    return withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query(
        `SELECT u.id AS user_id, u.email, u.name, u.status, m.role, m.created_at, m.updated_at
         FROM memberships m
         JOIN users u ON u.id = m.user_id
         ORDER BY m.created_at ASC`
      );
      return res.rows.map((r) => ({
        userId: String(r.user_id),
        email: String(r.email),
        name: String(r.name),
        status: String(r.status),
        role: String(r.role),
        createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
        updatedAt: r.updated_at instanceof Date ? r.updated_at.toISOString() : String(r.updated_at),
      }));
    });
  }

  /** @param {string} tenantId @param {string} userId @param {string} role */
  async updateMemberRole(tenantId, userId, role) {
    const tid = assertValidTenantId(tenantId);
    const safeRole = assertRole(role);
    return withTenant(this.pool, tid, async (client) => {
      const cur = await client.query('SELECT role FROM memberships WHERE user_id = $1 FOR UPDATE', [userId]);
      if (cur.rows.length === 0) throw new TenancyError('Membership not found', 404, 'MEMBERSHIP_NOT_FOUND');
      if (cur.rows[0].role === 'owner' && safeRole !== 'owner') {
        const owners = await client.query("SELECT COUNT(*)::int AS cnt FROM memberships WHERE role = 'owner'");
        if (Number(owners.rows[0].cnt) <= 1) {
          throw new TenancyError('Cannot demote the last owner of an organization', 409, 'LAST_OWNER');
        }
      }
      const res = await client.query(
        'UPDATE memberships SET role = $2, updated_at = NOW() WHERE user_id = $1 RETURNING tenant_id, user_id, role, created_at, updated_at',
        [userId, safeRole]
      );
      const r = res.rows[0];
      return {
        tenantId: String(r.tenant_id),
        userId: String(r.user_id),
        role: String(r.role),
        createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
        updatedAt: r.updated_at instanceof Date ? r.updated_at.toISOString() : String(r.updated_at),
      };
    });
  }

  /** @param {string} tenantId @param {string} userId */
  async removeMember(tenantId, userId) {
    const tid = assertValidTenantId(tenantId);
    return withTenant(this.pool, tid, async (client) => {
      const cur = await client.query('SELECT role FROM memberships WHERE user_id = $1 FOR UPDATE', [userId]);
      if (cur.rows.length === 0) throw new TenancyError('Membership not found', 404, 'MEMBERSHIP_NOT_FOUND');
      if (cur.rows[0].role === 'owner') {
        const owners = await client.query("SELECT COUNT(*)::int AS cnt FROM memberships WHERE role = 'owner'");
        if (Number(owners.rows[0].cnt) <= 1) {
          throw new TenancyError('Cannot remove the last owner of an organization', 409, 'LAST_OWNER');
        }
      }
      await client.query('DELETE FROM memberships WHERE user_id = $1', [userId]);
      return { removed: true };
    });
  }

  /** @param {string} userId @param {string} tenantId @param {number} [ttlMs] */
  async createSession(userId, tenantId, ttlMs = 7 * 24 * 60 * 60 * 1000) {
    const tid = assertValidTenantId(tenantId);
    const rawToken = `ngs_${crypto.randomBytes(32).toString('base64url')}`;
    const csrfToken = crypto.randomBytes(24).toString('base64url');
    const tokenHash = hashSessionSecret(rawToken);
    const csrfTokenHash = hashSessionSecret(csrfToken);
    const id = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + ttlMs);
    await this.pool.query(
      `INSERT INTO user_sessions (id, user_id, tenant_id, token_hash, csrf_token_hash, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [id, userId, tid, tokenHash, csrfTokenHash, expiresAt]
    );
    return { rawToken, csrfToken, session: { id, userId, tenantId: tid, expiresAt: expiresAt.toISOString() } };
  }

  /** @param {string} rawToken */
  async authenticateSession(rawToken) {
    if (!rawToken) return null;
    const tokenHash = hashSessionSecret(rawToken);
    const sRes = await this.pool.query(
      `SELECT s.id, s.user_id, s.tenant_id, s.csrf_token_hash, u.email, u.name, u.status
       FROM user_sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > NOW()
       LIMIT 1`,
      [tokenHash]
    );
    if (sRes.rows.length === 0) return null;
    const row = sRes.rows[0];
    if (row.status !== 'active') return null;

    const m = await this.getMembership(String(row.tenant_id), String(row.user_id));
    if (!m) return null;

    this.pool.query('UPDATE user_sessions SET last_seen_at = NOW() WHERE id = $1', [row.id]).catch(() => {});
    return {
      sessionId: String(row.id),
      userId: String(row.user_id),
      email: String(row.email),
      name: String(row.name),
      tenantId: String(row.tenant_id),
      role: m.role,
      csrfTokenHash: String(row.csrf_token_hash),
    };
  }

  /** @param {string} sessionId @param {string} tenantId */
  async switchSessionTenant(sessionId, tenantId) {
    const tid = assertValidTenantId(tenantId);
    const sRes = await this.pool.query(
      'SELECT user_id FROM user_sessions WHERE id = $1 AND revoked_at IS NULL AND expires_at > NOW()',
      [sessionId]
    );
    if (sRes.rows.length === 0) throw new TenancyError('Session not found', 404, 'SESSION_NOT_FOUND');
    const userId = String(sRes.rows[0].user_id);
    const m = await this.getMembership(tid, userId);
    if (!m) throw new TenancyError('Forbidden: user is not a member of the target organization', 403, 'NOT_A_MEMBER');
    await this.pool.query('UPDATE user_sessions SET tenant_id = $2, last_seen_at = NOW() WHERE id = $1', [
      sessionId,
      tid,
    ]);
    return { tenantId: tid, role: m.role };
  }

  /** @param {string} rawToken */
  async revokeSession(rawToken) {
    if (!rawToken) return;
    await this.pool.query('UPDATE user_sessions SET revoked_at = NOW() WHERE token_hash = $1', [
      hashSessionSecret(rawToken),
    ]);
  }

  /** @param {string} tenantId @param {any} input */
  async registerUpstreamServer(tenantId, input) {
    const tid = assertValidTenantId(tenantId);
    const id = String(input.id || '').trim();
    if (!SERVER_ID_RE.test(id)) throw new TenancyError('Invalid server id', 400, 'INVALID_SERVER_ID');
    const transport = input.transport;
    if (transport !== 'stdio' && transport !== 'streamable_http') {
      throw new TenancyError("transport must be 'stdio' or 'streamable_http'", 400, 'INVALID_TRANSPORT');
    }
    try {
      return await withTenant(this.pool, tid, async (client) => {
        const res = await client.query(
          `INSERT INTO upstream_servers (tenant_id, id, workspace_id, transport, command, args, url, config, status)
           VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8::jsonb, 'active')
           RETURNING *`,
          [
            tid,
            id,
            input.workspaceId || null,
            transport,
            input.command || null,
            JSON.stringify(Array.isArray(input.args) ? input.args.map(String) : []),
            input.url || null,
            JSON.stringify(input.config && typeof input.config === 'object' ? input.config : {}),
          ]
        );
        return mapUpstreamServer(res.rows[0]);
      });
    } catch (err) {
      if (/** @type {any} */ (err)?.code === '23505') {
        throw new TenancyError(`Upstream server '${id}' already exists in this organization`, 409, 'SERVER_EXISTS');
      }
      throw err;
    }
  }

  /** @param {string} tenantId */
  async listUpstreamServers(tenantId) {
    return withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query('SELECT * FROM upstream_servers ORDER BY created_at ASC');
      return res.rows.map(mapUpstreamServer);
    });
  }

  /** @param {string} tenantId @param {string} serverId @param {any} patch */
  async updateUpstreamServer(tenantId, serverId, patch) {
    return withTenant(this.pool, tenantId, async (client) => {
      const sets = ['updated_at = NOW()'];
      /** @type {unknown[]} */
      const params = [serverId];
      if (patch.status === 'active' || patch.status === 'disabled' || patch.status === 'error') {
        params.push(patch.status);
        sets.push(`status = $${params.length}`);
      }
      if (patch.url !== undefined) {
        params.push(patch.url);
        sets.push(`url = $${params.length}`);
      }
      if (patch.config && typeof patch.config === 'object') {
        params.push(JSON.stringify(patch.config));
        sets.push(`config = $${params.length}::jsonb`);
      }
      const res = await client.query(
        `UPDATE upstream_servers SET ${sets.join(', ')} WHERE id = $1 RETURNING *`,
        params
      );
      if (res.rows.length === 0) {
        throw new TenancyError(`Upstream server '${serverId}' not found`, 404, 'SERVER_NOT_FOUND');
      }
      return mapUpstreamServer(res.rows[0]);
    });
  }

  /** @param {string} tenantId @param {string} serverId */
  async removeUpstreamServer(tenantId, serverId) {
    return withTenant(this.pool, tenantId, async (client) => {
      const res = await client.query('DELETE FROM upstream_servers WHERE id = $1 RETURNING id', [serverId]);
      if (res.rows.length === 0) {
        throw new TenancyError(`Upstream server '${serverId}' not found`, 404, 'SERVER_NOT_FOUND');
      }
      return { deleted: true };
    });
  }

  /** @param {string} tenantId @param {string} serverId @param {Array<{ toolName: string; description?: string; inputSchema?: Record<string, unknown> }>} tools */
  async upsertUpstreamTools(tenantId, serverId, tools) {
    const tid = assertValidTenantId(tenantId);
    return withTenant(this.pool, tid, async (client) => {
      const exists = await client.query('SELECT id FROM upstream_servers WHERE id = $1', [serverId]);
      if (exists.rows.length === 0) {
        throw new TenancyError(`Upstream server '${serverId}' not found`, 404, 'SERVER_NOT_FOUND');
      }
      const out = [];
      for (const t of tools) {
        const schemaHash = sha256Canonical({
          name: t.toolName,
          description: t.description || '',
          inputSchema: t.inputSchema || {},
        });
        const res = await client.query(
          `INSERT INTO upstream_tools (tenant_id, server_id, tool_name, description, input_schema, schema_hash, status)
           VALUES ($1, $2, $3, $4, $5::jsonb, $6, 'active')
           ON CONFLICT (tenant_id, server_id, tool_name) DO UPDATE
           SET description = EXCLUDED.description,
               input_schema = EXCLUDED.input_schema,
               schema_hash = EXCLUDED.schema_hash,
               updated_at = NOW()
           RETURNING *`,
          [tid, serverId, String(t.toolName), String(t.description || ''), JSON.stringify(t.inputSchema || {}), schemaHash]
        );
        out.push(mapUpstreamTool(res.rows[0]));
      }
      return out;
    });
  }

  /** @param {string} tenantId @param {string} [serverId] */
  async listUpstreamTools(tenantId, serverId) {
    return withTenant(this.pool, tenantId, async (client) => {
      const res = serverId
        ? await client.query('SELECT * FROM upstream_tools WHERE server_id = $1 ORDER BY tool_name ASC', [serverId])
        : await client.query('SELECT * FROM upstream_tools ORDER BY server_id ASC, tool_name ASC');
      return res.rows.map(mapUpstreamTool);
    });
  }
}
