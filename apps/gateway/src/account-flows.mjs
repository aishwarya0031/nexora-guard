import crypto from 'node:crypto';
import { ROLE_RANK, TenancyError, hashPassword } from './tenancy.mjs';

const COMMON_WEAK_PASSWORDS = new Set([
  'password1234',
  'password12345',
  'qwerty123456',
  '123456789012',
  'changeme1234',
  'letmein12345',
  'admin1234567',
]);

export const MAX_FAILED_LOGIN_ATTEMPTS = 5;
export const LOGIN_LOCKOUT_MS = 15 * 60 * 1000;
export const EMAIL_VERIFY_TTL_MS = 24 * 60 * 60 * 1000;
export const PASSWORD_RESET_TTL_MS = 60 * 60 * 1000;
export const INVITATION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

/**
 * Validates password strength policy:
 * - At least 12 characters (max 200)
 * - Rejects known common weak passwords
 * - Requires at least 2 distinct character classes (lower/upper/digit/symbol)
 * @param {string} password
 */
export function validatePasswordPolicy(password) {
  if (typeof password !== 'string') {
    throw new TenancyError('Password must be a string', 400, 'WEAK_PASSWORD');
  }
  if (password.length < 12) {
    throw new TenancyError('Password must be at least 12 characters long', 400, 'WEAK_PASSWORD');
  }
  if (password.length > 200) {
    throw new TenancyError('Password must not exceed 200 characters', 400, 'WEAK_PASSWORD');
  }
  if (COMMON_WEAK_PASSWORDS.has(password.toLowerCase())) {
    throw new TenancyError('Password is too common; choose a stronger passphrase', 400, 'WEAK_PASSWORD');
  }
  const classes =
    (/[a-z]/.test(password) ? 1 : 0) +
    (/[A-Z]/.test(password) ? 1 : 0) +
    (/[0-9]/.test(password) ? 1 : 0) +
    (/[^a-zA-Z0-9]/.test(password) ? 1 : 0);
  if (classes < 2) {
    throw new TenancyError(
      'Password must combine at least 2 character classes (lowercase, uppercase, digits, or symbols)',
      400,
      'WEAK_PASSWORD'
    );
  }
}

/**
 * Asserts that `inviterRole` is permitted to invite someone with `targetRole`.
 * Users may never invite a member with a higher privilege rank than their own.
 * @param {string} inviterRole
 * @param {string} targetRole
 */
export function assertCanInviteRole(inviterRole, targetRole) {
  const ir = ROLE_RANK[/** @type {keyof typeof ROLE_RANK} */ (inviterRole)] || 0;
  const tr = ROLE_RANK[/** @type {keyof typeof ROLE_RANK} */ (targetRole)] || 0;
  if (ir < ROLE_RANK.admin) {
    throw new TenancyError('Forbidden: only admin or owner can send invitations', 403, 'ROLE_FORBIDDEN');
  }
  if (tr === 0) {
    throw new TenancyError('Invalid invitation role', 400, 'INVALID_ROLE');
  }
  if (tr > ir) {
    throw new TenancyError(
      `Forbidden: role '${inviterRole}' cannot invite a member with higher role '${targetRole}'`,
      403,
      'ROLE_ESCALATION_BLOCKED'
    );
  }
}

/** @param {string} raw */
export function hashAccountToken(raw) {
  return crypto.createHash('sha256').update(String(raw), 'utf8').digest('hex');
}

function generateSignedToken(purpose) {
  const prefix =
    purpose === 'email_verify' ? 'ngv' : purpose === 'password_reset' ? 'ngr' : 'ngi';
  const raw = `${prefix}_${crypto.randomBytes(32).toString('base64url')}`;
  return { rawToken: raw, tokenHash: hashAccountToken(raw) };
}

/**
 * In-memory account flow store (email verification, password reset, invitations,
 * lockout state, and session revocation listing) for unit tests & non-DB runs.
 */
export class InMemoryAccountFlowStore {
  /** @param {any} tenantStore */
  constructor(tenantStore) {
    this.tenantStore = tenantStore;
    /** @type {Map<string, any>} */
    this.tokens = new Map();
    /** @type {Map<string, { failedAttempts: number; lockedUntil: number | null; emailVerifiedAt: string | null }>} */
    this.userSecurity = new Map();
  }

  _sec(userId) {
    if (!this.userSecurity.has(userId)) {
      this.userSecurity.set(userId, { failedAttempts: 0, lockedUntil: null, emailVerifiedAt: null });
    }
    return this.userSecurity.get(userId);
  }

  async isUserLocked(userId, nowMs = Date.now()) {
    const s = this._sec(userId);
    return Boolean(s.lockedUntil && s.lockedUntil > nowMs);
  }

  async recordFailedLogin(userId, nowMs = Date.now()) {
    const s = this._sec(userId);
    s.failedAttempts += 1;
    if (s.failedAttempts >= MAX_FAILED_LOGIN_ATTEMPTS) {
      s.lockedUntil = nowMs + LOGIN_LOCKOUT_MS;
    }
    return { failedAttempts: s.failedAttempts, lockedUntil: s.lockedUntil ? new Date(s.lockedUntil).toISOString() : null };
  }

  async clearLoginFailures(userId) {
    const s = this._sec(userId);
    s.failedAttempts = 0;
    s.lockedUntil = null;
  }

  async issueToken({ purpose, userId = null, tenantId = null, email, role = null, invitedBy = null, ttlMs, nowMs = Date.now() }) {
    const { rawToken, tokenHash } = generateSignedToken(purpose);
    const id = crypto.randomUUID();
    const expiresAt = new Date(nowMs + ttlMs).toISOString();
    const record = {
      id,
      purpose,
      userId,
      tenantId,
      email: String(email).trim().toLowerCase(),
      role,
      invitedBy,
      tokenHash,
      expiresAt,
      consumedAt: null,
      createdAt: new Date(nowMs).toISOString(),
    };
    this.tokens.set(tokenHash, record);
    return { id, rawToken, expiresAt, purpose, email: record.email, role };
  }

  async consumeToken(rawToken, expectedPurpose, nowMs = Date.now()) {
    if (typeof rawToken !== 'string' || rawToken.length < 16) return null;
    const rec = this.tokens.get(hashAccountToken(rawToken));
    if (!rec || rec.purpose !== expectedPurpose) return null;
    if (rec.consumedAt) return null;
    if (Date.parse(rec.expiresAt) <= nowMs) return null;
    rec.consumedAt = new Date(nowMs).toISOString();
    return { ...rec };
  }

  async markEmailVerified(userId, nowMs = Date.now()) {
    this._sec(userId).emailVerifiedAt = new Date(nowMs).toISOString();
    return true;
  }

  async resetPasswordAndRevokeSessions(userId, newPassword) {
    validatePasswordPolicy(newPassword);
    const u = this.tenantStore.users?.get(userId);
    if (!u) return false;
    u.passwordHash = hashPassword(newPassword);
    await this.clearLoginFailures(userId);
    await this.revokeAllSessionsForUser(userId);
    return true;
  }

  async listSessionsForUser(userId, nowMs = Date.now()) {
    const out = [];
    for (const s of this.tenantStore.sessions?.values?.() || []) {
      if (s.userId === userId && !s.revokedAt && Date.parse(s.expiresAt) > nowMs) {
        out.push({ id: s.id, tenantId: s.tenantId, createdAt: s.createdAt, expiresAt: s.expiresAt });
      }
    }
    return out;
  }

  async revokeSessionById(userId, sessionId) {
    for (const s of this.tenantStore.sessions?.values?.() || []) {
      if (s.id === sessionId && s.userId === userId && !s.revokedAt) {
        s.revokedAt = new Date().toISOString();
        return true;
      }
    }
    return false;
  }

  async revokeAllSessionsForUser(userId) {
    let count = 0;
    for (const s of this.tenantStore.sessions?.values?.() || []) {
      if (s.userId === userId && !s.revokedAt) {
        s.revokedAt = new Date().toISOString();
        count += 1;
      }
    }
    return count;
  }
}

/**
 * PostgreSQL-backed account flow store (requires migration 007).
 * Single-use token consumption is atomic via `UPDATE ... WHERE consumed_at IS NULL AND expires_at > NOW()`.
 */
export class PostgresAccountFlowStore {
  /** @param {any} pool */
  constructor(pool) {
    this.pool = pool;
  }

  async isUserLocked(userId) {
    const res = await this.pool.query(
      'SELECT locked_until FROM users WHERE id = $1 LIMIT 1',
      [userId]
    );
    const ts = res.rows[0]?.locked_until;
    return Boolean(ts && new Date(ts).getTime() > Date.now());
  }

  async recordFailedLogin(userId) {
    const res = await this.pool.query(
      `UPDATE users
       SET failed_login_attempts = failed_login_attempts + 1,
           locked_until = CASE
             WHEN failed_login_attempts + 1 >= $2 THEN NOW() + ($3 * INTERVAL '1 millisecond')
             ELSE locked_until
           END
       WHERE id = $1
       RETURNING failed_login_attempts, locked_until`,
      [userId, MAX_FAILED_LOGIN_ATTEMPTS, LOGIN_LOCKOUT_MS]
    );
    const row = res.rows[0];
    return {
      failedAttempts: Number(row?.failed_login_attempts || 0),
      lockedUntil: row?.locked_until ? new Date(row.locked_until).toISOString() : null,
    };
  }

  async clearLoginFailures(userId) {
    await this.pool.query(
      'UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = $1',
      [userId]
    );
  }

  async issueToken({ purpose, userId = null, tenantId = null, email, role = null, invitedBy = null, ttlMs }) {
    const { rawToken, tokenHash } = generateSignedToken(purpose);
    const id = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + ttlMs).toISOString();
    await this.pool.query(
      `INSERT INTO account_tokens (id, purpose, user_id, tenant_id, email, role, invited_by, token_hash, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::timestamptz)`,
      [id, purpose, userId, tenantId, String(email).trim().toLowerCase(), role, invitedBy, tokenHash, expiresAt]
    );
    return { id, rawToken, expiresAt, purpose, email: String(email).trim().toLowerCase(), role };
  }

  async consumeToken(rawToken, expectedPurpose) {
    if (typeof rawToken !== 'string' || rawToken.length < 16) return null;
    const tokenHash = hashAccountToken(rawToken);
    const res = await this.pool.query(
      `UPDATE account_tokens
       SET consumed_at = NOW()
       WHERE token_hash = $1
         AND purpose = $2
         AND consumed_at IS NULL
         AND expires_at > NOW()
       RETURNING id, purpose, user_id, tenant_id, email, role, invited_by, expires_at, consumed_at`,
      [tokenHash, expectedPurpose]
    );
    if (res.rows.length === 0) return null;
    const r = res.rows[0];
    return {
      id: String(r.id),
      purpose: String(r.purpose),
      userId: r.user_id ? String(r.user_id) : null,
      tenantId: r.tenant_id ? String(r.tenant_id) : null,
      email: String(r.email),
      role: r.role ? String(r.role) : null,
      invitedBy: r.invited_by ? String(r.invited_by) : null,
      expiresAt: r.expires_at instanceof Date ? r.expires_at.toISOString() : String(r.expires_at),
      consumedAt: r.consumed_at instanceof Date ? r.consumed_at.toISOString() : String(r.consumed_at),
    };
  }

  async markEmailVerified(userId) {
    const res = await this.pool.query(
      'UPDATE users SET email_verified_at = NOW() WHERE id = $1 RETURNING id',
      [userId]
    );
    return res.rows.length > 0;
  }

  async resetPasswordAndRevokeSessions(userId, newPassword) {
    validatePasswordPolicy(newPassword);
    const nextHash = hashPassword(newPassword);
    const res = await this.pool.query(
      `UPDATE users
       SET password_hash = $2,
           password_changed_at = NOW(),
           failed_login_attempts = 0,
           locked_until = NULL,
           updated_at = NOW()
       WHERE id = $1
       RETURNING id`,
      [userId, nextHash]
    );
    if (res.rows.length === 0) return false;
    await this.revokeAllSessionsForUser(userId);
    return true;
  }

  async listSessionsForUser(userId) {
    const res = await this.pool.query(
      `SELECT id, tenant_id, created_at, expires_at, last_seen_at
       FROM user_sessions
       WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > NOW()
       ORDER BY created_at DESC`,
      [userId]
    );
    return res.rows.map((r) => ({
      id: String(r.id),
      tenantId: String(r.tenant_id),
      createdAt: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
      expiresAt: r.expires_at instanceof Date ? r.expires_at.toISOString() : String(r.expires_at),
      lastSeenAt: r.last_seen_at instanceof Date ? r.last_seen_at.toISOString() : null,
    }));
  }

  async revokeSessionById(userId, sessionId) {
    const res = await this.pool.query(
      `UPDATE user_sessions
       SET revoked_at = NOW()
       WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
       RETURNING id`,
      [sessionId, userId]
    );
    return res.rows.length > 0;
  }

  async revokeAllSessionsForUser(userId) {
    const res = await this.pool.query(
      `UPDATE user_sessions
       SET revoked_at = NOW()
       WHERE user_id = $1 AND revoked_at IS NULL
       RETURNING id`,
      [userId]
    );
    return res.rows.length;
  }
}
