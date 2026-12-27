import crypto from 'node:crypto';
import { DEFAULT_TENANT_ID, assertValidTenantId, withTenant } from './tenant-db.mjs';

const CHECKPOINT_DOMAIN = 'nexora-guard-audit-checkpoint:v1';
const SAFE_KEY_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;

/**
 * Generates a fresh Ed25519 key pair encoded in PEM (PKCS#8 private, SPKI public).
 * Suitable for local key generation, rotation rehearsals, and automated tests.
 */
export function generateEd25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKeyPem: String(publicKey), privateKeyPem: String(privateKey) };
}

/**
 * Normalizes PEM values passed via env vars (supports literal `\n` escapes).
 * @param {string} raw
 */
export function normalizePem(raw) {
  return String(raw || '').replace(/\\n/g, '\n').trim();
}

/**
 * Builds the canonical signing message for a tenant audit checkpoint.
 * @param {{ tenantId: string; seq: number | string; headHash: string; createdAt: string }} cp
 */
export function canonicalCheckpointMessage(cp) {
  const tenantId = assertValidTenantId(cp.tenantId);
  const seq = String(cp.seq);
  if (!/^\d+$/.test(seq)) {
    throw new Error(`Invalid checkpoint sequence number: ${seq}`);
  }
  const headHash = String(cp.headHash || '').toLowerCase();
  if (!SHA256_HEX_RE.test(headHash)) {
    throw new Error('Invalid checkpoint headHash: expected 64-char SHA-256 hex');
  }
  const createdAtDate = new Date(cp.createdAt);
  if (Number.isNaN(createdAtDate.getTime())) {
    throw new Error('Invalid checkpoint createdAt timestamp');
  }
  return `${CHECKPOINT_DOMAIN}\n${tenantId}\n${seq}\n${headHash}\n${createdAtDate.toISOString()}`;
}

/**
 * Creates a strict Ed25519 checkpoint signer & verifier keyring supporting key rotation.
 *
 * Security invariants:
 * - Private key material is kept inside closure scope as a KeyObject and never returned or logged.
 * - Retired public keys in `verifyPublicKeys` continue to verify historical checkpoints.
 * - Active public key is derived directly from the private key when not explicitly supplied.
 *
 * @param {{
 *   keyId?: string;
 *   privateKeyPem?: string;
 *   verifyPublicKeys?: Record<string, string>;
 * }} [options]
 */
export function createAuditCheckpointSigner(options = {}) {
  const keyId = String(options.keyId || 'k1').trim();
  if (!SAFE_KEY_ID_RE.test(keyId)) {
    throw new Error(`Invalid AUDIT_SIGNING_KEY_ID: '${keyId}'`);
  }

  /** @type {Map<string, string>} */
  const publicKeysPem = new Map();
  if (options.verifyPublicKeys && typeof options.verifyPublicKeys === 'object') {
    for (const [id, pem] of Object.entries(options.verifyPublicKeys)) {
      const cleanId = String(id).trim();
      const cleanPem = normalizePem(String(pem || ''));
      if (!SAFE_KEY_ID_RE.test(cleanId)) {
        throw new Error(`Invalid verify public key id: '${cleanId}'`);
      }
      if (!cleanPem) continue;
      const keyObj = crypto.createPublicKey(cleanPem);
      if (keyObj.asymmetricKeyType !== 'ed25519') {
        throw new Error(`Verify key '${cleanId}' must be Ed25519 (got ${keyObj.asymmetricKeyType})`);
      }
      publicKeysPem.set(cleanId, String(keyObj.export({ type: 'spki', format: 'pem' })));
    }
  }

  /** @type {crypto.KeyObject | null} */
  let privateKeyObj = null;
  const rawPrivatePem = normalizePem(options.privateKeyPem || '');
  if (rawPrivatePem) {
    privateKeyObj = crypto.createPrivateKey(rawPrivatePem);
    if (privateKeyObj.asymmetricKeyType !== 'ed25519') {
      throw new Error(`AUDIT_SIGNING_PRIVATE_KEY_PEM must be Ed25519 (got ${privateKeyObj.asymmetricKeyType})`);
    }
    const derivedPub = crypto.createPublicKey(privateKeyObj);
    const derivedPem = String(derivedPub.export({ type: 'spki', format: 'pem' }));
    if (publicKeysPem.has(keyId) && publicKeysPem.get(keyId) !== derivedPem) {
      throw new Error(`AUDIT_VERIFY_PUBLIC_KEYS_JSON entry for active keyId '${keyId}' does not match private key`);
    }
    publicKeysPem.set(keyId, derivedPem);
  }

  return {
    keyId,
    canSign: Boolean(privateKeyObj),
    /**
     * Returns public key metadata only (never private key material).
     */
    getPublicKeyRing() {
      /** @type {Record<string, string>} */
      const keys = {};
      for (const [id, pem] of publicKeysPem.entries()) {
        keys[id] = pem;
      }
      return {
        activeKeyId: privateKeyObj ? keyId : null,
        algorithm: 'ed25519',
        keys,
      };
    },
    /**
     * Signs a checkpoint payload using the active Ed25519 private key.
     * @param {{ tenantId: string; seq: number | string; headHash: string; createdAt: string }} cp
     */
    sign(cp) {
      if (!privateKeyObj) {
        throw new Error('Audit checkpoint signing key is not configured');
      }
      const message = canonicalCheckpointMessage(cp);
      const signature = crypto.sign(null, Buffer.from(message, 'utf8'), privateKeyObj).toString('base64');
      return { signature, signerKeyId: keyId };
    },
    /**
     * Verifies a checkpoint signature against the keyring (supports rotated keys).
     * @param {{ tenantId: string; seq: number | string; headHash: string; createdAt: string; signature?: string | null; signerKeyId?: string | null }} cp
     */
    verify(cp) {
      return verifyCheckpointSignature(cp, publicKeysPem);
    },
  };
}

/**
 * Verifies an Ed25519 checkpoint signature against a map or object of `keyId -> publicKeyPem`.
 * @param {{ tenantId: string; seq: number | string; headHash: string; createdAt: string; signature?: string | null; signerKeyId?: string | null }} cp
 * @param {Map<string, string> | Record<string, string>} publicKeys
 */
export function verifyCheckpointSignature(cp, publicKeys) {
  if (!cp || !cp.signature || !cp.signerKeyId) {
    return { valid: false, reason: 'Checkpoint missing signature or signerKeyId' };
  }
  const pem = publicKeys instanceof Map ? publicKeys.get(cp.signerKeyId) : publicKeys[cp.signerKeyId];
  if (!pem) {
    return { valid: false, reason: `Unknown signerKeyId '${cp.signerKeyId}'` };
  }
  if (typeof cp.signature !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(cp.signature)) {
    return { valid: false, reason: 'Malformed base64 signature' };
  }
  let message;
  try {
    message = canonicalCheckpointMessage(cp);
  } catch (err) {
    return { valid: false, reason: err instanceof Error ? err.message : 'Invalid checkpoint payload' };
  }
  try {
    const pubKey = crypto.createPublicKey(normalizePem(pem));
    if (pubKey.asymmetricKeyType !== 'ed25519') {
      return { valid: false, reason: `Key '${cp.signerKeyId}' is not Ed25519` };
    }
    const sigBuf = Buffer.from(cp.signature, 'base64');
    if (sigBuf.length !== 64) {
      return { valid: false, reason: `Invalid Ed25519 signature length: ${sigBuf.length}` };
    }
    const ok = crypto.verify(null, Buffer.from(message, 'utf8'), pubKey, sigBuf);
    return ok ? { valid: true, signerKeyId: cp.signerKeyId } : { valid: false, reason: 'Signature verification failed' };
  } catch (err) {
    return { valid: false, reason: err instanceof Error ? err.message : 'Signature verification error' };
  }
}

/**
 * Verifies a checkpoint signature AND cross-checks that the underlying audit log entry at
 * `checkpoint.seq` still carries the exact signed `headHash` (detects truncation/rewrites).
 * @param {any} checkpoint
 * @param {any} auditStore
 * @param {Map<string, string> | Record<string, string>} publicKeys
 * @param {string} tenantId
 */
export async function verifyCheckpointIntegrity(checkpoint, auditStore, publicKeys, tenantId = DEFAULT_TENANT_ID) {
  const tid = assertValidTenantId(tenantId);
  if (!checkpoint) {
    return { valid: false, reason: 'No checkpoint found for tenant' };
  }
  if (checkpoint.tenantId !== tid) {
    return { valid: false, reason: 'Checkpoint tenantId mismatch' };
  }
  const sigCheck = verifyCheckpointSignature(checkpoint, publicKeys);
  if (!sigCheck.valid) {
    return { valid: false, checkpointId: checkpoint.id, seq: checkpoint.seq, reason: sigCheck.reason };
  }

  const targetSeq = Number(checkpoint.seq);
  if (targetSeq === 0) {
    const expectedGenesis = '0'.repeat(64);
    if (checkpoint.headHash !== expectedGenesis) {
      return { valid: false, checkpointId: checkpoint.id, seq: 0, reason: 'Non-genesis headHash at seq 0' };
    }
    return { valid: true, checkpointId: checkpoint.id, seq: 0, signerKeyId: checkpoint.signerKeyId, auditEntryMatched: true };
  }

  let matchedHash = null;
  if (typeof auditStore.getHashAtSeq === 'function') {
    matchedHash = await auditStore.getHashAtSeq(targetSeq, { tenantId: tid });
  } else if (typeof auditStore.allOrdered === 'function') {
    const entries = await auditStore.allOrdered({ tenantId: tid });
    const entry = entries.find((/** @type {any} */ e) => Number(e.seq) === targetSeq);
    matchedHash = entry ? String(entry.entryHash) : null;
  }

  if (!matchedHash) {
    return {
      valid: false,
      checkpointId: checkpoint.id,
      seq: targetSeq,
      signerKeyId: checkpoint.signerKeyId,
      reason: `Audit entry at seq ${targetSeq} is missing (possible truncation or deletion)`,
    };
  }
  if (matchedHash !== checkpoint.headHash) {
    return {
      valid: false,
      checkpointId: checkpoint.id,
      seq: targetSeq,
      signerKeyId: checkpoint.signerKeyId,
      reason: `Audit entry hash mismatch at seq ${targetSeq} (possible tampering)`,
    };
  }

  return {
    valid: true,
    checkpointId: checkpoint.id,
    seq: targetSeq,
    headHash: checkpoint.headHash,
    signerKeyId: checkpoint.signerKeyId,
    auditEntryMatched: true,
  };
}

/**
 * In-memory append-only checkpoint store for unit tests and local non-Postgres runs.
 */
export class InMemoryAuditCheckpointStore {
  constructor() {
    /** @type {Array<{ id: string; tenantId: string; seq: number; headHash: string; signature: string; signerKeyId: string; createdAt: string }>} */
    this.checkpoints = [];
    /** @type {Set<string>} */
    this.seenTenants = new Set([DEFAULT_TENANT_ID]);
  }

  /** @param {string} tenantId @param {{ seq: number; headHash: string; signature: string; signerKeyId: string; createdAt: string }} cp */
  async insert(tenantId, cp) {
    const tid = assertValidTenantId(tenantId);
    this.seenTenants.add(tid);
    const created = Object.freeze({
      id: crypto.randomUUID(),
      tenantId: tid,
      seq: Number(cp.seq),
      headHash: String(cp.headHash).toLowerCase(),
      signature: String(cp.signature),
      signerKeyId: String(cp.signerKeyId),
      createdAt: new Date(cp.createdAt).toISOString(),
    });
    this.checkpoints.push(created);
    return created;
  }

  /** @param {string} tenantId @param {{ limit?: number }} [opts] */
  async list(tenantId, opts = {}) {
    const tid = assertValidTenantId(tenantId);
    const limit = Math.min(Math.max(Math.trunc(Number(opts.limit || 50)), 1), 500);
    return this.checkpoints
      .filter((c) => c.tenantId === tid)
      .slice(-limit)
      .reverse()
      .map((c) => ({ ...c }));
  }

  /** @param {string} tenantId */
  async getLatest(tenantId) {
    const tid = assertValidTenantId(tenantId);
    const list = this.checkpoints.filter((c) => c.tenantId === tid);
    if (list.length === 0) return null;
    return { ...list[list.length - 1] };
  }

  /** @param {string} tenantId @param {any} auditStore */
  async getChainHead(tenantId, auditStore) {
    const tid = assertValidTenantId(tenantId);
    this.seenTenants.add(tid);
    const entries = await auditStore.allOrdered({ tenantId: tid });
    if (entries.length === 0) return { seq: 0, headHash: '0'.repeat(64) };
    const last = entries[entries.length - 1];
    return { seq: Number(last.seq), headHash: String(last.entryHash).toLowerCase() };
  }

  async listActiveTenantIds() {
    return Array.from(this.seenTenants);
  }
}

/**
 * PostgreSQL-backed append-only checkpoint store (`audit_checkpoints` with FORCE RLS
 * and `BEFORE UPDATE OR DELETE` mutation triggers from migration 005).
 */
export class PostgresAuditCheckpointStore {
  /** @param {any} pool */
  constructor(pool) {
    this.pool = pool;
  }

  /** @param {string} tenantId @param {{ seq: number; headHash: string; signature: string; signerKeyId: string; createdAt: string }} cp */
  async insert(tenantId, cp) {
    const tid = assertValidTenantId(tenantId);
    const id = crypto.randomUUID();
    const createdAtIso = new Date(cp.createdAt).toISOString();
    const row = await withTenant(this.pool, tid, async (client) => {
      const res = await client.query(
        `INSERT INTO audit_checkpoints (id, tenant_id, seq, head_hash, signature, signer_key_id, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz)
         RETURNING id, tenant_id, seq, head_hash, signature, signer_key_id, created_at`,
        [id, tid, Number(cp.seq), String(cp.headHash).toLowerCase(), String(cp.signature), String(cp.signerKeyId), createdAtIso]
      );
      return res.rows[0];
    });
    return mapCheckpointRow(row);
  }

  /** @param {string} tenantId @param {{ limit?: number }} [opts] */
  async list(tenantId, opts = {}) {
    const tid = assertValidTenantId(tenantId);
    const limit = Math.min(Math.max(Math.trunc(Number(opts.limit || 50)), 1), 500);
    return withTenant(this.pool, tid, async (client) => {
      const res = await client.query(
        `SELECT id, tenant_id, seq, head_hash, signature, signer_key_id, created_at
         FROM audit_checkpoints
         ORDER BY seq DESC, created_at DESC
         LIMIT $1`,
        [limit]
      );
      return res.rows.map(mapCheckpointRow);
    });
  }

  /** @param {string} tenantId */
  async getLatest(tenantId) {
    const tid = assertValidTenantId(tenantId);
    return withTenant(this.pool, tid, async (client) => {
      const res = await client.query(
        `SELECT id, tenant_id, seq, head_hash, signature, signer_key_id, created_at
         FROM audit_checkpoints
         ORDER BY seq DESC, created_at DESC
         LIMIT 1`
      );
      return res.rows.length > 0 ? mapCheckpointRow(res.rows[0]) : null;
    });
  }

  /** @param {string} tenantId @param {any} _auditStore */
  async getChainHead(tenantId, _auditStore) {
    const tid = assertValidTenantId(tenantId);
    return withTenant(this.pool, tid, async (client) => {
      const res = await client.query('SELECT seq, head_hash FROM audit_chain_heads WHERE tenant_id = $1', [tid]);
      if (res.rows.length === 0) {
        return { seq: 0, headHash: '0'.repeat(64) };
      }
      return { seq: Number(res.rows[0].seq), headHash: String(res.rows[0].head_hash).toLowerCase() };
    });
  }

  async listActiveTenantIds() {
    const res = await this.pool.query("SELECT id FROM tenants WHERE status = 'active' ORDER BY created_at ASC");
    return res.rows.map((/** @type {any} */ r) => String(r.id));
  }
}

/** @param {Record<string, unknown>} row */
function mapCheckpointRow(row) {
  return {
    id: String(row.id),
    tenantId: String(row.tenant_id),
    seq: Number(row.seq),
    headHash: String(row.head_hash).toLowerCase(),
    signature: row.signature ? String(row.signature) : '',
    signerKeyId: row.signer_key_id ? String(row.signer_key_id) : '',
    createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : new Date(String(row.created_at)).toISOString(),
  };
}

/**
 * Signs and persists a new checkpoint for `tenantId` at its current audit chain head.
 * @param {string} tenantId
 * @param {{ checkpointStore: InMemoryAuditCheckpointStore | PostgresAuditCheckpointStore; auditStore: any; signer: ReturnType<typeof createAuditCheckpointSigner>; nowMs?: number }} deps
 */
export async function createSignedCheckpoint(tenantId, { checkpointStore, auditStore, signer, nowMs = Date.now() }) {
  const tid = assertValidTenantId(tenantId);
  if (!signer.canSign) {
    throw new Error('Audit checkpoint signing key is not configured');
  }
  const head = await checkpointStore.getChainHead(tid, auditStore);
  const createdAt = new Date(nowMs).toISOString();
  const { signature, signerKeyId } = signer.sign({
    tenantId: tid,
    seq: head.seq,
    headHash: head.headHash,
    createdAt,
  });
  return checkpointStore.insert(tid, {
    seq: head.seq,
    headHash: head.headHash,
    signature,
    signerKeyId,
    createdAt,
  });
}

/**
 * Continuous background worker that signs per-tenant audit checkpoints whenever
 * a tenant's chain head advances past its last checkpointed sequence.
 */
export class AuditCheckpointWorker {
  /**
   * @param {{
   *   checkpointStore: InMemoryAuditCheckpointStore | PostgresAuditCheckpointStore;
   *   auditStore: any;
   *   signer: ReturnType<typeof createAuditCheckpointSigner>;
   *   intervalMs?: number;
   *   onError?: (err: unknown, tenantId?: string) => void;
   * }} deps
   */
  constructor({ checkpointStore, auditStore, signer, intervalMs = 300_000, onError = () => {} }) {
    this.checkpointStore = checkpointStore;
    this.auditStore = auditStore;
    this.signer = signer;
    this.intervalMs = Math.max(Number(intervalMs) || 300_000, 100);
    this.onError = onError;
    /** @type {NodeJS.Timeout | null} */
    this.timer = null;
    /** @type {Promise<any> | null} */
    this.inFlight = null;
    this.stopping = false;
  }

  start() {
    if (!this.signer.canSign || this.timer) return;
    this.stopping = false;
    this.timer = setInterval(() => {
      if (this.inFlight || this.stopping) return;
      this.inFlight = this.tick()
        .catch((err) => this.onError(err))
        .finally(() => {
          this.inFlight = null;
        });
    }, this.intervalMs);
    this.timer.unref?.();
  }

  async stop() {
    this.stopping = true;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    if (this.inFlight) {
      await this.inFlight.catch(() => {});
    }
  }

  async tick({ nowMs = Date.now() } = {}) {
    if (!this.signer.canSign) return [];
    const tenantIds = await this.checkpointStore.listActiveTenantIds();
    const created = [];
    for (const tenantId of tenantIds) {
      if (this.stopping) break;
      try {
        const head = await this.checkpointStore.getChainHead(tenantId, this.auditStore);
        const latest = await this.checkpointStore.getLatest(tenantId);
        if (latest && latest.seq >= head.seq) continue;
        if (head.seq === 0 && !latest) continue;
        const cp = await createSignedCheckpoint(tenantId, {
          checkpointStore: this.checkpointStore,
          auditStore: this.auditStore,
          signer: this.signer,
          nowMs,
        });
        created.push(cp);
      } catch (err) {
        this.onError(err, tenantId);
      }
    }
    return created;
  }
}
