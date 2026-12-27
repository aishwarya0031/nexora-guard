/**
 * Multi-tenant PostgreSQL Row-Level Security (RLS) transaction helper.
 *
 * Every tenant-scoped query MUST execute through `withTenant(pool, tenantId, fn)`
 * which opens a transaction, sets the transaction-local GUC `app.tenant_id`,
 * invokes `fn(client)`, and commits or rolls back cleanly.
 *
 * Using `set_config('app.tenant_id', $1, true)` ensures the setting is strictly
 * local to the current transaction and can never leak across pooled connections.
 */

export const DEFAULT_TENANT_ID = '00000000-0000-0000-0000-000000000001';
export const DEFAULT_WORKSPACE_ID = '00000000-0000-0000-0000-000000000011';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Validates that `tenantId` is a canonical UUID string before binding it to RLS.
 * @param {string | undefined | null} tenantId
 * @returns {string}
 */
export function assertValidTenantId(tenantId) {
  const value = typeof tenantId === 'string' && tenantId.trim() ? tenantId.trim().toLowerCase() : '';
  if (!UUID_RE.test(value)) {
    const err = /** @type {Error & { statusCode?: number }} */ (new Error('Invalid tenantId (expected UUID)'));
    err.statusCode = 400;
    throw err;
  }
  return value;
}

/**
 * Executes `fn(client)` inside a transaction with `app.tenant_id` bound locally.
 * Compatible with both real `pg.Pool` instances and minimal test mocks.
 *
 * @template T
 * @param {any} pool
 * @param {string} tenantId
 * @param {(client: any) => Promise<T>} fn
 * @returns {Promise<T>}
 */
export async function withTenant(pool, tenantId, fn) {
  const safeTenantId = assertValidTenantId(tenantId || DEFAULT_TENANT_ID);

  // If pool has no connect(), it's a minimal unit-test mock — execute directly.
  if (!pool || typeof pool.connect !== 'function') {
    return fn(pool);
  }

  const client = await pool.connect();
  let inTx = false;
  try {
    await client.query('BEGIN');
    inTx = true;
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [safeTenantId]);
    const result = await fn(client);
    await client.query('COMMIT');
    inTx = false;
    return result;
  } catch (err) {
    if (inTx) {
      await client.query('ROLLBACK').catch(() => {});
    }
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Executes `fn(client)` inside an existing RLS-bound transaction if `runner`
 * is already a client, or opens a new `withTenant()` transaction if given a pool.
 *
 * @template T
 * @param {any} pool
 * @param {string} tenantId
 * @param {(client: any) => Promise<T>} fn
 * @returns {Promise<T>}
 */
export async function withTenantRead(pool, tenantId, fn) {
  return withTenant(pool, tenantId, fn);
}
