const CSRF_HEADER = process.env.NEXT_PUBLIC_CSRF_HEADER ?? 'x-csrf-token';
const CSRF_STORAGE_KEY = 'ng_csrf_token';

let csrfMemory: string | null = null;

export function setCsrf(token: string | null): void {
  csrfMemory = token;
  if (typeof window === 'undefined') return;
  try {
    if (token) {
      window.sessionStorage.setItem(CSRF_STORAGE_KEY, token);
    } else {
      window.sessionStorage.removeItem(CSRF_STORAGE_KEY);
    }
  } catch {
    // Ignore storage restriction errors (in-memory value remains active).
  }
}

export function getCsrf(): string | null {
  if (csrfMemory) return csrfMemory;
  if (typeof window === 'undefined') return null;
  try {
    const val = window.sessionStorage.getItem(CSRF_STORAGE_KEY);
    if (val) csrfMemory = val;
    return val;
  } catch {
    return null;
  }
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public body?: unknown
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

/**
 * Browser API client proxied via Next.js rewrite `/gw/:path*` -> `${GATEWAY_URL}/:path*`.
 * Never stores admin Bearer tokens or API keys in JS-accessible storage.
 * Authenticates via HttpOnly `ng_session` cookie + `X-CSRF-Token` on mutations.
 */
export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? 'GET').toUpperCase();
  const headers = new Headers(init.headers);
  if (init.body && !headers.has('content-type')) {
    headers.set('content-type', 'application/json');
  }
  const csrf = getCsrf();
  if (csrf && method !== 'GET' && method !== 'HEAD') {
    headers.set(CSRF_HEADER, csrf);
  }
  const res = await fetch(`/gw${path}`, {
    ...init,
    headers,
    credentials: 'include',
  });
  const body = await res.json().catch(() => undefined);
  if (res.status === 401 && typeof window !== 'undefined' && !path.startsWith('/api/auth/login')) {
    setCsrf(null);
    window.location.assign('/login');
  }
  if (!res.ok) {
    const msg =
      body && typeof body === 'object' && 'error' in body
        ? String((body as { error?: unknown }).error ?? res.statusText)
        : res.statusText;
    throw new ApiError(res.status, msg, body);
  }
  return body as T;
}
