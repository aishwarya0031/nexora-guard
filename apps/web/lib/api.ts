const CSRF_HEADER = process.env.NEXT_PUBLIC_CSRF_HEADER ?? 'x-csrf-token';
const CSRF_COOKIE_NAME = 'ng_csrf';

let csrfMemory: string | null = null;

function readCsrfCookie(): string | null {
  if (typeof document === 'undefined') return null;
  for (const part of document.cookie.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    if (part.slice(0, idx).trim() === CSRF_COOKIE_NAME) {
      try {
        return decodeURIComponent(part.slice(idx + 1).trim()) || null;
      } catch {
        return part.slice(idx + 1).trim() || null;
      }
    }
  }
  return null;
}

export function setCsrf(token: string | null): void {
  csrfMemory = token;
  if (!token && typeof document !== 'undefined') {
    document.cookie = `${CSRF_COOKIE_NAME}=; Path=/; Max-Age=0; SameSite=Lax`;
  }
}

export function getCsrf(): string | null {
  if (csrfMemory) return csrfMemory;
  const fromCookie = readCsrfCookie();
  if (fromCookie) {
    csrfMemory = fromCookie;
    return fromCookie;
  }
  return null;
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
    const rawMsg =
      body && typeof body === 'object' && 'error' in body
        ? String((body as { error?: unknown }).error ?? res.statusText)
        : res.statusText;
    const msg =
      res.status === 403 && /csrf/i.test(rawMsg)
        ? 'Session CSRF token missing in this browser tab. Please sign out and sign in again to continue making changes.'
        : rawMsg;
    throw new ApiError(res.status, msg, body);
  }
  return body as T;
}
