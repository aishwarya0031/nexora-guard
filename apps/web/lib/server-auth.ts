import { cookies } from 'next/headers';
import type { AuthMeResponse } from './types';

const GATEWAY = process.env.GATEWAY_URL ?? 'http://localhost:8080';

/**
 * Server-side session verification for `/app/*` layouts.
 * Forwards the `ng_session` HttpOnly cookie to `${GATEWAY_URL}/api/auth/me`.
 */
export async function getServerSession(): Promise<AuthMeResponse | null> {
  try {
    const cookieStore = await cookies();
    const session = cookieStore.get('ng_session');
    if (!session?.value) return null;
    const res = await fetch(`${GATEWAY}/api/auth/me`, {
      headers: { cookie: `ng_session=${session.value}` },
      cache: 'no-store',
    });
    if (!res.ok) return null;
    return (await res.json()) as AuthMeResponse;
  } catch {
    return null;
  }
}
