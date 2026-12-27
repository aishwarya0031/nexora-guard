import { NextRequest, NextResponse } from 'next/server';

const SESSION_COOKIE = 'ng_session';

/**
 * Fast-path middleware checking only cookie presence on `/app/*`.
 * Authoritative session verification happens server-side via `GET /api/auth/me`
 * inside `app/(app)/app/layout.tsx`.
 */
export function middleware(req: NextRequest) {
  if (req.nextUrl.pathname.startsWith('/app')) {
    const hasCookie = req.cookies.has(SESSION_COOKIE);
    if (!hasCookie) {
      const loginUrl = req.nextUrl.clone();
      loginUrl.pathname = '/login';
      loginUrl.searchParams.set('next', req.nextUrl.pathname);
      return NextResponse.redirect(loginUrl);
    }
  }
  return NextResponse.next();
}

export const config = {
  matcher: ['/app/:path*'],
};
