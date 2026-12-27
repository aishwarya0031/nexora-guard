# Browser Authentication, CORS & CSRF Flow

NEXORA GUARD's web console (`apps/web`) **never stores admin Bearer tokens in the browser**. It authenticates exclusively via `HttpOnly` session cookies plus CSRF protection.

## 1. Session Cookie (`ng_session`)
- Issued by `POST /api/auth/register` and `POST /api/auth/login`.
- Flags: `HttpOnly; SameSite=Lax; Path=/` (plus `Secure` when `NODE_ENV=production`).
- Server stores only the SHA-256 hash of the cookie token in `user_sessions`.
- Sessions are revocable individually (`DELETE /api/auth/sessions/:id`) or globally (`POST /api/auth/sessions/revoke-all`, and automatically on password reset).

## 2. CSRF Token (`X-CSRF-Token`)
- Returned in the JSON response body of `/api/auth/register` and `/api/auth/login` (`csrfToken`).
- Stored in memory by the web client (never in a readable cookie set from another origin).
- Every state-changing cookie-authenticated request (`POST`, `PATCH`, `PUT`, `DELETE`) must send header `X-CSRF-Token: <csrfToken>`.
- Verified server-side using `crypto.timingSafeEqual` against the SHA-256 hash stored on the active session row (`user_sessions.csrf_hash`). Missing or mismatched tokens return HTTP `403`.

## 3. CORS Allowlist
- Configured via `ALLOWED_ORIGINS` (comma-separated, e.g., `http://localhost:3000,http://localhost:5173`).
- `credentials: true` is enabled only for explicitly allowlisted origins.
- Wildcard `*` is forbidden in production (`validateConfig()` fails closed).
- Allowed headers: `Content-Type`, `Authorization`, `X-Request-Id`, `X-CSRF-Token`, `X-Tenant-Id`.

## 4. OpenAPI 3.1 Spec
- Generated dynamically from the gateway's Zod v4 schemas via `z.toJSONSchema()`.
- Served at `GET /openapi.json`.
