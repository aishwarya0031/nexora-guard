'use client';

import React, { Suspense, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { ShieldAlert } from 'lucide-react';
import { api, ApiError, setCsrf } from '@/lib/api';
import type { AuthMeResponse } from '@/lib/types';
import { Button, Card, Input } from '@/components/ui/primitives';

function LoginForm() {
  const router = useRouter();
  const params = useSearchParams();
  const rawNext = params.get('next') ?? '/app';
  const safeNext = rawNext.startsWith('/app') ? rawNext : '/app';
  const urlChallenge = params.get('challenge') ?? '';

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [challengeToken, setChallengeToken] = useState(urlChallenge);
  const [needsChallenge, setNeedsChallenge] = useState(Boolean(urlChallenge));
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const payload: Record<string, string> = { email: email.trim(), password };
      if (needsChallenge && challengeToken.trim()) {
        payload.challengeToken = challengeToken.trim();
      }
      const res = await api<AuthMeResponse & { csrfToken?: string }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      if (res.csrfToken) setCsrf(res.csrfToken);
      router.replace(safeNext);
      router.refresh();
    } catch (err) {
      if (err instanceof ApiError) {
        const body = err.body as { challengeRequired?: boolean; error?: string } | undefined;
        if (err.status === 403 && body?.challengeRequired) {
          setNeedsChallenge(true);
        }
        setError(body?.error || err.message || 'Sign-in failed');
      } else {
        setError('Unable to reach gateway. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Card className="p-6 sm:p-8 shadow-sm">
      <div className="mb-6">
        <h1 className="font-display text-xl font-semibold tracking-tight text-ink">
          Sign in to NEXORA GUARD
        </h1>
        <p className="mt-1.5 text-sm text-muted">
          Uses an HttpOnly session cookie with CSRF protection. No tokens are stored in browser scripts.
        </p>
      </div>

      {error && (
        <div
          role="alert"
          className="mb-4 flex items-start gap-2 rounded-control border border-block/40 bg-block/10 px-3 py-2.5 text-xs text-block"
        >
          <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      <form onSubmit={onSubmit} className="space-y-4">
        <div>
          <label htmlFor="login-email" className="block text-xs font-medium text-muted mb-1.5">
            Work email
          </label>
          <Input
            id="login-email"
            type="email"
            autoComplete="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@company.com"
          />
        </div>
        <div>
          <div className="flex items-center justify-between mb-1.5">
            <label htmlFor="login-password" className="block text-xs font-medium text-muted">
              Password
            </label>
            <Link
              href="/forgot-password"
              className="text-xs text-allow underline underline-offset-2 hover:opacity-85"
            >
              Forgot password?
            </Link>
          </div>
          <Input
            id="login-password"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="••••••••••••"
          />
        </div>

        {needsChallenge && (
          <div className="rounded-control border border-review/40 bg-review/10 p-3 space-y-2">
            <label htmlFor="login-challenge" className="block text-xs font-medium text-review">
              Sign-in confirmation token (from email)
            </label>
            <Input
              id="login-challenge"
              autoComplete="one-time-code"
              value={challengeToken}
              onChange={(e) => setChallengeToken(e.target.value)}
              placeholder="Paste token from confirmation link"
              className="font-mono text-xs"
            />
          </div>
        )}

        <Button type="submit" className="w-full min-h-[42px]" loading={submitting}>
          Sign in
        </Button>
      </form>

      <p className="mt-6 text-center text-xs text-muted">
        Need an organization?{' '}
        <Link href="/register" className="text-allow underline underline-offset-2 hover:opacity-85">
          Create an account
        </Link>
      </p>
    </Card>
  );
}

export default function LoginPage() {
  return (
    <Suspense fallback={<Card className="p-6 sm:p-8 text-sm text-muted">Loading sign-in...</Card>}>
      <LoginForm />
    </Suspense>
  );
}
