'use client';

import React, { Suspense, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { CheckCircle2, ShieldAlert } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import { Button, Card, Input } from '@/components/ui/primitives';

function ResetPasswordInner() {
  const params = useSearchParams();
  const [token, setToken] = useState(params.get('token') ?? '');
  const [newPassword, setNewPassword] = useState('');
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await api('/api/auth/password-reset/confirm', {
        method: 'POST',
        body: JSON.stringify({ token: token.trim(), newPassword }),
      });
      setDone(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to reset password.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Card className="p-6 sm:p-8 shadow-sm">
      <div className="mb-6">
        <h1 className="font-display text-xl font-semibold tracking-tight text-ink">
          Choose a new password
        </h1>
        <p className="mt-1.5 text-sm text-muted">
          Updating your password immediately revokes all existing sessions.
        </p>
      </div>

      {done ? (
        <div className="space-y-4">
          <div
            role="status"
            className="flex items-start gap-2 rounded-control border border-allow/40 bg-allow/10 px-3 py-2.5 text-xs text-allow"
          >
            <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
            <span>Password updated and all existing sessions revoked.</span>
          </div>
          <Link href="/login" className="block">
            <Button className="w-full min-h-[42px]">Sign in with new password</Button>
          </Link>
        </div>
      ) : (
        <form onSubmit={onSubmit} className="space-y-4">
          {error && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-control border border-block/40 bg-block/10 px-3 py-2.5 text-xs text-block"
            >
              <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}
          <div>
            <label htmlFor="reset-token" className="block text-xs font-medium text-muted mb-1.5">
              Reset token
            </label>
            <Input
              id="reset-token"
              autoComplete="one-time-code"
              required
              minLength={16}
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="Paste token from email"
              className="font-mono text-xs"
            />
          </div>
          <div>
            <label htmlFor="reset-password" className="block text-xs font-medium text-muted mb-1.5">
              New password (min 12 characters)
            </label>
            <Input
              id="reset-password"
              type="password"
              required
              minLength={12}
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="At least 12 characters"
            />
          </div>
          <Button type="submit" className="w-full min-h-[42px]" loading={submitting}>
            Update password
          </Button>
          <p className="text-center text-xs text-muted pt-1">
            <Link href="/login" className="text-allow underline underline-offset-2 hover:opacity-85">
              Back to sign in
            </Link>
          </p>
        </form>
      )}
    </Card>
  );
}

export default function ResetPasswordPage() {
  return (
    <Suspense fallback={<Card className="p-6 sm:p-8 text-sm text-muted">Loading...</Card>}>
      <ResetPasswordInner />
    </Suspense>
  );
}
