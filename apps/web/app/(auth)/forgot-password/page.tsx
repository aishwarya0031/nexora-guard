'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { CheckCircle2, ShieldAlert } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import { Button, Card, Input } from '@/components/ui/primitives';

export default function ForgotPasswordPage() {
  const [email, setEmail] = useState('');
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await api('/api/auth/password-reset/request', {
        method: 'POST',
        body: JSON.stringify({ email: email.trim() }),
      });
      setDone(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to send reset request.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Card className="p-6 sm:p-8 shadow-sm">
      <div className="mb-6">
        <h1 className="font-display text-xl font-semibold tracking-tight text-ink">
          Reset your password
        </h1>
        <p className="mt-1.5 text-sm text-muted">
          Responses are non-enumerating: we never reveal whether an email is registered.
        </p>
      </div>

      {done ? (
        <div className="space-y-4">
          <div
            role="status"
            className="flex items-start gap-2 rounded-control border border-allow/40 bg-allow/10 px-3 py-2.5 text-xs text-allow"
          >
            <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
            <span>If an active account exists for that email, a reset link has been sent.</span>
          </div>
          <Link href="/login" className="block">
            <Button variant="secondary" className="w-full min-h-[42px]">
              Back to sign in
            </Button>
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
            <label htmlFor="forgot-email" className="block text-xs font-medium text-muted mb-1.5">
              Email address
            </label>
            <Input
              id="forgot-email"
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="you@company.com"
            />
          </div>
          <Button type="submit" className="w-full min-h-[42px]" loading={submitting}>
            Send reset link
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
