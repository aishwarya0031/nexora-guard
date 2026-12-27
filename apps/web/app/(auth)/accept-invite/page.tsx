'use client';

import React, { Suspense, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { CheckCircle2, ShieldAlert } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import { Button, Card, Input } from '@/components/ui/primitives';

function AcceptInviteInner() {
  const params = useSearchParams();
  const [token, setToken] = useState(params.get('token') ?? '');
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [result, setResult] = useState<{ role: string; tenantId: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const payload: Record<string, string> = { token: token.trim() };
      if (name.trim()) payload.name = name.trim();
      if (password) payload.password = password;
      const res = await api<{ ok: boolean; tenantId: string; role: string }>(
        '/api/invitations/accept',
        {
          method: 'POST',
          body: JSON.stringify(payload),
        }
      );
      setResult({ role: res.role, tenantId: res.tenantId });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to accept invitation.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Card className="p-6">
      <div className="mb-5">
        <h1 className="text-xl font-semibold tracking-tight">Accept organization invite</h1>
        <p className="mt-1 text-sm text-muted">
          Your role is fixed server-side by the invitation token and cannot be escalated.
        </p>
      </div>

      {result ? (
        <div className="space-y-4">
          <div className="flex items-start gap-2 rounded-md border border-allow/40 bg-allow/10 px-3 py-2.5 text-xs text-allow">
            <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
            <span>
              Joined organization as <strong className="font-mono">{result.role}</strong>. Sign in to continue.
            </span>
          </div>
          <Link href="/login" className="block">
            <Button className="w-full">Go to sign in</Button>
          </Link>
        </div>
      ) : (
        <form onSubmit={onSubmit} className="space-y-4">
          {error && (
            <div role="alert" className="flex items-start gap-2 rounded-md border border-block/40 bg-block/10 px-3 py-2.5 text-xs text-block">
              <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}
          <div>
            <label htmlFor="inv-token" className="block text-xs font-medium text-muted mb-1.5">
              Invitation token
            </label>
            <Input
              id="inv-token"
              required
              minLength={16}
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="Paste token from email"
              className="font-mono text-xs"
            />
          </div>
          <div>
            <label htmlFor="inv-name" className="block text-xs font-medium text-muted mb-1.5">
              Full name (if new account)
            </label>
            <Input
              id="inv-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Optional for existing users"
            />
          </div>
          <div>
            <label htmlFor="inv-password" className="block text-xs font-medium text-muted mb-1.5">
              Password (min 12 chars, if new account)
            </label>
            <Input
              id="inv-password"
              type="password"
              minLength={12}
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Leave blank if you already have an account"
            />
          </div>
          <Button type="submit" className="w-full" disabled={submitting}>
            {submitting ? 'Joining...' : 'Accept invitation'}
          </Button>
        </form>
      )}
    </Card>
  );
}

export default function AcceptInvitePage() {
  return (
    <Suspense fallback={<Card className="p-6 text-sm text-muted">Loading invitation...</Card>}>
      <AcceptInviteInner />
    </Suspense>
  );
}
