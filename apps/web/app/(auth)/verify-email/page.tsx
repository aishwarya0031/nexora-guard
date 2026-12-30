'use client';

import React, { Suspense, useEffect, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { CheckCircle2, Loader2, ShieldAlert } from 'lucide-react';
import { api, ApiError } from '@/lib/api';
import { Button, Card } from '@/components/ui/primitives';

function VerifyEmailInner() {
  const params = useSearchParams();
  const token = params.get('token') ?? '';
  const [status, setStatus] = useState<'idle' | 'loading' | 'success' | 'error'>(
    token ? 'loading' : 'idle'
  );
  const [message, setMessage] = useState('');

  useEffect(() => {
    if (!token) return;
    let active = true;
    api<{ ok: boolean; verified: boolean }>('/api/auth/verify-email/confirm', {
      method: 'POST',
      body: JSON.stringify({ token }),
    })
      .then(() => {
        if (!active) return;
        setStatus('success');
        setMessage('Your email address has been verified.');
      })
      .catch((err) => {
        if (!active) return;
        setStatus('error');
        setMessage(
          err instanceof ApiError
            ? err.message
            : 'Verification token is invalid, expired, or already used.'
        );
      });
    return () => {
      active = false;
    };
  }, [token]);

  return (
    <Card className="p-6 sm:p-8 shadow-sm text-center space-y-5">
      <h1 className="font-display text-xl font-semibold tracking-tight text-ink">
        Email verification
      </h1>
      {status === 'idle' && (
        <p className="text-sm text-muted">
          Open the verification link from your email inbox to confirm your address.
        </p>
      )}
      {status === 'loading' && (
        <div role="status" className="flex flex-col items-center gap-2 text-muted">
          <Loader2 className="h-7 w-7 animate-spin motion-reduce:animate-none" aria-hidden="true" />
          <p className="text-sm">Verifying your token...</p>
        </div>
      )}
      {status === 'success' && (
        <div role="status" className="flex flex-col items-center gap-2 text-allow">
          <CheckCircle2 className="h-8 w-8" aria-hidden="true" />
          <p className="text-sm">{message}</p>
        </div>
      )}
      {status === 'error' && (
        <div role="alert" className="flex flex-col items-center gap-2 text-block">
          <ShieldAlert className="h-8 w-8" aria-hidden="true" />
          <p className="text-sm">{message}</p>
        </div>
      )}
      <div className="pt-1">
        <Link href="/app" className="inline-block">
          <Button variant="secondary" className="min-h-[42px]">
            Continue to console
          </Button>
        </Link>
      </div>
    </Card>
  );
}

export default function VerifyEmailPage() {
  return (
    <Suspense fallback={<Card className="p-6 sm:p-8 text-sm text-muted">Checking link...</Card>}>
      <VerifyEmailInner />
    </Suspense>
  );
}
