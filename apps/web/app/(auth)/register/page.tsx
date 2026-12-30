'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { ShieldAlert } from 'lucide-react';
import { api, ApiError, setCsrf } from '@/lib/api';
import type { AuthMeResponse } from '@/lib/types';
import { Button, Card, Input } from '@/components/ui/primitives';

export default function RegisterPage() {
  const router = useRouter();
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [orgName, setOrgName] = useState('');
  const [orgSlug, setOrgSlug] = useState('');
  const [slugTouched, setSlugTouched] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  function handleOrgNameChange(val: string) {
    setOrgName(val);
    if (!slugTouched) {
      const slug = val
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 63);
      setOrgSlug(slug);
    }
  }

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await api<AuthMeResponse & { csrfToken?: string }>('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          email: email.trim(),
          password,
          orgName: orgName.trim(),
          orgSlug: orgSlug.trim(),
        }),
      });
      if (res.csrfToken) setCsrf(res.csrfToken);
      router.replace('/app/onboarding');
      router.refresh();
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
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
          Create your organization
        </h1>
        <p className="mt-1.5 text-sm text-muted">
          Set up your account and organization to get started. If signup is disabled, ask an administrator for an invitation.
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
          <label htmlFor="reg-name" className="block text-xs font-medium text-muted mb-1.5">
            Full name
          </label>
          <Input
            id="reg-name"
            autoComplete="name"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Alex Rivera"
          />
        </div>
        <div>
          <label htmlFor="reg-email" className="block text-xs font-medium text-muted mb-1.5">
            Work email
          </label>
          <Input
            id="reg-email"
            type="email"
            autoComplete="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="alex@company.com"
          />
        </div>
        <div>
          <label htmlFor="reg-password" className="block text-xs font-medium text-muted mb-1.5">
            Password (min 12 characters)
          </label>
          <Input
            id="reg-password"
            type="password"
            autoComplete="new-password"
            minLength={12}
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="At least 12 characters"
          />
        </div>
        <div>
          <label htmlFor="reg-org" className="block text-xs font-medium text-muted mb-1.5">
            Organization name
          </label>
          <Input
            id="reg-org"
            autoComplete="organization"
            required
            value={orgName}
            onChange={(e) => handleOrgNameChange(e.target.value)}
            placeholder="Acme Engineering"
          />
        </div>
        <div>
          <label htmlFor="reg-slug" className="block text-xs font-medium text-muted mb-1.5">
            Organization slug
          </label>
          <Input
            id="reg-slug"
            aria-describedby="reg-slug-hint"
            required
            pattern="[a-z0-9][a-z0-9\-]{0,62}"
            value={orgSlug}
            onChange={(e) => {
              setSlugTouched(true);
              setOrgSlug(e.target.value.toLowerCase());
            }}
            placeholder="acme-engineering"
            className="font-mono text-xs"
          />
          <p id="reg-slug-hint" className="mt-1 text-[11px] text-muted">
            Lowercase letters, numbers, and hyphens only (max 63 characters).
          </p>
        </div>
        <Button type="submit" className="w-full min-h-[42px]" loading={submitting}>
          Create organization
        </Button>
      </form>

      <p className="mt-6 text-center text-xs text-muted">
        Already have an account?{' '}
        <Link href="/login" className="text-allow underline underline-offset-2 hover:opacity-85">
          Sign in
        </Link>
      </p>
    </Card>
  );
}
