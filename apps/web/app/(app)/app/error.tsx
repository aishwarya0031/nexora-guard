'use client';

import { ShieldAlert } from 'lucide-react';
import { Button, Card } from '@/components/ui/primitives';

export default function AppError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <Card className="p-8 text-center max-w-lg mx-auto mt-12 space-y-4 border-block/40">
      <ShieldAlert className="h-8 w-8 text-block mx-auto" />
      <h2 className="text-lg font-semibold">Something went wrong loading this view</h2>
      <p className="text-sm text-muted">{error.message || 'An unexpected error occurred.'}</p>
      <Button onClick={reset} variant="secondary">
        Try again
      </Button>
    </Card>
  );
}
