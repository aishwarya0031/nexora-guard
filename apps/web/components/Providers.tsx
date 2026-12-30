'use client';

import React, { createContext, useCallback, useContext, useState } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { X } from 'lucide-react';
import { cn } from '@/lib/utils';

interface ToastItem {
  id: number;
  message: string;
  tone: 'allow' | 'review' | 'block';
}

const ToastContext = createContext<{
  pushToast: (message: string, tone?: ToastItem['tone']) => void;
}>({
  pushToast: () => {},
});

export const useToast = () => useContext(ToastContext);

export function Providers({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: 10_000,
            retry: 1,
            refetchOnWindowFocus: false,
          },
        },
      })
  );
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback((message: string, tone: ToastItem['tone'] = 'allow') => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts((prev) => [...prev.slice(-3), { id, message, tone }]);
    // Error (block) toasts remain visible until explicitly dismissed.
    if (tone !== 'block') {
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 3500);
    }
  }, []);

  const statusToasts = toasts.filter((t) => t.tone !== 'block');
  const alertToasts = toasts.filter((t) => t.tone === 'block');

  return (
    <QueryClientProvider client={queryClient}>
      <ToastContext.Provider value={{ pushToast }}>
        {children}
        <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm pointer-events-none">
          <div aria-live="polite" className="flex flex-col gap-2">
            {statusToasts.map((t) => (
              <div
                key={t.id}
                role="status"
                className={cn(
                  'pointer-events-auto rounded-md border px-3.5 py-2 text-xs font-medium shadow-lg backdrop-blur-sm',
                  t.tone === 'allow' && 'border-allow/40 bg-panel text-allow',
                  t.tone === 'review' && 'border-review/40 bg-panel text-review'
                )}
              >
                {t.message}
              </div>
            ))}
          </div>
          <div aria-live="assertive" className="flex flex-col gap-2">
            {alertToasts.map((t) => (
              <div
                key={t.id}
                role="alert"
                className="pointer-events-auto flex items-start justify-between gap-3 rounded-md border border-block/50 bg-panel px-3.5 py-2.5 text-xs font-medium text-block shadow-lg backdrop-blur-sm"
              >
                <span>{t.message}</span>
                <button
                  type="button"
                  aria-label="Dismiss error notification"
                  onClick={() => dismissToast(t.id)}
                  className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-control text-block/80 hover:bg-block/15 hover:text-block transition-colors"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            ))}
          </div>
        </div>
      </ToastContext.Provider>
    </QueryClientProvider>
  );
}
