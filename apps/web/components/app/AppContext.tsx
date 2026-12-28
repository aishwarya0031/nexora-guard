'use client';

import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useEventStream, type StreamStatus } from '@/hooks/useEventStream';
import type { AuthMeResponse, StreamEventPayload } from '@/lib/types';
import { useToast } from '@/components/Providers';

export type TimeRangeKey = '15m' | '1h' | '24h' | '7d' | 'all';

interface AppContextValue {
  session: AuthMeResponse;
  streamStatus: StreamStatus;
  liveEvents: StreamEventPayload[];
  timeRange: TimeRangeKey;
  setTimeRange: (r: TimeRangeKey) => void;
}

const AppContext = createContext<AppContextValue | null>(null);

export function useAppSession(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error('useAppSession must be used inside AppProvider');
  return ctx;
}

export function AppProvider({
  initialSession,
  children,
}: {
  initialSession: AuthMeResponse;
  children: React.ReactNode;
}) {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();
  const [liveEvents, setLiveEvents] = useState<StreamEventPayload[]>([]);
  const [timeRange, setTimeRange] = useState<TimeRangeKey>('24h');
  const activeTenantId = initialSession.activeTenant?.id ?? '';

  useEffect(() => {
    setLiveEvents([]);
  }, [activeTenantId]);

  const onEvent = useCallback(
    (type: string, data: StreamEventPayload) => {
      setLiveEvents((prev) => {
        if (data.id && prev.some((e) => e.id === data.id && e.type === type)) {
          return prev;
        }
        return [{ ...data, type }, ...prev].slice(0, 80);
      });
      if (type === 'approval.created') {
        queryClient.invalidateQueries({ queryKey: ['approvals'] });
        queryClient.invalidateQueries({ queryKey: ['metrics'] });
        pushToast(`Approval requested: ${data.serverId ?? ''}.${data.toolName ?? ''}`, 'review');
      } else if (type === 'approval.resolved') {
        queryClient.invalidateQueries({ queryKey: ['approvals'] });
        queryClient.invalidateQueries({ queryKey: ['audit'] });
        pushToast(`Approval ${data.status ?? 'updated'}`, data.status === 'approved' ? 'allow' : 'block');
      } else if (type === 'tool_call.decision') {
        queryClient.invalidateQueries({ queryKey: ['metrics'] });
        queryClient.invalidateQueries({ queryKey: ['audit'] });
      } else if (type === 'agent.status_changed') {
        queryClient.invalidateQueries({ queryKey: ['agents'] });
      }
    },
    [pushToast, queryClient]
  );

  const streamStatus = useEventStream(onEvent, activeTenantId);

  return (
    <AppContext.Provider
      value={{ session: initialSession, streamStatus, liveEvents, timeRange, setTimeRange }}
    >
      {children}
    </AppContext.Provider>
  );
}
