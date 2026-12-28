'use client';

import { useEffect, useRef, useState } from 'react';
import type { StreamEventPayload } from '@/lib/types';

export type StreamStatus = 'connecting' | 'live' | 'reconnecting';

const EVENT_TYPES = [
  'tool_call.decision',
  'approval.created',
  'approval.resolved',
  'agent.status_changed',
];

/**
 * Subscribes to tenant-scoped live SSE events from `GET /gw/v1/events`.
 * The browser sends the `ng_session` cookie and auto-reconnects with `Last-Event-ID`.
 */
export function useEventStream(
  onEvent: (type: string, data: StreamEventPayload) => void,
  tenantKey?: string
): StreamStatus {
  const cb = useRef(onEvent);
  cb.current = onEvent;
  const [status, setStatus] = useState<StreamStatus>('connecting');

  useEffect(() => {
    let cancelled = false;
    setStatus('connecting');
    const es = new EventSource('/gw/v1/events', { withCredentials: true });
    es.onopen = () => {
      if (!cancelled) setStatus('live');
    };
    es.onerror = () => {
      if (!cancelled) setStatus('reconnecting');
    };

    EVENT_TYPES.forEach((eventType) => {
      es.addEventListener(eventType, (evt) => {
        if (cancelled) return;
        try {
          const parsed = JSON.parse((evt as MessageEvent).data) as StreamEventPayload;
          cb.current(eventType, parsed);
        } catch {
          // Ignore malformed event payloads safely.
        }
      });
    });

    return () => {
      cancelled = true;
      es.close();
    };
  }, [tenantKey]);

  return status;
}
