import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { useAuth } from './AuthContext';
import { useToast } from '../components/Toast';
import { fetchUnreadNotificationCount } from '../services/api';
import type { ConnectionState, SecurityEventEnvelope } from '../types/realtime';
import { APP_CONFIG } from '../utils/constants';

interface WebSocketContextValue {
  connectionState: ConnectionState;
  unreadCount: number;
  lastEvent: SecurityEventEnvelope | null;
  refreshUnreadCount: () => Promise<void>;
  decrementUnread: (by?: number) => void;
  setUnreadCount: (count: number) => void;
}

const WebSocketContext = createContext<WebSocketContextValue | null>(null);

function buildWebSocketUrl(): string {
  if (APP_CONFIG.wsBaseUrl) {
    return `${APP_CONFIG.wsBaseUrl}/api/v1/ws/security`;
  }
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}/api/v1/ws/security`;
}

export function WebSocketProvider({ children }: { children: ReactNode }) {
  const { isAuthenticated, refreshUser } = useAuth();
  const { showToast } = useToast();

  const [connectionState, setConnectionState] = useState<ConnectionState>('disconnected');
  const [unreadCount, setUnreadCount] = useState(0);
  const [lastEvent, setLastEvent] = useState<SecurityEventEnvelope | null>(null);

  const socketRef = useRef<WebSocket | null>(null);
  const reconnectTimerRef = useRef<number | null>(null);
  const pingTimerRef = useRef<number | null>(null);
  const attemptRef = useRef(0);
  const seenEventsRef = useRef<Set<string>>(new Set());
  const activeRef = useRef(false);

  const refreshUnreadCount = useCallback(async () => {
    if (!isAuthenticated) {
      setUnreadCount(0);
      return;
    }
    try {
      const res = await fetchUnreadNotificationCount();
      setUnreadCount(res.unread_count);
    } catch {
      // Non-fatal: REST sync retries on next reconnect or user interaction.
    }
  }, [isAuthenticated]);

  const decrementUnread = useCallback((by = 1) => {
    setUnreadCount((prev) => Math.max(0, prev - by));
  }, []);

  useEffect(() => {
    const clearTimers = () => {
      if (reconnectTimerRef.current !== null) {
        window.clearTimeout(reconnectTimerRef.current);
        reconnectTimerRef.current = null;
      }
      if (pingTimerRef.current !== null) {
        window.clearInterval(pingTimerRef.current);
        pingTimerRef.current = null;
      }
    };

    const closeSocket = () => {
      if (socketRef.current) {
        socketRef.current.onopen = null;
        socketRef.current.onmessage = null;
        socketRef.current.onerror = null;
        socketRef.current.onclose = null;
        socketRef.current.close();
        socketRef.current = null;
      }
    };

    if (!isAuthenticated) {
      activeRef.current = false;
      clearTimers();
      closeSocket();
      seenEventsRef.current.clear();
      setConnectionState('disconnected');
      setUnreadCount(0);
      setLastEvent(null);
      return;
    }

    activeRef.current = true;
    attemptRef.current = 0;

    const connect = () => {
      if (!activeRef.current) return;
      clearTimers();
      closeSocket();
      setConnectionState('connecting');

      const ws = new WebSocket(buildWebSocketUrl());
      socketRef.current = ws;

      ws.onopen = () => {
        if (!activeRef.current) {
          ws.close();
          return;
        }
        attemptRef.current = 0;
        setConnectionState('connected');
        // Synchronize missed notifications over REST after connecting/reconnecting.
        void refreshUnreadCount();
        pingTimerRef.current = window.setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send('ping');
          }
        }, 30000);
      };

      ws.onmessage = (event) => {
        try {
          const parsed = JSON.parse(String(event.data)) as SecurityEventEnvelope;
          if (!parsed?.event_id || seenEventsRef.current.has(parsed.event_id)) {
            return;
          }
          seenEventsRef.current.add(parsed.event_id);
          if (seenEventsRef.current.size > 300) {
            const firstKey = seenEventsRef.current.values().next().value;
            if (firstKey) seenEventsRef.current.delete(firstKey);
          }

          if (parsed.event_type === 'heartbeat' || parsed.event_type === 'pong') {
            return;
          }

          setLastEvent(parsed);

          if (parsed.event_type === 'notification_created') {
            setUnreadCount((prev) => prev + 1);
            const title = String(parsed.payload?.title || 'New Security Alert');
            const message = String(parsed.payload?.message || 'Review your alert inbox.');
            const variant =
              parsed.severity === 'critical' || parsed.severity === 'high'
                ? 'critical'
                : parsed.severity === 'medium' || parsed.severity === 'warning'
                  ? 'warning'
                  : 'info';
            showToast({ variant, title, description: message });
          } else if (parsed.event_type === 'notification_read') {
            void refreshUnreadCount();
          } else if (parsed.event_type === 'session_revoked') {
            showToast({
              variant: 'warning',
              title: 'Session Revoked',
              description: 'Your session was invalidated. Please sign in again.',
            });
            void refreshUser();
          }
        } catch {
          // Ignore malformed non-JSON frames safely.
        }
      };

      ws.onerror = () => {
        // Handled uniformly by onclose backoff logic.
      };

      ws.onclose = (ev) => {
        clearTimers();
        socketRef.current = null;
        if (!activeRef.current) {
          setConnectionState('disconnected');
          return;
        }
        setConnectionState('disconnected');

        // Stop reconnect loop on explicit auth/session rejection or origin block.
        if (ev.code === 4401 || ev.code === 4403) {
          activeRef.current = false;
          if (ev.code === 4401) {
            void refreshUser();
          }
          return;
        }

        const attempt = Math.min(attemptRef.current, 6);
        attemptRef.current += 1;
        const baseDelay = Math.min(30000, 1000 * 2 ** attempt);
        const jitter = Math.floor(Math.random() * 500);
        reconnectTimerRef.current = window.setTimeout(connect, baseDelay + jitter);
      };
    };

    connect();

    return () => {
      activeRef.current = false;
      clearTimers();
      closeSocket();
    };
  }, [isAuthenticated, refreshUnreadCount, refreshUser, showToast]);

  const value = useMemo<WebSocketContextValue>(
    () => ({
      connectionState,
      unreadCount,
      lastEvent,
      refreshUnreadCount,
      decrementUnread,
      setUnreadCount,
    }),
    [connectionState, unreadCount, lastEvent, refreshUnreadCount, decrementUnread],
  );

  return <WebSocketContext.Provider value={value}>{children}</WebSocketContext.Provider>;
}

export function useSecuritySocket(): WebSocketContextValue {
  const ctx = useContext(WebSocketContext);
  if (!ctx) {
    throw new Error('useSecuritySocket must be used within a WebSocketProvider.');
  }
  return ctx;
}
