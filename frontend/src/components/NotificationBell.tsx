import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import { Bell, CheckCheck, Radio, ShieldAlert, WifiOff } from 'lucide-react';
import { useSecuritySocket } from '../contexts/WebSocketContext';
import {
  fetchMyNotifications,
  markAllNotificationsRead,
  markNotificationRead,
} from '../services/api';
import type { NotificationPublic } from '../types/realtime';
import { cn } from '../utils/cn';
import { Button } from './Button';
import { LoadingSpinner } from './LoadingSpinner';
import { useToast } from './Toast';

function severityTone(sev: string): string {
  switch (sev.toLowerCase()) {
    case 'critical':
    case 'high':
      return 'text-[#FCA5A5] bg-[#EF4444]/15 border-[#EF4444]/40';
    case 'medium':
    case 'warning':
      return 'text-[#FCD34D] bg-[#F59E0B]/15 border-[#F59E0B]/40';
    case 'low':
    case 'success':
      return 'text-[#86EFAC] bg-[#22C55E]/15 border-[#22C55E]/40';
    default:
      return 'text-[#D6DFE8] bg-[#242A31] border-[#39414D]';
  }
}

export function NotificationBell() {
  const { connectionState, unreadCount, lastEvent, refreshUnreadCount, decrementUnread, setUnreadCount } =
    useSecuritySocket();
  const { showToast } = useToast();
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<NotificationPublic[]>([]);
  const [loading, setLoading] = useState(false);
  const [busyAll, setBusyAll] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  const loadRecent = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetchMyNotifications({ page: 1, page_size: 8 });
      setItems(res.notifications);
    } catch {
      // Errors surfaced calmly without breaking header navigation.
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (open) {
      void loadRecent();
      void refreshUnreadCount();
    }
  }, [open, loadRecent, refreshUnreadCount]);

  useEffect(() => {
    if (open && lastEvent?.event_type === 'notification_created') {
      void loadRecent();
    }
  }, [open, lastEvent, loadRecent]);

  useEffect(() => {
    if (!open) return;
    const handleOutside = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', handleOutside);
    window.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      window.removeEventListener('keydown', handleKey);
    };
  }, [open]);

  const handleMarkRead = async (notif: NotificationPublic) => {
    if (notif.is_read) return;
    try {
      await markNotificationRead(notif.id);
      setItems((prev) => prev.map((n) => (n.id === notif.id ? { ...n, is_read: true } : n)));
      decrementUnread(1);
    } catch {
      showToast({
        variant: 'critical',
        title: 'Update Failed',
        description: 'Could not mark notification as read.',
      });
    }
  };

  const handleMarkAll = async () => {
    setBusyAll(true);
    try {
      await markAllNotificationsRead();
      setItems((prev) => prev.map((n) => ({ ...n, is_read: true })));
      setUnreadCount(0);
    } catch {
      showToast({
        variant: 'critical',
        title: 'Update Failed',
        description: 'Could not mark all notifications as read.',
      });
    } finally {
      setBusyAll(false);
    }
  };

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        aria-label={`Security notifications (${unreadCount} unread)`}
        aria-expanded={open}
        className="relative inline-flex h-9 w-9 items-center justify-center rounded-xl border border-[#39414D] bg-[#1A1E24] text-[#D6DFE8] transition-colors hover:border-[#8995A5] hover:text-[#F5F7FA]"
      >
        <Bell className="h-4 w-4" />
        {unreadCount > 0 && (
          <span className="absolute -right-1 -top-1 inline-flex min-w-[18px] items-center justify-center rounded-full border border-[#121519] bg-[#EF4444] px-1 text-[10px] font-bold leading-4 text-white">
            {unreadCount > 99 ? '99+' : unreadCount}
          </span>
        )}
      </button>

      <AnimatePresence>
        {open && (
          <motion.div
            initial={{ opacity: 0, y: 6, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 4, scale: 0.98 }}
            transition={{ duration: 0.14 }}
            className="surface-titanium absolute right-0 mt-2 w-[340px] max-w-[90vw] rounded-2xl shadow-2xl overflow-hidden"
          >
            <div className="flex items-center justify-between border-b border-[#39414D]/70 px-4 py-3">
              <div>
                <h3 className="font-display text-sm font-semibold text-[#F5F7FA]">
                  Security Notifications
                </h3>
                <div className="mt-0.5 flex items-center gap-1.5 text-[10px] text-[#94A3B8]">
                  {connectionState === 'connected' ? (
                    <>
                      <Radio className="h-3 w-3 text-[#22C55E]" />
                      <span className="text-[#86EFAC]">Live WebSocket Connected</span>
                    </>
                  ) : (
                    <>
                      <WifiOff className="h-3 w-3 text-[#8995A5]" />
                      <span>
                        {connectionState === 'connecting' ? 'Connecting…' : 'Offline (REST Sync)'}
                      </span>
                    </>
                  )}
                </div>
              </div>
              {unreadCount > 0 && (
                <Button
                  variant="ghost"
                  size="sm"
                  loading={busyAll}
                  leftIcon={<CheckCheck className="h-3.5 w-3.5" />}
                  onClick={() => void handleMarkAll()}
                >
                  Read All
                </Button>
              )}
            </div>

            <div className="max-h-80 overflow-y-auto divide-y divide-[#39414D]/50">
              {loading ? (
                <div className="flex items-center justify-center gap-2 py-8 text-xs text-[#94A3B8]">
                  <LoadingSpinner size="sm" label="Loading notifications" />
                  <span>Loading alerts…</span>
                </div>
              ) : items.length === 0 ? (
                <div className="px-4 py-8 text-center">
                  <ShieldAlert className="mx-auto mb-2 h-6 w-6 text-[#8995A5]" />
                  <p className="text-xs font-medium text-[#D6DFE8]">No notifications yet</p>
                  <p className="mt-1 text-[11px] text-[#94A3B8]">
                    Advisory security alerts will appear here in real time.
                  </p>
                </div>
              ) : (
                items.map((n) => (
                  <button
                    key={n.id}
                    type="button"
                    onClick={() => void handleMarkRead(n)}
                    className={cn(
                      'w-full px-4 py-3 text-left transition-colors hover:bg-[#242A31]/70',
                      !n.is_read && 'bg-[#242A31]/35',
                    )}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <p className="text-xs font-semibold text-[#F5F7FA]">{n.title}</p>
                      <span
                        className={cn(
                          'shrink-0 rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase',
                          severityTone(n.severity),
                        )}
                      >
                        {n.severity}
                      </span>
                    </div>
                    <p className="mt-1 line-clamp-2 text-[11px] leading-relaxed text-[#94A3B8]">
                      {n.message}
                    </p>
                    <div className="mt-1.5 flex items-center justify-between text-[10px] text-[#8995A5]">
                      <span>{new Date(n.created_at).toLocaleString()}</span>
                      {!n.is_read && (
                        <span className="inline-flex items-center gap-1 font-medium text-[#D6DFE8]">
                          <span className="h-1.5 w-1.5 rounded-full bg-[#EF4444]" />
                          Unread
                        </span>
                      )}
                    </div>
                  </button>
                ))
              )}
            </div>

            <div className="flex items-center justify-between border-t border-[#39414D]/70 bg-[#1A1E24]/80 px-4 py-2.5 text-[11px]">
              <Link
                to="/notifications"
                onClick={() => setOpen(false)}
                className="font-medium text-[#D6DFE8] hover:text-[#F5F7FA]"
              >
                All notifications
              </Link>
              <Link
                to="/alerts"
                onClick={() => setOpen(false)}
                className="font-medium text-[#8995A5] hover:text-[#F5F7FA]"
              >
                Security Alerts →
              </Link>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
