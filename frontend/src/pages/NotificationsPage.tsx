import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Bell, Check, CheckCheck, Radio, RefreshCw, WifiOff } from 'lucide-react';
import { Button, Card, LoadingSpinner, useToast } from '../components';
import { useSecuritySocket } from '../contexts/WebSocketContext';
import {
  extractApiErrorMessage,
  fetchMyNotifications,
  markAllNotificationsRead,
  markNotificationRead,
} from '../services/api';
import type { NotificationPublic } from '../types/realtime';
import { cn } from '../utils/cn';

function severityBadge(sev: string): string {
  switch (sev.toLowerCase()) {
    case 'critical':
    case 'high':
      return 'border-[#EF4444]/40 bg-[#EF4444]/15 text-[#FCA5A5]';
    case 'medium':
    case 'warning':
      return 'border-[#F59E0B]/40 bg-[#F59E0B]/15 text-[#FCD34D]';
    case 'low':
      return 'border-[#22C55E]/40 bg-[#22C55E]/15 text-[#86EFAC]';
    default:
      return 'border-[#39414D] bg-[#1A1E24] text-[#D6DFE8]';
  }
}

export function NotificationsPage() {
  const { connectionState, lastEvent, unreadCount, decrementUnread, setUnreadCount, refreshUnreadCount } =
    useSecuritySocket();
  const { showToast } = useToast();

  const [items, setItems] = useState<NotificationPublic[]>([]);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [total, setTotal] = useState(0);
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyAll, setBusyAll] = useState(false);

  const loadData = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const res = await fetchMyNotifications(
          { page, page_size: 15, unread_only: unreadOnly },
          signal,
        );
        setItems(res.notifications);
        setTotal(res.total);
        setTotalPages(res.total_pages);
      } catch (err) {
        if (signal?.aborted) return;
        setError(extractApiErrorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [page, unreadOnly],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadData(controller.signal);
    return () => controller.abort();
  }, [loadData]);

  useEffect(() => {
    if (lastEvent?.event_type === 'notification_created') {
      void loadData();
    }
  }, [lastEvent, loadData]);

  const handleMarkRead = async (notif: NotificationPublic) => {
    if (notif.is_read) return;
    try {
      await markNotificationRead(notif.id);
      setItems((prev) => prev.map((n) => (n.id === notif.id ? { ...n, is_read: true } : n)));
      decrementUnread(1);
    } catch (err) {
      showToast({
        variant: 'critical',
        title: 'Update Failed',
        description: extractApiErrorMessage(err),
      });
    }
  };

  const handleMarkAll = async () => {
    setBusyAll(true);
    try {
      await markAllNotificationsRead();
      setItems((prev) => prev.map((n) => ({ ...n, is_read: true })));
      setUnreadCount(0);
      showToast({
        variant: 'success',
        title: 'Inbox Cleared',
        description: 'All notifications marked as read.',
      });
      await refreshUnreadCount();
    } catch (err) {
      showToast({
        variant: 'critical',
        title: 'Update Failed',
        description: extractApiErrorMessage(err),
      });
    } finally {
      setBusyAll(false);
    }
  };

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              Real-Time Inbox &middot; Advisory Security Notices
            </p>
            <h1 className="mt-1 font-display text-2xl font-semibold text-[#F5F7FA]">
              Notifications
            </h1>
            <div className="mt-2 flex flex-wrap items-center gap-3 text-xs text-[#94A3B8]">
              <span>{unreadCount} unread</span>
              <span>&middot;</span>
              <span className="inline-flex items-center gap-1.5">
                {connectionState === 'connected' ? (
                  <>
                    <Radio className="h-3.5 w-3.5 text-[#22C55E]" />
                    <span className="text-[#86EFAC]">Live WebSocket</span>
                  </>
                ) : (
                  <>
                    <WifiOff className="h-3.5 w-3.5 text-[#8995A5]" />
                    <span>{connectionState === 'connecting' ? 'Connecting…' : 'Offline (REST)'}</span>
                  </>
                )}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant={unreadOnly ? 'primary' : 'secondary'}
              size="sm"
              onClick={() => {
                setPage(1);
                setUnreadOnly((v) => !v);
              }}
            >
              {unreadOnly ? 'Showing Unread' : 'Unread Only'}
            </Button>
            {unreadCount > 0 && (
              <Button
                variant="secondary"
                size="sm"
                loading={busyAll}
                leftIcon={<CheckCheck className="h-3.5 w-3.5" />}
                onClick={() => void handleMarkAll()}
              >
                Mark All Read
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              loading={loading}
              leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
              onClick={() => void loadData()}
            >
              Refresh
            </Button>
          </div>
        </div>
      </Card>

      <Card padding="none">
        {loading && items.length === 0 ? (
          <div className="flex items-center justify-center gap-3 py-14 text-sm text-[#94A3B8]">
            <LoadingSpinner size="md" label="Loading notifications" />
            <span>Loading notifications…</span>
          </div>
        ) : error ? (
          <div className="p-6 text-sm text-[#FCA5A5]">{error}</div>
        ) : items.length === 0 ? (
          <div className="px-6 py-14 text-center">
            <Bell className="mx-auto mb-3 h-8 w-8 text-[#8995A5]" />
            <p className="font-display text-base font-medium text-[#F5F7FA]">
              {unreadOnly ? 'No unread notifications' : 'No notifications recorded yet'}
            </p>
            <p className="mt-1 text-xs text-[#94A3B8]">
              Security alerts generated for your account will appear here.
            </p>
            <Link
              to="/alerts"
              className="mt-4 inline-block text-xs font-medium text-[#D6DFE8] hover:text-[#F5F7FA]"
            >
              View Security Alerts →
            </Link>
          </div>
        ) : (
          <div className="divide-y divide-[#39414D]/60">
            {items.map((n) => (
              <div
                key={n.id}
                className={cn(
                  'flex flex-col justify-between gap-3 p-5 sm:flex-row sm:items-start',
                  !n.is_read && 'bg-[#242A31]/45',
                )}
              >
                <div className="min-w-0 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={cn(
                        'rounded border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide',
                        severityBadge(n.severity),
                      )}
                    >
                      {n.severity}
                    </span>
                    <h2 className="text-sm font-semibold text-[#F5F7FA]">{n.title}</h2>
                    {!n.is_read && (
                      <span className="h-2 w-2 rounded-full bg-[#EF4444]" aria-label="Unread" />
                    )}
                  </div>
                  <p className="text-xs leading-relaxed text-[#94A3B8]">{n.message}</p>
                  <p className="text-[11px] text-[#8995A5]">
                    {new Date(n.created_at).toLocaleString()}
                  </p>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  {!n.is_read && (
                    <Button
                      variant="secondary"
                      size="sm"
                      leftIcon={<Check className="h-3.5 w-3.5" />}
                      onClick={() => void handleMarkRead(n)}
                    >
                      Mark Read
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}

        {totalPages > 1 && (
          <div className="flex items-center justify-between border-t border-[#39414D]/60 px-5 py-3 text-xs text-[#94A3B8]">
            <span>
              Page {page} of {totalPages} ({total} total)
            </span>
            <div className="flex gap-2">
              <Button
                variant="secondary"
                size="sm"
                disabled={page <= 1}
                onClick={() => setPage((p) => p - 1)}
              >
                Previous
              </Button>
              <Button
                variant="secondary"
                size="sm"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </Button>
            </div>
          </div>
        )}
      </Card>
    </div>
  );
}
