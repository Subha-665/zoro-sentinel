import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Cpu,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  ActivityCharts,
  Button,
  Card,
  Input,
  LoadingSpinner,
  Modal,
  StatusIndicator,
} from '../components';
import {
  extractApiErrorMessage,
  fetchAdminActivity,
  fetchAdminActivityDetail,
  fetchAdminActivitySummary,
} from '../services/api';
import type {
  ActivitySummaryResponse,
  LoginEventAdmin,
  LoginEventDetailAdmin,
} from '../types/activity';
import type { StatusTone } from '../types/ui';

function formatDateTime(iso: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
}

function statusTone(status: string): StatusTone {
  if (status === 'success') return 'success';
  if (status === 'rate_limited') return 'warning';
  if (status === 'failed') return 'critical';
  return 'neutral';
}

export function AdminActivityPage() {
  const [events, setEvents] = useState<LoginEventAdmin[]>([]);
  const [summary, setSummary] = useState<ActivitySummaryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [summaryLoading, setSummaryLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [total, setTotal] = useState(0);

  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [deviceFilter, setDeviceFilter] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');

  const [detailOpen, setDetailOpen] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detail, setDetail] = useState<LoginEventDetailAdmin | null>(null);

  const loadEvents = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const res = await fetchAdminActivity(
          {
            page,
            page_size: 20,
            login_status: statusFilter || undefined,
            device_type: deviceFilter || undefined,
            start_date: startDate ? `${startDate}T00:00:00Z` : undefined,
            end_date: endDate ? `${endDate}T23:59:59Z` : undefined,
            search: search || undefined,
          },
          signal,
        );
        setEvents(res.events);
        setTotal(res.total);
        setTotalPages(res.total_pages);
      } catch (err) {
        if (signal?.aborted) return;
        setError(extractApiErrorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [page, statusFilter, deviceFilter, startDate, endDate, search],
  );

  const loadSummary = useCallback(async (signal?: AbortSignal) => {
    setSummaryLoading(true);
    try {
      setSummary(await fetchAdminActivitySummary(30, signal));
    } catch {
      // Surface via main error block if needed.
    } finally {
      if (!signal?.aborted) setSummaryLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadEvents(controller.signal);
    return () => controller.abort();
  }, [loadEvents]);

  useEffect(() => {
    const controller = new AbortController();
    void loadSummary(controller.signal);
    return () => controller.abort();
  }, [loadSummary]);

  const openDetail = async (eventId: string) => {
    setDetailOpen(true);
    setDetailLoading(true);
    setDetail(null);
    try {
      setDetail(await fetchAdminActivityDetail(eventId));
    } catch {
      setDetail(null);
    } finally {
      setDetailLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              Administrator Security Telemetry
            </p>
            <h1 className="mt-1 font-display text-2xl font-semibold text-[#F5F7FA]">
              Platform Activity Monitor
            </h1>
            <p className="mt-1 text-sm text-[#94A3B8]">
              Inspect cross-account login telemetry, internal failure classifications, and leak-free
              Phase 4 ML feature snapshots.
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            loading={loading || summaryLoading}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => {
              void loadEvents();
              void loadSummary();
            }}
          >
            Refresh
          </Button>
        </div>
      </Card>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {[
          { label: 'Total Attempts (30d)', value: summary?.total_attempts ?? '—', icon: Activity },
          { label: 'Successful', value: summary?.successful_logins ?? '—', icon: ShieldCheck },
          { label: 'Failed Attempts', value: summary?.failed_logins ?? '—', icon: ShieldAlert },
          { label: 'Rate Limited', value: summary?.rate_limited_attempts ?? '—', icon: Cpu },
        ].map((kpi) => {
          const Icon = kpi.icon;
          return (
            <Card key={kpi.label} padding="md">
              <div className="flex items-start justify-between">
                <span className="text-xs font-medium text-[#94A3B8]">{kpi.label}</span>
                <Icon className="h-4 w-4 text-[#8995A5]" />
              </div>
              <p className="mt-2 font-display text-2xl font-semibold text-[#F5F7FA]">{kpi.value}</p>
            </Card>
          );
        })}
      </div>

      <ActivityCharts summary={summary} loading={summaryLoading} />

      <Card
        padding="none"
        header={
          <h2 className="font-display text-base font-semibold text-[#F5F7FA]">
            All Recorded Events ({total})
          </h2>
        }
      >
        <div className="grid gap-3 border-b border-[#39414D]/70 bg-[#121519]/45 p-4 sm:grid-cols-2 lg:grid-cols-5">
          <div className="lg:col-span-2">
            <Input
              aria-label="Search admin telemetry"
              placeholder="Search email, IP, browser, or OS…"
              leftIcon={<Search className="h-4 w-4" />}
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
            />
          </div>
          <select
            aria-label="Filter status"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setPage(1);
            }}
            className="h-11 rounded-lg border border-[#39414D] bg-[#121519] px-3 text-sm text-[#F5F7FA]"
          >
            <option value="">All Statuses</option>
            <option value="success">Success</option>
            <option value="failed">Failed</option>
            <option value="rate_limited">Rate Limited</option>
            <option value="logout">Logout</option>
            <option value="revoked">Revoked</option>
          </select>
          <select
            aria-label="Filter device"
            value={deviceFilter}
            onChange={(e) => {
              setDeviceFilter(e.target.value);
              setPage(1);
            }}
            className="h-11 rounded-lg border border-[#39414D] bg-[#121519] px-3 text-sm text-[#F5F7FA]"
          >
            <option value="">All Devices</option>
            <option value="desktop">Desktop</option>
            <option value="mobile">Mobile</option>
            <option value="tablet">Tablet</option>
            <option value="bot">Bot</option>
            <option value="unknown">Unknown</option>
          </select>
          <div className="flex gap-2">
            <input
              type="date"
              aria-label="Start date"
              value={startDate}
              onChange={(e) => {
                setStartDate(e.target.value);
                setPage(1);
              }}
              className="h-11 w-1/2 rounded-lg border border-[#39414D] bg-[#121519] px-2 text-xs text-[#F5F7FA]"
            />
            <input
              type="date"
              aria-label="End date"
              value={endDate}
              onChange={(e) => {
                setEndDate(e.target.value);
                setPage(1);
              }}
              className="h-11 w-1/2 rounded-lg border border-[#39414D] bg-[#121519] px-2 text-xs text-[#F5F7FA]"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          {error ? (
            <div className="p-6 text-xs text-[#FCA5A5]">{error}</div>
          ) : loading ? (
            <div className="space-y-3 p-6">
              {[1, 2, 3, 4].map((row) => (
                <div key={row} className="h-12 animate-pulse rounded-lg bg-[#121519]/75" />
              ))}
            </div>
          ) : events.length === 0 ? (
            <div className="p-10 text-center text-sm text-[#94A3B8]">
              No telemetry events match your current filters.
            </div>
          ) : (
            <table className="w-full min-w-[920px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#39414D]/70 bg-[#121519]/50 text-[10px] font-semibold uppercase tracking-[0.14em] text-[#8995A5]">
                  <th className="px-5 py-3">Timestamp</th>
                  <th className="px-3 py-3">Account</th>
                  <th className="px-3 py-3">Status</th>
                  <th className="px-3 py-3">Reason</th>
                  <th className="px-3 py-3">IP Address</th>
                  <th className="px-3 py-3">Client</th>
                  <th className="px-5 py-3 text-right">Flags</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#39414D]/45">
                {events.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => void openDetail(ev.id)}
                    className="cursor-pointer transition-colors hover:bg-[#121519]/45"
                  >
                    <td className="px-5 py-3.5 text-[#D6DFE8] whitespace-nowrap">
                      {formatDateTime(ev.created_at)}
                    </td>
                    <td className="px-3 py-3.5">
                      <p className="text-[#F5F7FA]">{ev.user_email ?? 'Unknown / Unauthenticated'}</p>
                      <p className="text-[10px] text-[#8995A5]">{ev.event_type}</p>
                    </td>
                    <td className="px-3 py-3.5">
                      <StatusIndicator tone={statusTone(ev.login_status)} label={ev.login_status} />
                    </td>
                    <td className="px-3 py-3.5 font-mono text-[11px] text-[#94A3B8]">
                      {ev.failure_reason ?? '—'}
                    </td>
                    <td className="px-3 py-3.5 font-mono text-[#D6DFE8]">
                      {ev.ip_address}{' '}
                      <span className="text-[10px] text-[#8995A5]">({ev.ip_scope})</span>
                    </td>
                    <td className="px-3 py-3.5 text-[#94A3B8]">
                      {ev.browser} · {ev.operating_system} ({ev.device_type})
                    </td>
                    <td className="px-5 py-3.5 text-right">
                      <div className="inline-flex gap-1.5">
                        {ev.is_new_device && <StatusIndicator tone="warning" label="New Dev" />}
                        {ev.is_new_ip && <StatusIndicator tone="warning" label="New IP" />}
                        {!ev.is_new_device && !ev.is_new_ip && (
                          <span className="text-[#8995A5]">—</span>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-[#39414D]/70 px-5 py-3.5 text-xs text-[#8995A5]">
          <span>
            Page {page} of {totalPages} &middot; {total} event(s)
          </span>
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              disabled={page <= 1 || loading}
              leftIcon={<ChevronLeft className="h-3.5 w-3.5" />}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
            >
              Prev
            </Button>
            <Button
              variant="secondary"
              size="sm"
              disabled={page >= totalPages || loading}
              rightIcon={<ChevronRight className="h-3.5 w-3.5" />}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            >
              Next
            </Button>
          </div>
        </div>
      </Card>

      <Modal
        open={detailOpen}
        onClose={() => setDetailOpen(false)}
        title="Telemetry Event & Feature Snapshot"
        description="Full admin inspection including leak-free Phase 4 ML input features."
        maxWidth="lg"
        footer={
          <Button variant="primary" size="sm" onClick={() => setDetailOpen(false)}>
            Close
          </Button>
        }
      >
        {detailLoading ? (
          <div className="flex items-center gap-3 py-8 text-sm text-[#94A3B8]">
            <LoadingSpinner size="sm" label="Loading event details" />
            <span>Loading telemetry detail…</span>
          </div>
        ) : !detail ? (
          <p className="text-xs text-[#FCA5A5]">Unable to load event details.</p>
        ) : (
          <div className="space-y-4 text-xs">
            <div className="grid gap-2.5 sm:grid-cols-2">
              <div className="rounded-lg border border-[#39414D]/75 bg-[#121519]/75 p-3">
                <p className="text-[#8995A5]">Account</p>
                <p className="mt-1 font-medium text-[#F5F7FA]">
                  {detail.user_email ?? 'Unknown / Unauthenticated'}
                </p>
              </div>
              <div className="rounded-lg border border-[#39414D]/75 bg-[#121519]/75 p-3">
                <p className="text-[#8995A5]">Internal Reason / Request ID</p>
                <p className="mt-1 font-mono text-[#D6DFE8]">
                  {detail.failure_reason ?? 'none'} · {detail.request_id ?? 'n/a'}
                </p>
              </div>
            </div>

            <div>
              <p className="mb-2 text-[11px] font-semibold uppercase tracking-[0.16em] text-[#8995A5]">
                Phase 4 ML Feature Snapshot (Point-in-Time, Leak-Free)
              </p>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                {[
                  ['Failed (5m)', detail.features.failed_attempts_last_5_minutes],
                  ['Failed (15m)', detail.features.failed_attempts_last_15_minutes],
                  ['Failed (60m)', detail.features.failed_attempts_last_60_minutes],
                  ['Login Hour (UTC)', detail.features.login_hour_utc],
                  ['Day of Week (0=Mon)', detail.features.day_of_week_utc],
                  ['Distinct IPs (24h)', detail.features.distinct_ips_last_24h],
                  ['Distinct Devices (24h)', detail.features.distinct_devices_last_24h],
                  ['Successes (24h)', detail.features.recent_success_count_24h],
                  ['Failures (24h)', detail.features.recent_failed_count_24h],
                  [
                    'Seconds Since Last OK',
                    detail.features.seconds_since_last_success === null
                      ? 'Cold start'
                      : Math.round(detail.features.seconds_since_last_success),
                  ],
                  ['Has History', detail.features.has_history ? 'Yes' : 'No (Cold start)'],
                ].map(([label, val]) => (
                  <div
                    key={String(label)}
                    className="rounded-lg border border-[#39414D]/65 bg-[#121519]/60 p-2.5"
                  >
                    <p className="text-[10px] text-[#8995A5]">{label}</p>
                    <p className="mt-0.5 font-mono text-xs font-medium text-[#F5F7FA]">
                      {String(val)}
                    </p>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-lg border border-[#39414D]/65 bg-[#121519]/60 p-3">
              <p className="text-[10px] uppercase tracking-[0.14em] text-[#8995A5]">
                Sanitized User-Agent
              </p>
              <p className="mt-1 break-all font-mono text-[11px] text-[#94A3B8]">
                {detail.user_agent || '—'}
              </p>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
