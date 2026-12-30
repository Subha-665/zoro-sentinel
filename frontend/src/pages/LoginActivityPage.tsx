import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Clock,
  Laptop,
  MapPin,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sparkles,
} from 'lucide-react';
import {
  ActivityCharts,
  Button,
  Card,
  Input,
  Modal,
  StatusIndicator,
} from '../components';
import {
  extractApiErrorMessage,
  fetchMyActivity,
  fetchMyActivitySummary,
  fetchMyKnownDevices,
} from '../services/api';
import type {
  ActivitySummaryResponse,
  KnownDevicePublic,
  LoginEventPublic,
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

function statusLabel(status: string): string {
  switch (status) {
    case 'success':
      return 'Success';
    case 'failed':
      return 'Failed';
    case 'rate_limited':
      return 'Rate Limited';
    case 'logout':
      return 'Logout';
    case 'revoked':
      return 'Revoked';
    default:
      return status;
  }
}

export function LoginActivityPage() {
  const [events, setEvents] = useState<LoginEventPublic[]>([]);
  const [summary, setSummary] = useState<ActivitySummaryResponse | null>(null);
  const [devices, setDevices] = useState<KnownDevicePublic[]>([]);

  const [loading, setLoading] = useState(true);
  const [summaryLoading, setSummaryLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [total, setTotal] = useState(0);

  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [deviceFilter, setDeviceFilter] = useState('');
  const [browserFilter, setBrowserFilter] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');

  const [selectedEvent, setSelectedEvent] = useState<LoginEventPublic | null>(null);

  const loadEvents = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const res = await fetchMyActivity(
          {
            page,
            page_size: 15,
            login_status: statusFilter || undefined,
            device_type: deviceFilter || undefined,
            browser: browserFilter || undefined,
            start_date: startDate ? `${startDate}T00:00:00Z` : undefined,
            end_date: endDate ? `${endDate}T23:59:59Z` : undefined,
            search: search || undefined,
            sort_order: sortOrder,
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
    [page, statusFilter, deviceFilter, browserFilter, startDate, endDate, search, sortOrder],
  );

  const loadOverview = useCallback(async (signal?: AbortSignal) => {
    setSummaryLoading(true);
    try {
      const [sumData, devData] = await Promise.all([
        fetchMyActivitySummary(30, signal),
        fetchMyKnownDevices(signal),
      ]);
      setSummary(sumData);
      setDevices(devData.devices);
    } catch {
      // Errors surface in the main activity panel.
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
    void loadOverview(controller.signal);
    return () => controller.abort();
  }, [loadOverview]);

  const handleRefresh = () => {
    void loadEvents();
    void loadOverview();
  };

  const resetFilters = () => {
    setSearch('');
    setStatusFilter('');
    setDeviceFilter('');
    setBrowserFilter('');
    setStartDate('');
    setEndDate('');
    setSortOrder('desc');
    setPage(1);
  };

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              Phase 3 &middot; Real Telemetry Monitoring
            </p>
            <h1 className="mt-1 font-display text-2xl font-semibold text-[#F5F7FA]">
              My Login Activity
            </h1>
            <p className="mt-1 text-sm text-[#94A3B8]">
              Review your recorded authentication attempts, recognized devices, and approximate
              locations. Public IP addresses are masked for privacy.
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            loading={loading || summaryLoading}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={handleRefresh}
          >
            Refresh Activity
          </Button>
        </div>
      </Card>

      {/* Real KPI Summary */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
        {[
          { label: 'Total Attempts (30d)', value: summary?.total_attempts ?? '—', icon: Activity },
          { label: 'Successful Logins', value: summary?.successful_logins ?? '—', icon: ShieldCheck },
          { label: 'Failed Logins', value: summary?.failed_logins ?? '—', icon: ShieldAlert },
          { label: 'New Devices Seen', value: summary?.new_devices_detected ?? '—', icon: Smartphone },
          {
            label: 'Last Successful Login',
            value: summary?.last_successful_login
              ? new Date(summary.last_successful_login).toLocaleDateString()
              : '—',
            icon: Clock,
            sub: summary?.last_successful_login
              ? new Date(summary.last_successful_login).toLocaleTimeString()
              : 'No successful login yet',
          },
        ].map((kpi) => {
          const Icon = kpi.icon;
          return (
            <Card key={kpi.label} padding="md">
              <div className="flex items-start justify-between">
                <span className="text-xs font-medium text-[#94A3B8]">{kpi.label}</span>
                <Icon className="h-4 w-4 text-[#8995A5]" />
              </div>
              <p className="mt-2.5 font-display text-2xl font-semibold text-[#F5F7FA]">
                {kpi.value}
              </p>
              {kpi.sub && <p className="mt-1 text-[11px] text-[#8995A5]">{kpi.sub}</p>}
            </Card>
          );
        })}
      </div>

      {/* Phase 4 ML Status Banner */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#39414D]/80 bg-[#1A1E24]/80 px-4 py-3 text-xs text-[#94A3B8]">
        <div className="flex items-center gap-3">
          <Sparkles className="h-4 w-4 shrink-0 text-[#D6DFE8]" />
          <span>
            <strong className="text-[#D6DFE8]">Hybrid Anomaly Scoring Active:</strong> Each login
            event is evaluated with Isolation Forest (60%) and deterministic rules (40%).
          </span>
        </div>
        <Link to="/anomalies" className="font-medium text-[#D6DFE8] hover:text-[#F5F7FA]">
          Open Anomaly Detection &rarr;
        </Link>
      </div>

      {/* Real Charts */}
      <ActivityCharts summary={summary} loading={summaryLoading} />

      {/* Filters & Activity Table */}
      <Card
        padding="none"
        header={
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
            <div>
              <h2 className="font-display text-base font-semibold text-[#F5F7FA]">
                Activity History ({total})
              </h2>
              <p className="text-xs text-[#8995A5]">
                Click any row to inspect event metadata and approximate geolocation.
              </p>
            </div>
            <Button variant="ghost" size="sm" onClick={resetFilters}>
              Clear Filters
            </Button>
          </div>
        }
      >
        {/* Filter Controls */}
        <div className="grid gap-3 border-b border-[#39414D]/70 bg-[#121519]/45 p-4 sm:grid-cols-2 lg:grid-cols-6">
          <div className="lg:col-span-2">
            <Input
              aria-label="Search login activity"
              placeholder="Search browser, OS, or location…"
              leftIcon={<Search className="h-4 w-4" />}
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
            />
          </div>

          <select
            aria-label="Filter by login status"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setPage(1);
            }}
            className="h-11 rounded-lg border border-[#39414D] bg-[#121519] px-3 text-sm text-[#F5F7FA] focus:border-[#D6DFE8]/75 focus:outline-none"
          >
            <option value="">All Statuses</option>
            <option value="success">Success</option>
            <option value="failed">Failed</option>
            <option value="rate_limited">Rate Limited</option>
            <option value="logout">Logout</option>
            <option value="revoked">Revoked</option>
          </select>

          <select
            aria-label="Filter by device type"
            value={deviceFilter}
            onChange={(e) => {
              setDeviceFilter(e.target.value);
              setPage(1);
            }}
            className="h-11 rounded-lg border border-[#39414D] bg-[#121519] px-3 text-sm text-[#F5F7FA] focus:border-[#D6DFE8]/75 focus:outline-none"
          >
            <option value="">All Devices</option>
            <option value="desktop">Desktop</option>
            <option value="mobile">Mobile</option>
            <option value="tablet">Tablet</option>
            <option value="bot">Bot</option>
            <option value="unknown">Unknown</option>
          </select>

          <input
            type="date"
            aria-label="Start date"
            value={startDate}
            onChange={(e) => {
              setStartDate(e.target.value);
              setPage(1);
            }}
            className="h-11 rounded-lg border border-[#39414D] bg-[#121519] px-3 text-xs text-[#F5F7FA] focus:border-[#D6DFE8]/75 focus:outline-none"
          />

          <input
            type="date"
            aria-label="End date"
            value={endDate}
            onChange={(e) => {
              setEndDate(e.target.value);
              setPage(1);
            }}
            className="h-11 rounded-lg border border-[#39414D] bg-[#121519] px-3 text-xs text-[#F5F7FA] focus:border-[#D6DFE8]/75 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#39414D]/50 px-4 py-2.5 text-xs text-[#8995A5]">
          <div className="flex items-center gap-2">
            <label htmlFor="browser-filter">Browser:</label>
            <input
              id="browser-filter"
              type="text"
              placeholder="e.g. Chrome"
              value={browserFilter}
              onChange={(e) => {
                setBrowserFilter(e.target.value);
                setPage(1);
              }}
              className="h-7 w-32 rounded border border-[#39414D] bg-[#121519] px-2 text-xs text-[#F5F7FA]"
            />
          </div>
          <button
            type="button"
            onClick={() => setSortOrder((prev) => (prev === 'desc' ? 'asc' : 'desc'))}
            className="rounded border border-[#39414D] bg-[#1A1E24] px-2.5 py-1 text-xs text-[#D6DFE8] hover:border-[#8995A5]"
          >
            Sort: {sortOrder === 'desc' ? 'Newest First' : 'Oldest First'}
          </button>
        </div>

        {/* Table Content */}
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
            <div className="px-6 py-12 text-center">
              <Activity className="mx-auto h-8 w-8 text-[#8995A5]/60" />
              <p className="mt-3 text-sm font-medium text-[#D6DFE8]">No matching login events</p>
              <p className="mt-1 text-xs text-[#8995A5]">
                Adjust your filters or wait for new authentication activity to be recorded.
              </p>
            </div>
          ) : (
            <table className="w-full min-w-[820px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#39414D]/70 bg-[#121519]/50 text-[10px] font-semibold uppercase tracking-[0.14em] text-[#8995A5]">
                  <th className="px-5 py-3">Date &amp; Time</th>
                  <th className="px-3 py-3">Status</th>
                  <th className="px-3 py-3">Browser</th>
                  <th className="px-3 py-3">Operating System</th>
                  <th className="px-3 py-3">Device</th>
                  <th className="px-3 py-3">IP Address</th>
                  <th className="px-3 py-3">Approx. Location</th>
                  <th className="px-3 py-3">Risk Score</th>
                  <th className="px-5 py-3 text-right">Device Flag</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#39414D]/45">
                {events.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    className="cursor-pointer transition-colors hover:bg-[#121519]/45"
                  >
                    <td className="px-5 py-3.5 text-[#D6DFE8] whitespace-nowrap">
                      {formatDateTime(ev.created_at)}
                    </td>
                    <td className="px-3 py-3.5">
                      <StatusIndicator
                        tone={statusTone(ev.login_status)}
                        label={statusLabel(ev.login_status)}
                      />
                    </td>
                    <td className="px-3 py-3.5 text-[#F5F7FA]">
                      {ev.browser} {ev.browser_version}
                    </td>
                    <td className="px-3 py-3.5 text-[#94A3B8]">{ev.operating_system}</td>
                    <td className="px-3 py-3.5 capitalize text-[#D6DFE8]">{ev.device_type}</td>
                    <td className="px-3 py-3.5 font-mono text-[#D6DFE8]">{ev.ip_address}</td>
                    <td className="px-3 py-3.5 text-[#94A3B8]">
                      {ev.city}, {ev.country}
                    </td>
                    <td className="px-3 py-3.5">
                      {ev.risk_level ? (
                        <StatusIndicator
                          tone={
                            ev.risk_level === 'HIGH'
                              ? 'critical'
                              : ev.risk_level === 'MEDIUM'
                                ? 'warning'
                                : 'success'
                          }
                          label={`${ev.risk_level} (${ev.risk_score?.toFixed(0) ?? 0})`}
                        />
                      ) : (
                        <span className="text-[#8995A5]">—</span>
                      )}
                    </td>
                    <td className="px-5 py-3.5 text-right">
                      {ev.is_new_device ? (
                        <StatusIndicator tone="warning" label="New Device" />
                      ) : (
                        <span className="text-[#8995A5]">Recognized / N/A</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        {/* Pagination */}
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

      {/* Known Devices Panel */}
      <Card
        padding="md"
        header={
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <Laptop className="h-4.5 w-4.5 text-[#D6DFE8]" />
              <h2 className="font-display text-base font-semibold text-[#F5F7FA]">
                Known Advisory Devices ({devices.length})
              </h2>
            </div>
            <span className="text-xs text-[#8995A5]">First-party hashed cookies only</span>
          </div>
        }
      >
        {devices.length === 0 ? (
          <p className="text-xs text-[#94A3B8]">
            No recognized devices recorded yet. Devices are registered strictly after a successful
            login.
          </p>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {devices.map((dev) => (
              <div
                key={dev.id}
                className="rounded-xl border border-[#39414D]/75 bg-[#121519]/70 p-4 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-medium text-[#F5F7FA]">{dev.device_label}</span>
                  <span className="rounded border border-[#39414D] bg-[#242A31] px-2 py-0.5 text-[10px] uppercase text-[#D6DFE8]">
                    {dev.device_type}
                  </span>
                </div>
                <p className="mt-2 text-[#D6DFE8]">
                  {dev.browser} &middot; {dev.operating_system}
                </p>
                <p className="mt-2 text-[11px] text-[#8995A5]">
                  First seen: {formatDateTime(dev.first_seen_at)}
                </p>
                <p className="text-[11px] text-[#8995A5]">
                  Last seen: {formatDateTime(dev.last_seen_at)}
                </p>
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Event Details Modal */}
      <Modal
        open={Boolean(selectedEvent)}
        onClose={() => setSelectedEvent(null)}
        title="Login Event Details"
        description="Advisory telemetry snapshot. ML anomaly score pending Phase 4."
        maxWidth="md"
        footer={
          <Button variant="primary" size="sm" onClick={() => setSelectedEvent(null)}>
            Close
          </Button>
        }
      >
        {selectedEvent && (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <StatusIndicator
                tone={statusTone(selectedEvent.login_status)}
                label={statusLabel(selectedEvent.login_status)}
              />
              {selectedEvent.is_new_device && <StatusIndicator tone="warning" label="New Device" />}
              {selectedEvent.is_new_ip && <StatusIndicator tone="warning" label="New IP" />}
              {selectedEvent.risk_level ? (
                <StatusIndicator
                  tone={
                    selectedEvent.risk_level === 'HIGH'
                      ? 'critical'
                      : selectedEvent.risk_level === 'MEDIUM'
                        ? 'warning'
                        : 'success'
                  }
                  label={`${selectedEvent.risk_level} (${selectedEvent.risk_score?.toFixed(1) ?? 0})`}
                />
              ) : (
                <StatusIndicator tone="neutral" label="Not Scored" />
              )}
            </div>

            <div className="grid grid-cols-2 gap-3">
              {[
                { label: 'Event Type', value: selectedEvent.event_type },
                { label: 'Timestamp (Local)', value: formatDateTime(selectedEvent.created_at) },
                { label: 'IP Address (Masked)', value: `${selectedEvent.ip_address} (${selectedEvent.ip_scope})` },
                {
                  label: 'Approx. Location',
                  value: `${selectedEvent.city}, ${selectedEvent.country}`,
                },
                {
                  label: 'Browser',
                  value: `${selectedEvent.browser} ${selectedEvent.browser_version}`.trim(),
                },
                { label: 'Operating System', value: selectedEvent.operating_system },
                { label: 'Device Type', value: selectedEvent.device_type },
                { label: 'Login Hour (UTC)', value: `${selectedEvent.login_hour_utc}:00` },
                {
                  label: 'Failed Attempts (5m)',
                  value: String(selectedEvent.failed_attempts_last_5_minutes),
                },
                {
                  label: 'Failed Attempts (15m)',
                  value: String(selectedEvent.failed_attempts_last_15_minutes),
                },
              ].map((row) => (
                <div
                  key={row.label}
                  className="rounded-lg border border-[#39414D]/75 bg-[#121519]/70 p-3"
                >
                  <p className="text-[10px] uppercase tracking-[0.14em] text-[#8995A5]">
                    {row.label}
                  </p>
                  <p className="mt-1 font-medium text-[#F5F7FA]">{row.value}</p>
                </div>
              ))}
            </div>

            <div className="flex items-start gap-2 rounded-lg border border-[#39414D]/60 bg-[#121519]/50 p-3 text-[11px] text-[#8995A5]">
              <MapPin className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>
                Geographical labels are approximate and derived strictly offline (no external IP
                lookup services used).
              </span>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
