import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Eye, RefreshCw, Search, ShieldAlert } from 'lucide-react';
import { AiExplainButton, Button, Card, LoadingSpinner, Modal } from '../components';
import { useSecuritySocket } from '../contexts/WebSocketContext';
import { extractApiErrorMessage, fetchMyAlerts } from '../services/api';
import type { SecurityAlertPublic } from '../types/realtime';
import { cn } from '../utils/cn';

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#EF4444',
  high: '#EF4444',
  medium: '#F59E0B',
  low: '#22C55E',
  info: '#8995A5',
};

function severityBadge(sev: string): string {
  switch (sev.toLowerCase()) {
    case 'critical':
    case 'high':
      return 'border-[#EF4444]/40 bg-[#EF4444]/15 text-[#FCA5A5]';
    case 'medium':
      return 'border-[#F59E0B]/40 bg-[#F59E0B]/15 text-[#FCD34D]';
    case 'low':
      return 'border-[#22C55E]/40 bg-[#22C55E]/15 text-[#86EFAC]';
    default:
      return 'border-[#39414D] bg-[#1A1E24] text-[#D6DFE8]';
  }
}

export function AlertsPage() {
  const { unreadCount, lastEvent } = useSecuritySocket();
  const [alerts, setAlerts] = useState<SecurityAlertPublic[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [search, setSearch] = useState('');
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<SecurityAlertPublic | null>(null);

  const loadAlerts = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const res = await fetchMyAlerts(
          {
            page,
            page_size: 15,
            severity: severity || undefined,
            status: status || undefined,
            search: search || undefined,
            sort_order: sortOrder,
          },
          signal,
        );
        setAlerts(res.alerts);
        setTotal(res.total);
        setTotalPages(res.total_pages);
      } catch (err) {
        if (signal?.aborted) return;
        setError(extractApiErrorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [page, severity, status, search, sortOrder],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadAlerts(controller.signal);
    return () => controller.abort();
  }, [loadAlerts]);

  useEffect(() => {
    if (
      lastEvent?.event_type === 'security_alert_created' ||
      lastEvent?.event_type === 'security_alert_updated'
    ) {
      void loadAlerts();
    }
  }, [lastEvent, loadAlerts]);

  const counts = useMemo(() => {
    const med = alerts.filter((a) => a.severity === 'medium').length;
    const high = alerts.filter((a) => a.severity === 'high' || a.severity === 'critical').length;
    const dist = ['low', 'medium', 'high', 'critical', 'info'].map((k) => ({
      name: k.charAt(0).toUpperCase() + k.slice(1),
      key: k,
      count: alerts.filter((a) => a.severity === k).length,
    }));
    return { med, high, dist };
  }, [alerts]);

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              Personal Security Alerts &middot; Advisory Only
            </p>
            <h1 className="mt-1 font-display text-2xl font-semibold text-[#F5F7FA]">
              Security Alerts
            </h1>
            <p className="mt-1 text-xs text-[#94A3B8]">
              Alerts highlight unusual authentication or session signals for your account. They are
              advisory indicators — not confirmed attacks.
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            loading={loading}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => void loadAlerts()}
          >
            Refresh
          </Button>
        </div>
      </Card>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {[
          { label: 'Total Matching Alerts', value: total, tone: 'text-[#F5F7FA]' },
          { label: 'Unread Notifications', value: unreadCount, tone: 'text-[#D6DFE8]' },
          { label: 'Medium (Current Page)', value: counts.med, tone: 'text-[#FCD34D]' },
          { label: 'High / Critical (Page)', value: counts.high, tone: 'text-[#FCA5A5]' },
        ].map((kpi) => (
          <Card key={kpi.label} padding="md">
            <p className="text-[11px] uppercase tracking-[0.16em] text-[#8995A5]">{kpi.label}</p>
            <p className={cn('mt-2 font-display text-3xl font-bold', kpi.tone)}>{kpi.value}</p>
          </Card>
        ))}
      </div>

      <Card
        padding="md"
        header={
          <h2 className="font-display text-base font-semibold text-[#F5F7FA]">
            Severity Distribution (Current Page)
          </h2>
        }
      >
        <div className="h-52 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={counts.dist} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#39414D" opacity={0.45} />
              <XAxis dataKey="name" stroke="#94A3B8" fontSize={11} />
              <YAxis allowDecimals={false} stroke="#94A3B8" fontSize={11} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#1A1E24',
                  borderColor: '#39414D',
                  borderRadius: '0.75rem',
                  fontSize: '12px',
                  color: '#F5F7FA',
                }}
              />
              <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                {counts.dist.map((entry) => (
                  <Cell key={entry.key} fill={SEVERITY_COLORS[entry.key] || '#8995A5'} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </Card>

      <Card padding="none">
        <div className="flex flex-wrap items-center gap-3 border-b border-[#39414D]/60 p-4">
          <div className="relative min-w-[200px] flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#8995A5]" />
            <input
              type="search"
              value={search}
              onChange={(e) => {
                setPage(1);
                setSearch(e.target.value);
              }}
              placeholder="Search alert title or description…"
              className="w-full rounded-lg border border-[#39414D] bg-[#121519] py-2 pl-9 pr-3 text-xs text-[#F5F7FA] placeholder-[#8995A5] focus:border-[#D6DFE8] focus:outline-none"
            />
          </div>
          <select
            value={severity}
            onChange={(e) => {
              setPage(1);
              setSeverity(e.target.value);
            }}
            aria-label="Filter by severity"
            className="rounded-lg border border-[#39414D] bg-[#121519] px-3 py-2 text-xs text-[#D6DFE8]"
          >
            <option value="">All Severities</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
          <select
            value={status}
            onChange={(e) => {
              setPage(1);
              setStatus(e.target.value);
            }}
            aria-label="Filter by status"
            className="rounded-lg border border-[#39414D] bg-[#121519] px-3 py-2 text-xs text-[#D6DFE8]"
          >
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="resolved">Resolved</option>
          </select>
          <select
            value={sortOrder}
            onChange={(e) => setSortOrder(e.target.value as 'asc' | 'desc')}
            aria-label="Sort order"
            className="rounded-lg border border-[#39414D] bg-[#121519] px-3 py-2 text-xs text-[#D6DFE8]"
          >
            <option value="desc">Newest First</option>
            <option value="asc">Oldest First</option>
          </select>
        </div>

        {loading && alerts.length === 0 ? (
          <div className="flex items-center justify-center gap-3 py-14 text-sm text-[#94A3B8]">
            <LoadingSpinner size="md" label="Loading alerts" />
            <span>Loading security alerts…</span>
          </div>
        ) : error ? (
          <div className="p-6 text-sm text-[#FCA5A5]">{error}</div>
        ) : alerts.length === 0 ? (
          <div className="px-6 py-14 text-center">
            <ShieldAlert className="mx-auto mb-3 h-8 w-8 text-[#8995A5]" />
            <p className="font-display text-base font-medium text-[#F5F7FA]">No alerts found</p>
            <p className="mt-1 text-xs text-[#94A3B8]">
              Adjust filters or wait for new advisory security events.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[680px] text-left text-xs">
              <thead className="border-b border-[#39414D]/70 bg-[#1A1E24]/70 text-[10px] uppercase tracking-[0.16em] text-[#8995A5]">
                <tr>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Alert</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#39414D]/50">
                {alerts.map((a) => (
                  <tr key={a.id} className="hover:bg-[#242A31]/50">
                    <td className="px-4 py-3 whitespace-nowrap text-[#94A3B8]">
                      {new Date(a.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-3">
                      <p className="font-semibold text-[#F5F7FA]">{a.title}</p>
                      <p className="mt-0.5 text-[11px] text-[#94A3B8] line-clamp-1">
                        {a.description}
                      </p>
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={cn(
                          'rounded border px-2 py-0.5 text-[10px] font-semibold uppercase',
                          severityBadge(a.severity),
                        )}
                      >
                        {a.severity}
                      </span>
                    </td>
                    <td className="px-4 py-3 uppercase text-[#D6DFE8]">{a.status}</td>
                    <td className="px-4 py-3 text-right">
                      <Button
                        variant="ghost"
                        size="sm"
                        leftIcon={<Eye className="h-3.5 w-3.5" />}
                        onClick={() => setSelected(a)}
                      >
                        Inspect
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {totalPages > 1 && (
          <div className="flex items-center justify-between border-t border-[#39414D]/60 px-5 py-3 text-xs text-[#94A3B8]">
            <span>
              Page {page} of {totalPages}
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

      <Modal
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={selected?.title || 'Alert Detail'}
        description={selected ? `${selected.alert_type} · ${selected.severity.toUpperCase()}` : ''}
      >
        {selected && (
          <div className="space-y-3 text-xs text-[#94A3B8]">
            <p className="leading-relaxed text-[#F5F7FA]">{selected.description}</p>
            <div className="grid grid-cols-2 gap-3 rounded-xl border border-[#39414D]/70 bg-[#121519]/75 p-3">
              <div>
                <p className="text-[10px] uppercase tracking-wide text-[#8995A5]">Status</p>
                <p className="mt-1 font-medium uppercase text-[#D6DFE8]">{selected.status}</p>
              </div>
              <div>
                <p className="text-[10px] uppercase tracking-wide text-[#8995A5]">Created</p>
                <p className="mt-1 text-[#D6DFE8]">
                  {new Date(selected.created_at).toLocaleString()}
                </p>
              </div>
            </div>
            {selected.reason_codes.length > 0 && (
              <div>
                <p className="mb-1.5 text-[10px] uppercase tracking-wide text-[#8995A5]">
                  Reason Codes
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {selected.reason_codes.map((code) => (
                    <span
                      key={code}
                      className="rounded border border-[#39414D] bg-[#1A1E24] px-2 py-0.5 font-mono text-[10px] text-[#D6DFE8]"
                    >
                      {code}
                    </span>
                  ))}
                </div>
              </div>
            )}
            <p className="rounded-lg border border-[#39414D]/60 bg-[#1A1E24]/70 p-2.5 text-[11px] text-[#8995A5]">
              Advisory Notice: Automated ML anomaly scores carry false-positive risk (18.89% on
              legitimate-unusual synthetic behavior) and are never treated as proof of attack.
            </p>
            <div className="pt-1">
              <AiExplainButton targetType="alert" targetId={selected.id} />
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
