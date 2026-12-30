import { useCallback, useEffect, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { BarChart3, Download, RefreshCw } from 'lucide-react';
import { Button, Card, LoadingSpinner } from '../components';
import { extractApiErrorMessage, fetchAdminAnalytics } from '../services/api';
import type { AdvancedAnalyticsResponse } from '../types/phase7';

export function AdminAnalyticsPage() {
  const [days, setDays] = useState(30);
  const [data, setData] = useState<AdvancedAnalyticsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const res = await fetchAdminAnalytics(days, signal);
        setData(res);
      } catch (err) {
        if (!signal?.aborted) setError(extractApiErrorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [days],
  );

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const escapeCsvCell = (value: string | number): string => {
    const raw = String(value);
    // Neutralize spreadsheet formula injection (=, +, -, @, tab, CR).
    const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
    return `"${safe.replace(/"/g, '""')}"`;
  };

  const exportCsv = () => {
    if (!data) return;
    const header = 'date,success,failed,low,medium,high';
    const rows = data.daily_trends.map((d) =>
      [d.date, d.success, d.failed, d.low, d.medium, d.high].map(escapeCsvCell).join(','),
    );
    const blob = new Blob([[header, ...rows].join('\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zoro-sentinel-analytics-${days}d.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              Operational Platform Aggregates &middot; Admin Only
            </p>
            <h1 className="mt-1 flex items-center gap-2 font-display text-2xl font-semibold text-[#F5F7FA]">
              <BarChart3 className="h-6 w-6 text-[#D6DFE8]" />
              Advanced Security Analytics
            </h1>
            <p className="mt-1 text-xs text-[#94A3B8]">
              Verified operational counts from database records. Production detection accuracy is
              intentionally excluded without ground-truth attack labels.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <select
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
              aria-label="Analytics range"
              className="rounded-lg border border-[#39414D] bg-[#121519] px-3 py-2 text-xs text-[#D6DFE8]"
            >
              <option value={7}>Last 7 Days</option>
              <option value={30}>Last 30 Days</option>
              <option value={90}>Last 90 Days</option>
            </select>
            <Button variant="secondary" size="sm" leftIcon={<Download className="h-3.5 w-3.5" />} onClick={exportCsv} disabled={!data}>
              Export CSV
            </Button>
            <Button variant="secondary" size="sm" loading={loading} leftIcon={<RefreshCw className="h-3.5 w-3.5" />} onClick={() => void load()}>
              Refresh
            </Button>
          </div>
        </div>
      </Card>

      {loading && !data ? (
        <div className="flex justify-center py-14"><LoadingSpinner size="lg" label="Loading analytics" /></div>
      ) : error ? (
        <Card padding="md"><p className="text-sm text-[#FCA5A5]">{error}</p></Card>
      ) : data ? (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {[
              { label: 'Auth Success Rate', value: data.auth_success_rate_pct !== null ? `${data.auth_success_rate_pct}%` : 'N/A' },
              { label: 'New Device Frequency', value: data.new_device_rate_pct !== null ? `${data.new_device_rate_pct}%` : 'N/A' },
              { label: 'MFA Enrollment Coverage', value: data.mfa_enrollment_rate_pct !== null ? `${data.mfa_enrollment_rate_pct}%` : 'N/A' },
              { label: 'ML Model Status', value: data.ml_available ? 'Active' : 'Fallback' },
            ].map((k) => (
              <Card key={k.label} padding="md">
                <p className="text-[11px] uppercase tracking-[0.16em] text-[#8995A5]">{k.label}</p>
                <p className="mt-2 font-display text-3xl font-bold text-[#F5F7FA]">{k.value}</p>
              </Card>
            ))}
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            <Card padding="md" header={<h2 className="font-display text-sm font-semibold text-[#F5F7FA]">Daily Login &amp; Failure Trends</h2>}>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data.daily_trends}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#39414D" opacity={0.4} />
                    <XAxis dataKey="date" stroke="#94A3B8" fontSize={10} />
                    <YAxis allowDecimals={false} stroke="#94A3B8" fontSize={10} />
                    <Tooltip contentStyle={{ backgroundColor: '#1A1E24', borderColor: '#39414D', borderRadius: 10, fontSize: 12 }} />
                    <Area type="monotone" dataKey="success" stroke="#22C55E" fill="#22C55E" fillOpacity={0.18} />
                    <Area type="monotone" dataKey="failed" stroke="#EF4444" fill="#EF4444" fillOpacity={0.18} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card padding="md" header={<h2 className="font-display text-sm font-semibold text-[#F5F7FA]">Alert Severity Distribution</h2>}>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.alert_severity_distribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#39414D" opacity={0.4} />
                    <XAxis dataKey="name" stroke="#94A3B8" fontSize={11} />
                    <YAxis allowDecimals={false} stroke="#94A3B8" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: '#1A1E24', borderColor: '#39414D', borderRadius: 10, fontSize: 12 }} />
                    <Bar dataKey="count" fill="#D6DFE8" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card padding="md" header={<h2 className="font-display text-sm font-semibold text-[#F5F7FA]">Detection Source Breakdown</h2>}>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.detection_source_distribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#39414D" opacity={0.4} />
                    <XAxis dataKey="name" stroke="#94A3B8" fontSize={11} />
                    <YAxis allowDecimals={false} stroke="#94A3B8" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: '#1A1E24', borderColor: '#39414D', borderRadius: 10, fontSize: 12 }} />
                    <Bar dataKey="count" fill="#8995A5" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card padding="md" header={<h2 className="font-display text-sm font-semibold text-[#F5F7FA]">Incident Resolution Stats</h2>}>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.incident_resolution_stats}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#39414D" opacity={0.4} />
                    <XAxis dataKey="name" stroke="#94A3B8" fontSize={11} />
                    <YAxis allowDecimals={false} stroke="#94A3B8" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: '#1A1E24', borderColor: '#39414D', borderRadius: 10, fontSize: 12 }} />
                    <Bar dataKey="count" fill="#F59E0B" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>
          </div>

          <p className="text-[11px] text-[#8995A5]">{data.disclaimer}</p>
        </>
      ) : null}
    </div>
  );
}
