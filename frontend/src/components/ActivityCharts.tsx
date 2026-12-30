import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Card } from './Card';
import type { ActivitySummaryResponse } from '../types/activity';

interface ActivityChartsProps {
  summary: ActivitySummaryResponse | null;
  loading?: boolean;
  showTimePatterns?: boolean;
}

const tooltipStyle = {
  backgroundColor: '#1A1E24',
  border: '1px solid #39414D',
  borderRadius: '10px',
  color: '#F5F7FA',
  fontSize: '12px',
};

const statusColors: Record<string, string> = {
  Successful: '#22C55E',
  Failed: '#EF4444',
  'Rate Limited': '#F59E0B',
};

function ChartEmpty({ message }: { message: string }) {
  return (
    <div className="flex h-56 items-center justify-center rounded-xl border border-dashed border-[#39414D] bg-[#121519]/50 px-4 text-center text-xs text-[#8995A5]">
      {message}
    </div>
  );
}

export function ActivityCharts({
  summary,
  loading = false,
  showTimePatterns = true,
}: ActivityChartsProps) {
  const hasTimeline = Boolean(summary && summary.timeline.length > 0);
  const hasStatus = Boolean(
    summary && summary.status_breakdown.some((item) => item.count > 0),
  );
  const hasDevices = Boolean(summary && summary.device_distribution.length > 0);
  const hasBrowsers = Boolean(summary && summary.browser_distribution.length > 0);
  const hasHours = Boolean(
    summary?.hour_distribution && summary.hour_distribution.some((item) => item.count > 0),
  );
  const hasDow = Boolean(
    summary?.day_of_week_distribution &&
      summary.day_of_week_distribution.some((item) => item.count > 0),
  );

  if (loading && !summary) {
    return (
      <div className="grid gap-5 lg:grid-cols-2">
        {[1, 2, 3, 4].map((idx) => (
          <Card key={idx} padding="md">
            <div className="h-4 w-40 animate-pulse rounded bg-[#39414D]/60" />
            <div className="mt-4 h-56 animate-pulse rounded-xl bg-[#121519]/70" />
          </Card>
        ))}
      </div>
    );
  }

  return (
    <div className="grid gap-5 lg:grid-cols-2">
      {/* 1. Login Activity Over Time */}
      <Card
        padding="md"
        header={
          <div>
            <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">
              Login Activity Over Time
            </h2>
            <p className="text-xs text-[#8995A5]">Daily UTC authentication outcomes</p>
          </div>
        }
      >
        {hasTimeline && summary ? (
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={summary.timeline} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                <defs>
                  <linearGradient id="zsSuccessFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#22C55E" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#22C55E" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="zsFailedFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#EF4444" stopOpacity={0.26} />
                    <stop offset="95%" stopColor="#EF4444" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#39414D" strokeDasharray="4 4" opacity={0.45} />
                <XAxis dataKey="date" stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                <YAxis allowDecimals={false} stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                <Tooltip contentStyle={tooltipStyle} />
                <Legend wrapperStyle={{ fontSize: '11px', color: '#94A3B8' }} />
                <Area type="monotone" dataKey="success" name="Successful" stroke="#22C55E" strokeWidth={2} fill="url(#zsSuccessFill)" />
                <Area type="monotone" dataKey="failed" name="Failed / Limited" stroke="#EF4444" strokeWidth={2} fill="url(#zsFailedFill)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <ChartEmpty message="No login events recorded in this time window yet." />
        )}
      </Card>

      {/* 2. Successful vs Failed */}
      <Card
        padding="md"
        header={
          <div>
            <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">
              Successful vs Failed Logins
            </h2>
            <p className="text-xs text-[#8995A5]">Outcome counts across selected period</p>
          </div>
        }
      >
        {hasStatus && summary ? (
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary.status_breakdown} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                <CartesianGrid stroke="#39414D" strokeDasharray="4 4" opacity={0.45} />
                <XAxis dataKey="name" stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                <YAxis allowDecimals={false} stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ fill: 'rgba(214,223,232,0.06)' }} />
                <Bar dataKey="count" name="Events" radius={[6, 6, 0, 0]} maxBarSize={56}>
                  {summary.status_breakdown.map((entry) => (
                    <Cell key={entry.name} fill={statusColors[entry.name] || '#D6DFE8'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <ChartEmpty message="No authentication outcomes recorded yet." />
        )}
      </Card>

      {/* 3. Device Distribution */}
      <Card
        padding="md"
        header={
          <div>
            <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">
              Device Distribution
            </h2>
            <p className="text-xs text-[#8995A5]">Parsed User-Agent device categories</p>
          </div>
        }
      >
        {hasDevices && summary ? (
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary.device_distribution} layout="vertical" margin={{ top: 8, right: 18, left: 10, bottom: 0 }}>
                <CartesianGrid stroke="#39414D" strokeDasharray="4 4" opacity={0.45} />
                <XAxis type="number" allowDecimals={false} stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                <YAxis type="category" dataKey="name" width={78} stroke="#8995A5" tick={{ fill: '#D6DFE8', fontSize: 11 }} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ fill: 'rgba(214,223,232,0.06)' }} />
                <Bar dataKey="count" name="Logins" fill="#D6DFE8" radius={[0, 6, 6, 0]} maxBarSize={24} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <ChartEmpty message="No device categories captured yet." />
        )}
      </Card>

      {/* 4. Browser Distribution */}
      <Card
        padding="md"
        header={
          <div>
            <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">
              Browser Distribution
            </h2>
            <p className="text-xs text-[#8995A5]">Top client browsers from login telemetry</p>
          </div>
        }
      >
        {hasBrowsers && summary ? (
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary.browser_distribution} layout="vertical" margin={{ top: 8, right: 18, left: 10, bottom: 0 }}>
                <CartesianGrid stroke="#39414D" strokeDasharray="4 4" opacity={0.45} />
                <XAxis type="number" allowDecimals={false} stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                <YAxis type="category" dataKey="name" width={92} stroke="#8995A5" tick={{ fill: '#D6DFE8', fontSize: 11 }} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ fill: 'rgba(214,223,232,0.06)' }} />
                <Bar dataKey="count" name="Logins" fill="#8995A5" radius={[0, 6, 6, 0]} maxBarSize={24} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <ChartEmpty message="No browser telemetry recorded yet." />
        )}
      </Card>

      {/* 5. Login Hour Distribution (UTC) */}
      {showTimePatterns && (
        <Card
          padding="md"
          header={
            <div>
              <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">
                Login Hour Distribution (UTC)
              </h2>
              <p className="text-xs text-[#8995A5]">24-hour authentication frequency profile</p>
            </div>
          }
        >
          {hasHours && summary?.hour_distribution ? (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={summary.hour_distribution} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                  <CartesianGrid stroke="#39414D" strokeDasharray="4 4" opacity={0.4} />
                  <XAxis dataKey="name" stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 10 }} interval={2} />
                  <YAxis allowDecimals={false} stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Bar dataKey="count" name="Attempts" fill="#D6DFE8" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <ChartEmpty message="No hourly pattern data in this window yet." />
          )}
        </Card>
      )}

      {/* 6. Day-of-Week Activity */}
      {showTimePatterns && (
        <Card
          padding="md"
          header={
            <div>
              <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">
                Day-of-Week Activity
              </h2>
              <p className="text-xs text-[#8995A5]">Weekly UTC login cadence</p>
            </div>
          }
        >
          {hasDow && summary?.day_of_week_distribution ? (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={summary.day_of_week_distribution} margin={{ top: 8, right: 12, left: -20, bottom: 0 }}>
                  <CartesianGrid stroke="#39414D" strokeDasharray="4 4" opacity={0.4} />
                  <XAxis dataKey="name" stroke="#8995A5" tick={{ fill: '#D6DFE8', fontSize: 11 }} />
                  <YAxis allowDecimals={false} stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Bar dataKey="count" name="Attempts" fill="#8995A5" radius={[5, 5, 0, 0]} maxBarSize={42} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <ChartEmpty message="No weekly pattern data in this window yet." />
          )}
        </Card>
      )}
    </div>
  );
}
