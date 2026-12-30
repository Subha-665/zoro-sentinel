import { useCallback, useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Cpu,
  Laptop,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Users,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  ActivityCharts,
  Button,
  Card,
  DateRangeBar,
  RiskGauge,
  SecurityEventTimeline,
  StatusIndicator,
  toSummaryParams,
  useToast,
  type DateRangeValue,
} from '../components';
import { useAuth } from '../contexts/AuthContext';
import {
  extractApiErrorMessage,
  fetchAdminActivity,
  fetchAdminActivitySummary,
  fetchAdminAnomalySummary,
  fetchAdminOverview,
  fetchAdminSystemHealth,
  fetchMyActivity,
  fetchMyActivitySummary,
  fetchMyAnomalySummary,
} from '../services/api';
import type { ActivitySummaryResponse, LoginEventPublic } from '../types/activity';
import type { AdminOverviewResponse, SystemHealthResponse } from '../types/admin';
import type { AnomalySummaryResponse } from '../types/anomaly';

const tooltipStyle = {
  backgroundColor: '#1A1E24',
  border: '1px solid #39414D',
  borderRadius: '10px',
  color: '#F5F7FA',
  fontSize: '12px',
};

const riskColors: Record<string, string> = {
  LOW: '#22C55E',
  MEDIUM: '#F59E0B',
  HIGH: '#EF4444',
};

export function DashboardPage() {
  const { user, isAdmin } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();
  const location = useLocation();

  const [scope, setScope] = useState<'platform' | 'personal'>(isAdmin ? 'platform' : 'personal');
  const [dateRange, setDateRange] = useState<DateRangeValue>({
    preset: '30d',
    startDate: '',
    endDate: '',
  });

  const [activitySummary, setActivitySummary] = useState<ActivitySummaryResponse | null>(null);
  const [anomalySummary, setAnomalySummary] = useState<AnomalySummaryResponse | null>(null);
  const [recentEvents, setRecentEvents] = useState<LoginEventPublic[]>([]);
  const [adminOverview, setAdminOverview] = useState<AdminOverviewResponse | null>(null);
  const [systemHealth, setSystemHealth] = useState<SystemHealthResponse | null>(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setScope(isAdmin ? 'platform' : 'personal');
  }, [isAdmin]);

  useEffect(() => {
    if ((location.state as { accessDenied?: boolean } | null)?.accessDenied) {
      showToast({
        variant: 'warning',
        title: 'Administrator Access Required',
        description: 'Your account does not have permission to access admin controls.',
      });
      navigate(location.pathname, { replace: true, state: null });
    }
  }, [location.pathname, location.state, navigate, showToast]);

  const loadDashboard = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      const summaryParams = toSummaryParams(dateRange);
      const isPlatform = isAdmin && scope === 'platform';

      try {
        const [actSum, anomSum, recent] = await Promise.all([
          isPlatform
            ? fetchAdminActivitySummary(summaryParams, signal)
            : fetchMyActivitySummary(summaryParams, signal),
          isPlatform
            ? fetchAdminAnomalySummary(summaryParams, signal)
            : fetchMyAnomalySummary(summaryParams, signal),
          isPlatform
            ? fetchAdminActivity(
                {
                  page: 1,
                  page_size: 6,
                  start_date: summaryParams.start_date,
                  end_date: summaryParams.end_date,
                },
                signal,
              )
            : fetchMyActivity(
                {
                  page: 1,
                  page_size: 6,
                  start_date: summaryParams.start_date,
                  end_date: summaryParams.end_date,
                },
                signal,
              ),
        ]);
        setActivitySummary(actSum);
        setAnomalySummary(anomSum);
        setRecentEvents(recent.events);

        if (isPlatform) {
          const [ov, sh] = await Promise.all([
            fetchAdminOverview(signal),
            fetchAdminSystemHealth(signal),
          ]);
          setAdminOverview(ov);
          setSystemHealth(sh.data);
        } else {
          setAdminOverview(null);
          setSystemHealth(null);
        }
      } catch (err) {
        if (signal?.aborted) return;
        setError(extractApiErrorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [dateRange, isAdmin, scope],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadDashboard(controller.signal);
    return () => controller.abort();
  }, [loadDashboard]);

  const isPlatformScope = isAdmin && scope === 'platform';
  const latest = anomalySummary?.latest_assessment ?? null;

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 xl:flex-row xl:items-center">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <StatusIndicator
                tone={isPlatformScope ? 'warning' : 'neutral'}
                label={isPlatformScope ? 'Platform Scope (Admin)' : 'Personal Scope'}
              />
              {systemHealth && (
                <StatusIndicator
                  tone={systemHealth.ml_model.available ? 'success' : 'warning'}
                  label={
                    systemHealth.ml_model.available
                      ? 'ML Hybrid Ready'
                      : 'Rules Fallback'
                  }
                />
              )}
            </div>
            <h1 className="mt-2 font-display text-2xl font-semibold text-[#F5F7FA]">
              Security Overview
            </h1>
            <p className="mt-1 text-sm text-[#94A3B8]">
              Welcome back, <span className="text-[#D6DFE8]">{user?.full_name}</span>. All metrics
              below reflect live recorded telemetry within the selected date window.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {isAdmin && (
              <div className="inline-flex rounded-xl border border-[#39414D] bg-[#121519]/90 p-1 text-xs">
                <button
                  type="button"
                  onClick={() => setScope('platform')}
                  className={`rounded-lg px-2.5 py-1 font-medium transition-colors ${
                    scope === 'platform'
                      ? 'border border-[#39414D] bg-[#242A31] text-[#F5F7FA]'
                      : 'text-[#8995A5] hover:text-[#D6DFE8]'
                  }`}
                >
                  Platform
                </button>
                <button
                  type="button"
                  onClick={() => setScope('personal')}
                  className={`rounded-lg px-2.5 py-1 font-medium transition-colors ${
                    scope === 'personal'
                      ? 'border border-[#39414D] bg-[#242A31] text-[#F5F7FA]'
                      : 'text-[#8995A5] hover:text-[#D6DFE8]'
                  }`}
                >
                  Personal
                </button>
              </div>
            )}

            <DateRangeBar value={dateRange} onChange={setDateRange} />

            <Button
              variant="secondary"
              size="sm"
              loading={loading}
              leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
              onClick={() => void loadDashboard()}
            >
              Refresh
            </Button>
          </div>
        </div>
      </Card>

      {error && (
        <Card padding="md" className="border-[#EF4444]/40 bg-[#EF4444]/10">
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-[#FCA5A5]">
            <span>{error}</span>
            <Button variant="danger" size="sm" onClick={() => void loadDashboard()}>
              Retry
            </Button>
          </div>
        </Card>
      )}

      {/* Primary KPI Grid */}
      <section aria-label="Security KPIs" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {[
          {
            label: 'Total Login Attempts',
            value: loading && !activitySummary ? '…' : (activitySummary?.total_attempts ?? 0),
            sub: `${activitySummary?.successful_logins ?? 0} succeeded · ${activitySummary?.failed_logins ?? 0} failed`,
            icon: Activity,
          },
          {
            label: 'Assessed Events',
            value: loading && !anomalySummary ? '…' : (anomalySummary?.total_assessed ?? 0),
            sub: `Avg risk score: ${(anomalySummary?.average_risk_score ?? 0).toFixed(1)}`,
            icon: Cpu,
          },
          {
            label: 'Suspicious / High-Risk',
            value: loading && !anomalySummary ? '…' : (anomalySummary?.anomaly_count ?? 0),
            sub: `${anomalySummary?.high_risk_count ?? 0} high · ${anomalySummary?.medium_risk_count ?? 0} medium`,
            icon: ShieldAlert,
          },
          {
            label: 'Recognized Devices',
            value: loading && !activitySummary ? '…' : (activitySummary?.known_devices_count ?? 0),
            sub: activitySummary?.last_successful_login
              ? `Last OK: ${new Date(activitySummary.last_successful_login).toLocaleDateString()}`
              : 'No successful login yet',
            icon: Laptop,
          },
        ].map((kpi) => {
          const Icon = kpi.icon;
          return (
            <Card key={kpi.label} interactive padding="md">
              <div className="flex items-start justify-between">
                <span className="text-xs font-medium text-[#94A3B8]">{kpi.label}</span>
                <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#39414D] bg-[#121519]/80 text-[#D6DFE8]">
                  <Icon className="h-4 w-4" />
                </span>
              </div>
              <p className="mt-3 font-display text-3xl font-semibold text-[#F5F7FA]">{kpi.value}</p>
              <p className="mt-2 text-xs text-[#8995A5]">{kpi.sub}</p>
            </Card>
          );
        })}
      </section>

      {/* Admin Platform Strip */}
      {isPlatformScope && adminOverview && systemHealth && (
        <section aria-label="Platform administration summary" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Card padding="sm">
            <div className="flex items-center justify-between text-xs text-[#94A3B8]">
              <span>Registered Users</span>
              <Users className="h-4 w-4 text-[#8995A5]" />
            </div>
            <p className="mt-1.5 font-display text-xl font-semibold text-[#F5F7FA]">
              {adminOverview.total_users}
            </p>
            <p className="text-[11px] text-[#8995A5]">
              {adminOverview.active_users} active · {adminOverview.inactive_users} inactive
            </p>
          </Card>
          <Card padding="sm">
            <div className="flex items-center justify-between text-xs text-[#94A3B8]">
              <span>Database Status</span>
              <ShieldCheck className="h-4 w-4 text-[#22C55E]" />
            </div>
            <p className="mt-1.5 text-sm font-semibold text-[#F5F7FA] capitalize">
              {systemHealth.database.backend} &middot;{' '}
              {systemHealth.database.connected ? 'Connected' : 'Error'}
            </p>
          </Card>
          <Card padding="sm">
            <div className="flex items-center justify-between text-xs text-[#94A3B8]">
              <span>ML Engine Mode</span>
              <Cpu className="h-4 w-4 text-[#D6DFE8]" />
            </div>
            <p className="mt-1.5 font-mono text-xs font-medium text-[#D6DFE8]">
              {systemHealth.ml_model.detection_mode}
            </p>
            <p className="truncate text-[10px] text-[#8995A5]">
              {systemHealth.ml_model.model_version ?? 'Fallback active'}
            </p>
          </Card>
          <Card padding="sm">
            <div className="flex items-center justify-between text-xs text-[#94A3B8]">
              <span>Real-Time Alerts</span>
              <AlertTriangle className="h-4 w-4 text-[#8995A5]" />
            </div>
            <p className="mt-1.5 text-xs font-medium text-[#94A3B8]">
              Unavailable until Phase 6
            </p>
          </Card>
        </section>
      )}

      {/* Risk Gauge + Anomaly Trend + Risk Distribution */}
      <div className="grid gap-5 xl:grid-cols-12">
        <Card
          className="xl:col-span-4"
          padding="md"
          header={
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">
                Latest Risk Assessment
              </h2>
              <button
                type="button"
                onClick={() => navigate('/anomalies')}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-[#D6DFE8] hover:text-[#F5F7FA]"
              >
                <span>Details</span>
                <ArrowRight className="h-3 w-3" />
              </button>
            </div>
          }
        >
          {latest ? (
            <RiskGauge
              score={latest.final_risk_score}
              mlScore={latest.normalized_ml_score}
              ruleScore={latest.rule_based_score}
              modelVersion={latest.model_version}
              detectionSource={latest.detection_source}
              assessedAt={latest.created_at}
              explanation={latest.explanations[0]?.explanation}
              showAdvisoryNote
            />
          ) : (
            <div className="flex h-64 items-center justify-center rounded-xl border border-dashed border-[#39414D] text-center text-xs text-[#8995A5]">
              No anomaly assessments recorded in this period.
            </div>
          )}
        </Card>

        <Card
          className="xl:col-span-4"
          padding="md"
          header={
            <div>
              <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">
                Anomaly Score Trend
              </h2>
              <p className="text-xs text-[#8995A5]">Average daily hybrid risk index</p>
            </div>
          }
        >
          {anomalySummary && anomalySummary.risk_trend.length > 0 ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={anomalySummary.risk_trend} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                  <CartesianGrid stroke="#39414D" strokeDasharray="4 4" opacity={0.45} />
                  <XAxis dataKey="date" stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                  <YAxis domain={[0, 100]} stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Area type="monotone" dataKey="avg_risk_score" name="Avg Risk" stroke="#D6DFE8" fill="#D6DFE8" fillOpacity={0.14} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-64 items-center justify-center rounded-xl border border-dashed border-[#39414D] text-xs text-[#8995A5]">
              No trend points in selected window.
            </div>
          )}
        </Card>

        <Card
          className="xl:col-span-4"
          padding="md"
          header={
            <div>
              <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">
                Risk-Level Distribution
              </h2>
              <p className="text-xs text-[#8995A5]">LOW (0–34) / MEDIUM (35–69) / HIGH (70–100)</p>
            </div>
          }
        >
          {anomalySummary && anomalySummary.total_assessed > 0 ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={anomalySummary.risk_distribution} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                  <CartesianGrid stroke="#39414D" strokeDasharray="4 4" opacity={0.45} />
                  <XAxis dataKey="name" stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                  <YAxis allowDecimals={false} stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Bar dataKey="count" name="Assessments" radius={[6, 6, 0, 0]} maxBarSize={52}>
                    {anomalySummary.risk_distribution.map((entry) => (
                      <Cell key={entry.name} fill={riskColors[entry.name] || '#D6DFE8'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-64 items-center justify-center rounded-xl border border-dashed border-[#39414D] text-xs text-[#8995A5]">
              No risk distribution data yet.
            </div>
          )}
        </Card>
      </div>

      {/* Security Event Timeline */}
      <Card
        padding="md"
        header={
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-base font-semibold text-[#F5F7FA]">
                Recent Security Event Timeline
              </h2>
              <p className="text-xs text-[#8995A5]">
                Latest recorded authentications, device signals, and session changes
              </p>
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={() => navigate(isPlatformScope ? '/admin/activity' : '/activity')}
            >
              View All Events
            </Button>
          </div>
        }
      >
        <SecurityEventTimeline
          events={recentEvents}
          onSelectEvent={() => navigate(isPlatformScope ? '/admin/activity' : '/activity')}
        />
      </Card>

      {/* Complete 6-Chart Activity Analytics */}
      <ActivityCharts summary={activitySummary} loading={loading} showTimePatterns />
    </div>
  );
}
