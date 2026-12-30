import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Cpu,
  Info,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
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
  AiExplainButton,
  Button,
  Card,
  Input,
  Modal,
  RiskGauge,
  StatusIndicator,
} from '../components';
import {
  extractApiErrorMessage,
  fetchMyAnomalies,
  fetchMyAnomalySummary,
} from '../services/api';
import type { AnomalyAssessmentPublic, AnomalySummaryResponse } from '../types/anomaly';
import type { StatusTone } from '../types/ui';

function formatDt(iso: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
}

function riskTone(level: string): StatusTone {
  const upper = level.toUpperCase();
  if (upper === 'HIGH') return 'critical';
  if (upper === 'MEDIUM') return 'warning';
  if (upper === 'LOW') return 'success';
  return 'neutral';
}

const riskBarColors: Record<string, string> = {
  LOW: '#22C55E',
  MEDIUM: '#F59E0B',
  HIGH: '#EF4444',
};

const tooltipStyle = {
  backgroundColor: '#1A1E24',
  border: '1px solid #39414D',
  borderRadius: '10px',
  color: '#F5F7FA',
  fontSize: '12px',
};

export function AnomalyDetectionPage() {
  const [items, setItems] = useState<AnomalyAssessmentPublic[]>([]);
  const [summary, setSummary] = useState<AnomalySummaryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [summaryLoading, setSummaryLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [total, setTotal] = useState(0);

  const [search, setSearch] = useState('');
  const [riskFilter, setRiskFilter] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [sortBy, setSortBy] = useState<'created_at' | 'final_risk_score'>('created_at');
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');

  const [selected, setSelected] = useState<AnomalyAssessmentPublic | null>(null);

  const loadList = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const res = await fetchMyAnomalies(
          {
            page,
            page_size: 15,
            risk_level: riskFilter || undefined,
            detection_source: sourceFilter || undefined,
            start_date: startDate ? `${startDate}T00:00:00Z` : undefined,
            end_date: endDate ? `${endDate}T23:59:59Z` : undefined,
            search: search || undefined,
            sort_by: sortBy,
            sort_order: sortOrder,
          },
          signal,
        );
        setItems(res.assessments);
        setTotal(res.total);
        setTotalPages(res.total_pages);
      } catch (err) {
        if (signal?.aborted) return;
        setError(extractApiErrorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [page, riskFilter, sourceFilter, startDate, endDate, search, sortBy, sortOrder],
  );

  const loadSummary = useCallback(async (signal?: AbortSignal) => {
    setSummaryLoading(true);
    try {
      setSummary(await fetchMyAnomalySummary(30, signal));
    } catch {
      // Surface through main list error state if needed.
    } finally {
      if (!signal?.aborted) setSummaryLoading(false);
    }
  }, []);

  useEffect(() => {
    const c = new AbortController();
    void loadList(c.signal);
    return () => c.abort();
  }, [loadList]);

  useEffect(() => {
    const c = new AbortController();
    void loadSummary(c.signal);
    return () => c.abort();
  }, [loadSummary]);

  const latest = summary?.latest_assessment ?? null;

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              Phase 4 &middot; Advisory ML Risk Assessments
            </p>
            <h1 className="mt-1 font-display text-2xl font-semibold text-[#F5F7FA]">
              Anomaly Detection
            </h1>
            <p className="mt-1 text-sm text-[#94A3B8]">
              Hybrid Isolation Forest (60%) and rule-based (40%) risk scores for your login
              attempts. Scores are advisory behavioral indices — not proof of unauthorized access.
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            loading={loading || summaryLoading}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => {
              void loadList();
              void loadSummary();
            }}
          >
            Refresh
          </Button>
        </div>
      </Card>

      {/* KPI Strip */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
        {[
          { label: 'Assessed Events (30d)', value: summary?.total_assessed ?? '—', icon: Activity },
          { label: 'Low Risk (0–34)', value: summary?.low_risk_count ?? '—', icon: ShieldCheck },
          { label: 'Medium Risk (35–69)', value: summary?.medium_risk_count ?? '—', icon: Cpu },
          { label: 'High Risk (70–100)', value: summary?.high_risk_count ?? '—', icon: ShieldAlert },
          {
            label: 'Average Risk Score',
            value: summary ? summary.average_risk_score.toFixed(1) : '—',
            icon: Info,
          },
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

      {/* Interactive Gauge + Risk Charts */}
      <div className="grid gap-5 xl:grid-cols-12">
        <Card
          className="xl:col-span-4"
          padding="md"
          header={
            <div>
              <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">
                Latest Risk Assessment
              </h2>
              <p className="text-xs text-[#8995A5]">
                {latest ? `Model: ${latest.model_version}` : 'No assessments recorded yet'}
              </p>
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
            <div className="flex h-52 items-center justify-center text-center text-xs text-[#8995A5]">
              Sign in events will populate your latest hybrid risk score here automatically.
            </div>
          )}
        </Card>

        <Card
          className="xl:col-span-4"
          padding="md"
          header={
            <div>
              <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">
                Risk Score Trend
              </h2>
              <p className="text-xs text-[#8995A5]">Average daily risk index (0–100)</p>
            </div>
          }
        >
          {summary && summary.risk_trend.length > 0 ? (
            <div className="h-60">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={summary.risk_trend} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                  <CartesianGrid stroke="#39414D" strokeDasharray="4 4" opacity={0.45} />
                  <XAxis dataKey="date" stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                  <YAxis domain={[0, 100]} stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Area
                    type="monotone"
                    dataKey="avg_risk_score"
                    name="Avg Risk"
                    stroke="#D6DFE8"
                    fill="#D6DFE8"
                    fillOpacity={0.14}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-60 items-center justify-center rounded-xl border border-dashed border-[#39414D] text-xs text-[#8995A5]">
              No trend data yet.
            </div>
          )}
        </Card>

        <Card
          className="xl:col-span-4"
          padding="md"
          header={
            <div>
              <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">
                Risk Distribution
              </h2>
              <p className="text-xs text-[#8995A5]">LOW / MEDIUM / HIGH breakdown</p>
            </div>
          }
        >
          {summary && summary.total_assessed > 0 ? (
            <div className="h-60">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={summary.risk_distribution} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                  <CartesianGrid stroke="#39414D" strokeDasharray="4 4" opacity={0.45} />
                  <XAxis dataKey="name" stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                  <YAxis allowDecimals={false} stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Bar dataKey="count" name="Events" radius={[6, 6, 0, 0]} maxBarSize={52}>
                    {summary.risk_distribution.map((entry) => (
                      <Cell key={entry.name} fill={riskBarColors[entry.name] || '#D6DFE8'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-60 items-center justify-center rounded-xl border border-dashed border-[#39414D] text-xs text-[#8995A5]">
              No assessed events yet.
            </div>
          )}
        </Card>
      </div>

      {/* History Table */}
      <Card
        padding="none"
        header={
          <h2 className="font-display text-base font-semibold text-[#F5F7FA]">
            Assessment History ({total})
          </h2>
        }
      >
        <div className="grid gap-3 border-b border-[#39414D]/70 bg-[#121519]/45 p-4 sm:grid-cols-2 lg:grid-cols-6">
          <div className="lg:col-span-2">
            <Input
              aria-label="Search assessments"
              placeholder="Search browser, OS, or country…"
              leftIcon={<Search className="h-4 w-4" />}
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
            />
          </div>
          <select
            aria-label="Filter by risk level"
            value={riskFilter}
            onChange={(e) => {
              setRiskFilter(e.target.value);
              setPage(1);
            }}
            className="h-11 rounded-lg border border-[#39414D] bg-[#121519] px-3 text-xs text-[#F5F7FA]"
          >
            <option value="">All Risk Levels</option>
            <option value="LOW">LOW (0–34)</option>
            <option value="MEDIUM">MEDIUM (35–69)</option>
            <option value="HIGH">HIGH (70–100)</option>
          </select>
          <select
            aria-label="Filter by detection source"
            value={sourceFilter}
            onChange={(e) => {
              setSourceFilter(e.target.value);
              setPage(1);
            }}
            className="h-11 rounded-lg border border-[#39414D] bg-[#121519] px-3 text-xs text-[#F5F7FA]"
          >
            <option value="">All Sources</option>
            <option value="ml_hybrid">ML Hybrid</option>
            <option value="rules_fallback">Rules Fallback</option>
          </select>
          <input
            type="date"
            aria-label="Start date"
            value={startDate}
            onChange={(e) => {
              setStartDate(e.target.value);
              setPage(1);
            }}
            className="h-11 rounded-lg border border-[#39414D] bg-[#121519] px-3 text-xs text-[#F5F7FA]"
          />
          <input
            type="date"
            aria-label="End date"
            value={endDate}
            onChange={(e) => {
              setEndDate(e.target.value);
              setPage(1);
            }}
            className="h-11 rounded-lg border border-[#39414D] bg-[#121519] px-3 text-xs text-[#F5F7FA]"
          />
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2 border-b border-[#39414D]/50 px-4 py-2 text-xs text-[#8995A5]">
          <button
            type="button"
            onClick={() => setSortBy((s) => (s === 'created_at' ? 'final_risk_score' : 'created_at'))}
            className="rounded border border-[#39414D] bg-[#1A1E24] px-2.5 py-1 text-xs text-[#D6DFE8]"
          >
            Sort Field: {sortBy === 'created_at' ? 'Timestamp' : 'Risk Score'}
          </button>
          <button
            type="button"
            onClick={() => setSortOrder((o) => (o === 'desc' ? 'asc' : 'desc'))}
            className="rounded border border-[#39414D] bg-[#1A1E24] px-2.5 py-1 text-xs text-[#D6DFE8]"
          >
            Order: {sortOrder === 'desc' ? 'Descending' : 'Ascending'}
          </button>
        </div>

        <div className="overflow-x-auto">
          {error ? (
            <div className="p-6 text-xs text-[#FCA5A5]">{error}</div>
          ) : loading ? (
            <div className="space-y-3 p-6">
              {[1, 2, 3].map((r) => (
                <div key={r} className="h-12 animate-pulse rounded-lg bg-[#121519]/75" />
              ))}
            </div>
          ) : items.length === 0 ? (
            <div className="p-10 text-center text-sm text-[#94A3B8]">
              No anomaly assessments match your filters.
            </div>
          ) : (
            <table className="w-full min-w-[820px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#39414D]/70 bg-[#121519]/50 text-[10px] font-semibold uppercase tracking-[0.14em] text-[#8995A5]">
                  <th className="px-5 py-3">Timestamp</th>
                  <th className="px-3 py-3">Risk Level</th>
                  <th className="px-3 py-3">Final Score</th>
                  <th className="px-3 py-3">ML Index</th>
                  <th className="px-3 py-3">Rules Score</th>
                  <th className="px-3 py-3">Source</th>
                  <th className="px-3 py-3">Client</th>
                  <th className="px-5 py-3 text-right">Signals</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#39414D]/45">
                {items.map((row) => (
                  <tr
                    key={row.id}
                    onClick={() => setSelected(row)}
                    className="cursor-pointer transition-colors hover:bg-[#121519]/45"
                  >
                    <td className="px-5 py-3.5 whitespace-nowrap text-[#D6DFE8]">
                      {formatDt(row.created_at)}
                    </td>
                    <td className="px-3 py-3.5">
                      <StatusIndicator tone={riskTone(row.risk_level)} label={row.risk_level} />
                    </td>
                    <td className="px-3 py-3.5 font-mono font-semibold text-[#F5F7FA]">
                      {row.final_risk_score.toFixed(1)}
                    </td>
                    <td className="px-3 py-3.5 font-mono text-[#D6DFE8]">
                      {row.normalized_ml_score !== null ? row.normalized_ml_score.toFixed(1) : '—'}
                    </td>
                    <td className="px-3 py-3.5 font-mono text-[#94A3B8]">
                      {row.rule_based_score.toFixed(1)}
                    </td>
                    <td className="px-3 py-3.5 font-mono text-[11px] text-[#8995A5]">
                      {row.detection_source}
                    </td>
                    <td className="px-3 py-3.5 text-[#94A3B8]">
                      {row.browser ?? '—'} &middot; {row.device_type ?? '—'}
                    </td>
                    <td className="px-5 py-3.5 text-right text-[#D6DFE8]">
                      {row.reason_codes.length} signal(s)
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-[#39414D]/70 px-5 py-3.5 text-xs text-[#8995A5]">
          <span>
            Page {page} of {totalPages} &middot; {total} assessment(s)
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

      {/* Assessment Detail Modal */}
      <Modal
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title="Anomaly Assessment Details"
        description="Advisory behavioral risk assessment with deterministic rule-based explanations."
        maxWidth="lg"
        footer={
          <Button variant="primary" size="sm" onClick={() => setSelected(null)}>
            Close
          </Button>
        }
      >
        {selected && (
          <div className="space-y-5 text-xs">
            <div className="grid gap-3 sm:grid-cols-4">
              <div className="rounded-lg border border-[#39414D] bg-[#121519]/70 p-3">
                <p className="text-[#8995A5]">Final Score</p>
                <p className="mt-1 font-display text-lg font-semibold text-[#F5F7FA]">
                  {selected.final_risk_score.toFixed(1)}
                </p>
              </div>
              <div className="rounded-lg border border-[#39414D] bg-[#121519]/70 p-3">
                <p className="text-[#8995A5]">ML Index</p>
                <p className="mt-1 font-mono text-sm text-[#D6DFE8]">
                  {selected.normalized_ml_score !== null ? selected.normalized_ml_score.toFixed(1) : 'Fallback'}
                </p>
              </div>
              <div className="rounded-lg border border-[#39414D] bg-[#121519]/70 p-3">
                <p className="text-[#8995A5]">Rule Score</p>
                <p className="mt-1 font-mono text-sm text-[#D6DFE8]">
                  {selected.rule_based_score.toFixed(1)}
                </p>
              </div>
              <div className="rounded-lg border border-[#39414D] bg-[#121519]/70 p-3">
                <p className="text-[#8995A5]">Category</p>
                <div className="mt-1">
                  <StatusIndicator tone={riskTone(selected.risk_level)} label={selected.risk_level} />
                </div>
              </div>
            </div>

            <div className="grid gap-2.5 sm:grid-cols-2">
              <div className="rounded-lg border border-[#39414D]/75 bg-[#121519]/60 p-3">
                <p className="text-[#8995A5]">Detection Source / Model Version</p>
                <p className="mt-1 font-mono text-[#D6DFE8]">
                  {selected.detection_source} &middot; {selected.model_version}
                </p>
              </div>
              <div className="rounded-lg border border-[#39414D]/75 bg-[#121519]/60 p-3">
                <p className="text-[#8995A5]">Login Context</p>
                <p className="mt-1 text-[#D6DFE8]">
                  {selected.browser ?? '—'} / {selected.operating_system ?? '—'} &middot;{' '}
                  {selected.ip_address ?? '—'} ({selected.city ?? 'Unknown'}, {selected.country ?? 'Unknown'})
                </p>
              </div>
            </div>

            <div>
              <p className="mb-2 text-[11px] font-semibold uppercase tracking-[0.16em] text-[#8995A5]">
                Deterministic Detection Explanations
              </p>
              <div className="space-y-2">
                {selected.explanations.map((item) => (
                  <div
                    key={item.reason_code}
                    className="rounded-lg border border-[#39414D]/75 bg-[#121519]/65 p-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-[#D6DFE8]">
                        {item.reason_code}
                      </span>
                      <StatusIndicator
                        tone={
                          item.severity === 'high'
                            ? 'critical'
                            : item.severity === 'medium'
                              ? 'warning'
                              : item.severity === 'low'
                                ? 'neutral'
                                : 'checking'
                        }
                        label={item.severity.toUpperCase()}
                      />
                    </div>
                    <p className="mt-1.5 text-[#F5F7FA]">{item.explanation}</p>
                    <p className="mt-1 text-[10px] text-[#8995A5]">{item.limitation}</p>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-lg border border-[#39414D]/60 bg-[#121519]/45 p-3 text-[11px] text-[#8995A5]">
              Assessment limitations: This score is an advisory security signal generated from an
              unsupervised Isolation Forest model trained on synthetic data and deterministic rules.
              It is not a calibrated attack probability and does not prove unauthorized access.
            </div>
            <div className="pt-1">
              <AiExplainButton targetType="assessment" targetId={selected.id} />
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
