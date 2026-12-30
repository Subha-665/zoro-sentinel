import { useCallback, useEffect, useState } from 'react';
import { Cpu, Database, RefreshCw, ShieldAlert } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Button, Card, LoadingSpinner, StatusIndicator } from '../components';
import {
  extractApiErrorMessage,
  fetchAdminMlMetrics,
  fetchAdminMlStatus,
} from '../services/api';
import type { MetricBlock, MlMetricsResponse, MlStatusResponse } from '../types/anomaly';

function MetricTableRow({ label, iso, rule, hybrid }: { label: string; iso?: string | number; rule?: string | number; hybrid?: string | number }) {
  return (
    <tr className="border-b border-[#39414D]/45 text-xs">
      <td className="px-4 py-2.5 text-[#94A3B8]">{label}</td>
      <td className="px-4 py-2.5 text-right font-mono text-[#F5F7FA]">{iso ?? '—'}</td>
      <td className="px-4 py-2.5 text-right font-mono text-[#D6DFE8]">{rule ?? '—'}</td>
      <td className="px-4 py-2.5 text-right font-mono text-[#D6DFE8]">{hybrid ?? '—'}</td>
    </tr>
  );
}

function fmt(val: number | null | undefined): string {
  return typeof val === 'number' ? val.toFixed(4) : '—';
}

export function AdminMlPage() {
  const [status, setStatus] = useState<MlStatusResponse | null>(null);
  const [metrics, setMetrics] = useState<MlMetricsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const [s, m] = await Promise.all([
        fetchAdminMlStatus(signal),
        fetchAdminMlMetrics(signal),
      ]);
      setStatus(s);
      setMetrics(m);
    } catch (err) {
      if (signal?.aborted) return;
      setError(extractApiErrorMessage(err));
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const c = new AbortController();
    void load(c.signal);
    return () => c.abort();
  }, [load]);

  const iso: MetricBlock | undefined = metrics?.evaluation?.isolation_forest;
  const rule: MetricBlock | undefined = metrics?.evaluation?.rule_based_baseline;
  const hyb: MetricBlock | undefined = metrics?.evaluation?.hybrid_risk_engine;
  const slices = metrics?.evaluation?.special_slices;
  const comparisonData =
    iso && rule && hyb
      ? [
          { metric: 'Accuracy', IsolationForest: iso.accuracy, RuleBaseline: rule.accuracy, Hybrid: hyb.accuracy },
          { metric: 'Precision', IsolationForest: iso.precision, RuleBaseline: rule.precision, Hybrid: hyb.precision },
          { metric: 'Recall', IsolationForest: iso.recall, RuleBaseline: rule.recall, Hybrid: hyb.recall },
          { metric: 'F1 Score', IsolationForest: iso.f1_score, RuleBaseline: rule.f1_score, Hybrid: hyb.f1_score },
          { metric: 'FPR', IsolationForest: iso.false_positive_rate, RuleBaseline: rule.false_positive_rate, Hybrid: hyb.false_positive_rate },
        ]
      : [];

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              Administrator ML Observability
            </p>
            <h1 className="mt-1 font-display text-2xl font-semibold text-[#F5F7FA]">
              Isolation Forest Model Monitor
            </h1>
            <p className="mt-1 text-sm text-[#94A3B8]">
              Inspect active model metadata, dataset provenance, actual held-out synthetic
              evaluation metrics, and detection-source distribution.
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            loading={loading}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => void load()}
          >
            Refresh
          </Button>
        </div>
      </Card>

      {error && (
        <div className="rounded-xl border border-[#EF4444]/40 bg-[#EF4444]/10 p-4 text-xs text-[#FCA5A5]">
          {error}
        </div>
      )}

      {loading && !status ? (
        <div className="flex items-center gap-3 p-6 text-sm text-[#94A3B8]">
          <LoadingSpinner size="sm" label="Loading ML status" />
          <span>Inspecting trusted model artifact…</span>
        </div>
      ) : status && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Card padding="md">
              <div className="flex items-center justify-between">
                <span className="text-xs text-[#94A3B8]">Model Availability</span>
                <Cpu className="h-4 w-4 text-[#8995A5]" />
              </div>
              <div className="mt-3">
                <StatusIndicator
                  tone={status.available ? 'success' : 'warning'}
                  label={status.available ? 'Active (ML Hybrid)' : 'Rules Fallback'}
                  pulse={status.available}
                />
              </div>
              <p className="mt-2 font-mono text-[11px] text-[#8995A5]">
                {status.model_version ?? status.load_error ?? 'No local artifact'}
              </p>
            </Card>

            <Card padding="md">
              <div className="flex items-center justify-between">
                <span className="text-xs text-[#94A3B8]">Algorithm &amp; Schema</span>
                <Database className="h-4 w-4 text-[#8995A5]" />
              </div>
              <p className="mt-2 font-display text-lg font-semibold text-[#F5F7FA]">
                {status.algorithm ?? 'Unavailable'}
              </p>
              <p className="mt-1 text-xs text-[#8995A5]">
                Feature Schema: {status.feature_schema_version}
              </p>
            </Card>

            <Card padding="md">
              <span className="text-xs text-[#94A3B8]">Training Dataset Size</span>
              <p className="mt-2 font-display text-2xl font-semibold text-[#F5F7FA]">
                {status.training_samples?.toLocaleString() ?? '—'}
              </p>
              <p className="mt-1 text-xs text-[#8995A5]">
                Provenance: {status.dataset_provenance ?? '—'}
              </p>
            </Card>

            <Card padding="md">
              <span className="text-xs text-[#94A3B8]">Trained Timestamp</span>
              <p className="mt-2 text-xs font-medium text-[#F5F7FA]">
                {status.trained_at ? new Date(status.trained_at).toLocaleString() : '—'}
              </p>
              <p className="mt-1 text-xs text-[#8995A5]">
                Validation: {status.validation_samples ?? '—'} &middot; Test: {status.test_samples ?? '—'}
              </p>
            </Card>
          </div>

          {/* Synthetic Label Warning & Known 18.89% FPR Limitation */}
          <div className="flex items-start gap-3 rounded-xl border border-[#F59E0B]/35 bg-[#F59E0B]/10 p-4 text-xs text-[#FCD34D]">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
            <div className="space-y-1">
              <p>
                <strong>Synthetic Evaluation Notice:</strong> All metrics below were measured on a
                held-out <em>synthetic</em> dataset (`{metrics?.dataset_provenance ?? 'synthetic_generated'}`).
                This model is <strong>not</strong> certified production-ready and does not guarantee
                detection of real-world attacks.
              </p>
              <p>
                <strong>Key Limitation — Legitimate Unusual False Positives:</strong> On the
                legitimate-unusual stress-test slice (travel, new device, off-peak hours), the
                hybrid risk engine currently reports an <strong>{slices ? `${(slices.legitimate_unusual.hybrid_fpr * 100).toFixed(2)}%` : '18.89%'}</strong>{' '}
                false positive rate (mostly landing in advisory MEDIUM review).
              </p>
            </div>
          </div>

          {/* Model Comparison Chart */}
          {comparisonData.length > 0 && (
            <Card
              padding="md"
              header={
                <div>
                  <h2 className="font-display text-base font-semibold text-[#F5F7FA]">
                    Model Comparison Chart (Synthetic Test Set)
                  </h2>
                  <p className="text-xs text-[#8995A5]">
                    Isolation Forest vs Rule-Based Baseline vs Hybrid (60% ML / 40% Rules)
                  </p>
                </div>
              }
            >
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={comparisonData} margin={{ top: 8, right: 16, left: -12, bottom: 0 }}>
                    <CartesianGrid stroke="#39414D" strokeDasharray="4 4" opacity={0.45} />
                    <XAxis dataKey="metric" stroke="#8995A5" tick={{ fill: '#D6DFE8', fontSize: 11 }} />
                    <YAxis domain={[0, 1]} stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#1A1E24',
                        border: '1px solid #39414D',
                        borderRadius: '10px',
                        color: '#F5F7FA',
                        fontSize: '12px',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '11px', color: '#94A3B8' }} />
                    <Bar dataKey="IsolationForest" name="Isolation Forest" fill="#D6DFE8" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="RuleBaseline" name="Rule Baseline" fill="#8995A5" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Hybrid" name="Hybrid (60/40)" fill="#22C55E" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>
          )}

          {/* Evaluation Table & Confusion Matrix */}
          <div className="grid gap-6 xl:grid-cols-12">
            <Card
              className="xl:col-span-7"
              padding="none"
              header={
                <h2 className="font-display text-base font-semibold text-[#F5F7FA]">
                  Held-Out Synthetic Evaluation Metrics
                </h2>
              }
            >
              <div className="overflow-x-auto">
                <table className="w-full min-w-[520px] border-collapse text-left">
                  <thead>
                    <tr className="border-b border-[#39414D]/70 bg-[#121519]/50 text-[10px] font-semibold uppercase tracking-[0.14em] text-[#8995A5]">
                      <th className="px-4 py-3">Metric</th>
                      <th className="px-4 py-3 text-right">Isolation Forest</th>
                      <th className="px-4 py-3 text-right">Rule Baseline</th>
                      <th className="px-4 py-3 text-right">Hybrid (60/40)</th>
                    </tr>
                  </thead>
                  <tbody>
                    <MetricTableRow label="Accuracy" iso={fmt(iso?.accuracy)} rule={fmt(rule?.accuracy)} hybrid={fmt(hyb?.accuracy)} />
                    <MetricTableRow label="Precision" iso={fmt(iso?.precision)} rule={fmt(rule?.precision)} hybrid={fmt(hyb?.precision)} />
                    <MetricTableRow label="Recall" iso={fmt(iso?.recall)} rule={fmt(rule?.recall)} hybrid={fmt(hyb?.recall)} />
                    <MetricTableRow label="F1 Score" iso={fmt(iso?.f1_score)} rule={fmt(rule?.f1_score)} hybrid={fmt(hyb?.f1_score)} />
                    <MetricTableRow label="False Positive Rate" iso={fmt(iso?.false_positive_rate)} rule={fmt(rule?.false_positive_rate)} hybrid={fmt(hyb?.false_positive_rate)} />
                    <MetricTableRow label="False Negative Rate" iso={fmt(iso?.false_negative_rate)} rule={fmt(rule?.false_negative_rate)} hybrid={fmt(hyb?.false_negative_rate)} />
                    <MetricTableRow label="ROC-AUC" iso={fmt(iso?.roc_auc)} rule={fmt(rule?.roc_auc)} hybrid={fmt(hyb?.roc_auc)} />
                    <MetricTableRow label="PR-AUC" iso={fmt(iso?.pr_auc)} rule={fmt(rule?.pr_auc)} hybrid={fmt(hyb?.pr_auc)} />
                  </tbody>
                </table>
              </div>
              {slices && (
                <div className="border-t border-[#39414D]/70 p-4 text-xs text-[#94A3B8]">
                  <p className="font-semibold text-[#D6DFE8]">False-Positive Stress-Test Slices</p>
                  <p className="mt-1">
                    Legitimate Unusual ({slices.legitimate_unusual.sample_count}): IsoForest FPR{' '}
                    <span className="font-mono text-[#F5F7FA]">{slices.legitimate_unusual.isolation_forest_fpr}</span>, Hybrid FPR{' '}
                    <span className="font-mono text-[#F5F7FA]">{slices.legitimate_unusual.hybrid_fpr}</span>
                    {' '}&middot; Cold Start ({slices.cold_start.sample_count}): IsoForest FPR{' '}
                    <span className="font-mono text-[#F5F7FA]">{slices.cold_start.isolation_forest_fpr}</span>, Hybrid FPR{' '}
                    <span className="font-mono text-[#F5F7FA]">{slices.cold_start.hybrid_fpr}</span>
                  </p>
                </div>
              )}
            </Card>

            <Card
              className="xl:col-span-5"
              padding="md"
              header={
                <h2 className="font-display text-base font-semibold text-[#F5F7FA]">
                  Isolation Forest Confusion Matrix
                </h2>
              }
            >
              {iso ? (
                <div className="grid grid-cols-2 gap-3 text-center text-xs">
                  <div className="rounded-xl border border-[#22C55E]/35 bg-[#22C55E]/10 p-5">
                    <p className="text-[10px] uppercase tracking-[0.14em] text-[#86EFAC]">True Negative</p>
                    <p className="mt-2 font-display text-3xl font-bold text-[#F5F7FA]">
                      {iso.confusion_matrix.tn}
                    </p>
                  </div>
                  <div className="rounded-xl border border-[#F59E0B]/35 bg-[#F59E0B]/10 p-5">
                    <p className="text-[10px] uppercase tracking-[0.14em] text-[#FCD34D]">False Positive</p>
                    <p className="mt-2 font-display text-3xl font-bold text-[#F5F7FA]">
                      {iso.confusion_matrix.fp}
                    </p>
                  </div>
                  <div className="rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/10 p-5">
                    <p className="text-[10px] uppercase tracking-[0.14em] text-[#FCA5A5]">False Negative</p>
                    <p className="mt-2 font-display text-3xl font-bold text-[#F5F7FA]">
                      {iso.confusion_matrix.fn}
                    </p>
                  </div>
                  <div className="rounded-xl border border-[#22C55E]/35 bg-[#22C55E]/10 p-5">
                    <p className="text-[10px] uppercase tracking-[0.14em] text-[#86EFAC]">True Positive</p>
                    <p className="mt-2 font-display text-3xl font-bold text-[#F5F7FA]">
                      {iso.confusion_matrix.tp}
                    </p>
                  </div>
                </div>
              ) : (
                <p className="py-10 text-center text-xs text-[#8995A5]">
                  No held-out confusion matrix available yet.
                </p>
              )}
            </Card>
          </div>

          {/* Detection Source Distribution */}
          <Card
            padding="md"
            header={
              <h2 className="font-display text-base font-semibold text-[#F5F7FA]">
                Runtime Detection-Source Distribution
              </h2>
            }
          >
            {status.detection_source_distribution.length > 0 ? (
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={status.detection_source_distribution} margin={{ top: 8, right: 16, left: -18, bottom: 0 }}>
                    <CartesianGrid stroke="#39414D" strokeDasharray="4 4" opacity={0.45} />
                    <XAxis dataKey="name" stroke="#8995A5" tick={{ fill: '#D6DFE8', fontSize: 11 }} />
                    <YAxis allowDecimals={false} stroke="#8995A5" tick={{ fill: '#8995A5', fontSize: 11 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#1A1E24',
                        border: '1px solid #39414D',
                        borderRadius: '10px',
                        color: '#F5F7FA',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="count" name="Assessments" fill="#D6DFE8" radius={[6, 6, 0, 0]} maxBarSize={64} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <p className="py-6 text-xs text-[#8995A5]">
                No runtime anomaly assessments recorded yet.
              </p>
            )}
            <p className="mt-4 text-xs leading-relaxed text-[#8995A5]">{status.limitations}</p>
          </Card>
        </>
      )}
    </div>
  );
}
