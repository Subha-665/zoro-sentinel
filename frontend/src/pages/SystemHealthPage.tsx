import { useCallback, useEffect, useState } from 'react';
import { Activity, Cpu, Database, Gauge, RefreshCw, Server } from 'lucide-react';
import { Button, Card, LoadingSpinner, StatusIndicator } from '../components';
import { extractApiErrorMessage, fetchAdminSystemHealth } from '../services/api';
import type { SystemHealthResponse } from '../types/admin';

export function SystemHealthPage() {
  const [health, setHealth] = useState<SystemHealthResponse | null>(null);
  const [latencyMs, setLatencyMs] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const result = await fetchAdminSystemHealth(signal);
      setHealth(result.data);
      setLatencyMs(result.latencyMs);
    } catch (err) {
      if (signal?.aborted) return;
      setHealth(null);
      setLatencyMs(null);
      setError(extractApiErrorMessage(err));
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              Administrator Diagnostics
            </p>
            <h1 className="mt-1 font-display text-2xl font-semibold text-[#F5F7FA]">
              System Health
            </h1>
            <p className="mt-1 text-sm text-[#94A3B8]">
              Verifiable backend, database, ML artifact, and telemetry counts. Host CPU, RAM, and
              uptime are intentionally not fabricated.
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            loading={loading}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => void load()}
          >
            Run Health Check
          </Button>
        </div>
      </Card>

      {error && (
        <Card padding="md" className="border-[#EF4444]/40 bg-[#EF4444]/10">
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-[#FCA5A5]">
            <span>Health check failed: {error}</span>
            <Button variant="danger" size="sm" onClick={() => void load()}>
              Retry Check
            </Button>
          </div>
        </Card>
      )}

      {loading && !health ? (
        <div className="flex items-center gap-3 p-6 text-sm text-[#94A3B8]">
          <LoadingSpinner size="sm" label="Running diagnostics" />
          <span>Checking live services…</span>
        </div>
      ) : (
        health && (
          <>
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <Card padding="md">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-[#94A3B8]">Backend API</span>
                  <Server className="h-4 w-4 text-[#8995A5]" />
                </div>
                <div className="mt-3">
                  <StatusIndicator
                    tone={health.api_status === 'operational' ? 'success' : 'warning'}
                    label={health.api_status}
                    pulse={health.api_status === 'operational'}
                  />
                </div>
                <p className="mt-2 text-xs text-[#8995A5]">
                  Version {health.app_version} ({health.environment})
                </p>
              </Card>

              <Card padding="md">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-[#94A3B8]">Database Connectivity</span>
                  <Database className="h-4 w-4 text-[#8995A5]" />
                </div>
                <div className="mt-3">
                  <StatusIndicator
                    tone={health.database.connected ? 'success' : 'critical'}
                    label={health.database.connected ? 'Connected' : 'Disconnected'}
                  />
                </div>
                <p className="mt-2 text-xs capitalize text-[#8995A5]">
                  Dialect: {health.database.backend}
                  {health.database.error ? ` (${health.database.error})` : ''}
                </p>
              </Card>

              <Card padding="md">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-[#94A3B8]">ML Anomaly Engine</span>
                  <Cpu className="h-4 w-4 text-[#8995A5]" />
                </div>
                <div className="mt-3">
                  <StatusIndicator
                    tone={health.ml_model.available ? 'success' : 'warning'}
                    label={health.ml_model.available ? 'ML Hybrid Active' : 'Rules Fallback'}
                  />
                </div>
                <p className="mt-2 truncate font-mono text-[11px] text-[#8995A5]">
                  {health.ml_model.model_version ?? 'No trusted artifact'}
                </p>
              </Card>

              <Card padding="md">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-[#94A3B8]">Measured API Latency</span>
                  <Gauge className="h-4 w-4 text-[#8995A5]" />
                </div>
                <p className="mt-2 font-display text-2xl font-semibold text-[#F5F7FA]">
                  {latencyMs !== null ? `${latencyMs} ms` : '—'}
                </p>
                <p className="mt-1 text-xs text-[#8995A5]">
                  Client round-trip for last check
                </p>
              </Card>
            </div>

            <div className="grid gap-5 lg:grid-cols-2">
              <Card
                padding="md"
                header={
                  <div className="flex items-center gap-2">
                    <Activity className="h-4 w-4 text-[#D6DFE8]" />
                    <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">
                      Verifiable Telemetry Store
                    </h2>
                  </div>
                }
              >
                <div className="grid grid-cols-3 gap-3 text-center text-xs">
                  <div className="rounded-xl border border-[#39414D]/75 bg-[#121519]/70 p-4">
                    <p className="text-[#8995A5]">Login Events</p>
                    <p className="mt-1.5 font-display text-2xl font-semibold text-[#F5F7FA]">
                      {health.telemetry.total_login_events}
                    </p>
                  </div>
                  <div className="rounded-xl border border-[#39414D]/75 bg-[#121519]/70 p-4">
                    <p className="text-[#8995A5]">Assessments</p>
                    <p className="mt-1.5 font-display text-2xl font-semibold text-[#F5F7FA]">
                      {health.telemetry.total_assessments}
                    </p>
                  </div>
                  <div className="rounded-xl border border-[#39414D]/75 bg-[#121519]/70 p-4">
                    <p className="text-[#8995A5]">Known Devices</p>
                    <p className="mt-1.5 font-display text-2xl font-semibold text-[#F5F7FA]">
                      {health.telemetry.total_known_devices}
                    </p>
                  </div>
                </div>
                <p className="mt-4 text-[11px] text-[#8995A5]">
                  Last verified at: {new Date(health.timestamp).toLocaleString()}
                </p>
              </Card>

              <Card
                padding="md"
                header={
                  <h2 className="font-display text-sm font-semibold text-[#F5F7FA]">
                    Unavailable / Uninstrumented Metrics
                  </h2>
                }
              >
                <div className="space-y-2.5 text-xs">
                  {[
                    ['Host CPU Utilization', 'Unavailable (no OS metrics agent)'],
                    ['Host Memory Usage', 'Unavailable (no OS metrics agent)'],
                    ['Real-Time WebSocket Hub', 'Scheduled for Phase 6'],
                    ['Automated Response Engine', 'Not implemented'],
                  ].map(([label, note]) => (
                    <div
                      key={label}
                      className="flex items-center justify-between gap-2 rounded-lg border border-[#39414D]/60 bg-[#121519]/55 px-3.5 py-2.5"
                    >
                      <span className="text-[#D6DFE8]">{label}</span>
                      <span className="text-right text-[#8995A5]">{note}</span>
                    </div>
                  ))}
                </div>
              </Card>
            </div>
          </>
        )
      )}
    </div>
  );
}
