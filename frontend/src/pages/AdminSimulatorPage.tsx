import { useCallback, useEffect, useState } from 'react';
import { FlaskConical, Play, ShieldAlert } from 'lucide-react';
import { Button, Card, LoadingSpinner, RiskGauge, useToast } from '../components';
import {
  extractApiErrorMessage,
  fetchSimulatorScenarios,
  runSimulatorScenario,
} from '../services/api';
import type { SimulatorRunResponse, SimulatorScenarioInfo } from '../types/phase7';
import { cn } from '../utils/cn';

export function AdminSimulatorPage() {
  const { showToast } = useToast();
  const [scenarios, setScenarios] = useState<SimulatorScenarioInfo[]>([]);
  const [selectedId, setSelectedId] = useState('normal_baseline');
  const [result, setResult] = useState<SimulatorRunResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    try {
      const list = await fetchSimulatorScenarios(signal);
      setScenarios(list);
      if (list.length > 0) setSelectedId(list[0].scenario_id);
    } catch (err) {
      if (!signal?.aborted) {
        showToast({ variant: 'critical', title: 'Load Error', description: extractApiErrorMessage(err) });
      }
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, [showToast]);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const handleRun = async (id: string) => {
    setSelectedId(id);
    setRunning(true);
    try {
      const res = await runSimulatorScenario(id);
      setResult(res);
    } catch (err) {
      showToast({ variant: 'critical', title: 'Simulation Error', description: extractApiErrorMessage(err) });
    } finally {
      setRunning(false);
    }
  };

  const activeScenario = scenarios.find((s) => s.scenario_id === selectedId);

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-[0.2em] text-[#FCD34D]">
              <FlaskConical className="h-3.5 w-3.5" />
              SIMULATION &middot; Isolated Synthetic Sandbox
            </div>
            <h1 className="mt-2 font-display text-2xl font-semibold text-[#F5F7FA]">
              Security Simulation Laboratory
            </h1>
            <p className="mt-1 text-xs text-[#94A3B8]">
              Evaluate defensive synthetic feature vectors through the existing Isolation Forest and
              hybrid risk scoring pipeline. Zero real login events, accounts, alerts, or blocks are created.
            </p>
          </div>
        </div>
      </Card>

      {loading ? (
        <div className="flex justify-center py-14">
          <LoadingSpinner size="lg" label="Loading scenarios" />
        </div>
      ) : (
        <div className="grid gap-6 lg:grid-cols-[1fr_1.1fr]">
          <Card padding="md" header={<h2 className="font-display text-base font-semibold text-[#F5F7FA]">Synthetic Scenarios ({scenarios.length})</h2>}>
            <div className="space-y-2.5">
              {scenarios.map((s) => (
                <button
                  key={s.scenario_id}
                  type="button"
                  onClick={() => setSelectedId(s.scenario_id)}
                  className={cn(
                    'w-full rounded-xl border p-3.5 text-left transition-colors',
                    selectedId === s.scenario_id
                      ? 'border-[#D6DFE8] bg-[#242A31]'
                      : 'border-[#39414D]/75 bg-[#121519]/75 hover:border-[#8995A5]',
                  )}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-display text-sm font-semibold text-[#F5F7FA]">{s.label}</span>
                    <span className="rounded border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-1.5 py-0.5 text-[9px] font-bold text-[#FCD34D]">
                      SIMULATION
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-[#94A3B8]">{s.description}</p>
                </button>
              ))}
            </div>
            {activeScenario && (
              <div className="mt-4">
                <Button
                  variant="primary"
                  size="md"
                  fullWidth
                  loading={running}
                  leftIcon={<Play className="h-4 w-4" />}
                  onClick={() => void handleRun(activeScenario.scenario_id)}
                >
                  Run Simulation: {activeScenario.label}
                </Button>
              </div>
            )}
          </Card>

          <Card
            padding="md"
            header={
              <div className="flex items-center justify-between">
                <h2 className="font-display text-base font-semibold text-[#F5F7FA]">Simulation Output</h2>
                <span className="rounded border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-2 py-0.5 text-[10px] font-bold uppercase text-[#FCD34D]">
                  SIMULATION ONLY
                </span>
              </div>
            }
          >
            {!result ? (
              <div className="py-12 text-center text-xs text-[#94A3B8]">
                <ShieldAlert className="mx-auto mb-2 h-7 w-7 text-[#8995A5]" />
                Select a defensive scenario and click Run Simulation.
              </div>
            ) : (
              <div className="space-y-4">
                <RiskGauge
                  score={result.hybrid_risk_score}
                  label={result.scenario_label}
                  sublabel={`SIMULATION · ${result.risk_level}`}
                  mlScore={result.ml_anomaly_index}
                  ruleScore={result.rule_based_score}
                  detectionSource={result.detection_source}
                  showAdvisoryNote
                />

                {result.geo_advisory && (
                  <div className="rounded-xl border border-[#F59E0B]/40 bg-[#F59E0B]/10 p-3 text-xs text-[#FCD34D]">
                    {result.geo_advisory}
                  </div>
                )}

                <div className="rounded-xl border border-[#39414D]/75 bg-[#121519]/75 p-3.5 text-xs">
                  <p className="font-semibold text-[#D6DFE8]">
                    Hypothetical Policy Decision ({result.policy_mode})
                  </p>
                  <p className="mt-1 text-[#94A3B8]">{result.policy_recommendation}</p>
                </div>

                <div>
                  <p className="mb-1.5 text-xs font-semibold text-[#D6DFE8]">Detection Explanations</p>
                  <ul className="space-y-1.5 text-xs text-[#94A3B8]">
                    {result.explanations.map((ex, i) => (
                      <li key={i} className="rounded-lg border border-[#39414D]/60 bg-[#121519]/60 p-2.5">
                        <span className="font-mono text-[10px] text-[#D6DFE8]">{ex.reason_code}: </span>
                        {ex.explanation}
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="rounded-lg border border-[#39414D]/60 bg-[#1A1E24]/70 p-3 text-[11px] text-[#8995A5]">
                  {result.limitations.join(' ')}
                </div>
              </div>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}
