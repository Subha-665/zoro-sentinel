import { useState } from 'react';
import { ShieldCheck, Sparkles } from 'lucide-react';
import {
  explainAlertWithAi,
  explainAssessmentWithAi,
  extractApiErrorMessage,
} from '../services/api';
import type { AiExplainResponse } from '../types/phase7';
import { Button } from './Button';
import { LoadingSpinner } from './LoadingSpinner';
import { Modal } from './Modal';
import { useToast } from './Toast';

interface AiExplainButtonProps {
  targetType: 'assessment' | 'alert';
  targetId: string;
  label?: string;
}

export function AiExplainButton({
  targetType,
  targetId,
  label = 'Explain with AI',
}: AiExplainButtonProps) {
  const { showToast } = useToast();
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [useExternal, setUseExternal] = useState(false);
  const [consent, setConsent] = useState(false);
  const [result, setResult] = useState<AiExplainResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const runExplain = async () => {
    setLoading(true);
    setError(null);
    try {
      const payload = {
        use_external_ai: useExternal,
        consent_acknowledged: useExternal ? consent : false,
      };
      const data =
        targetType === 'assessment'
          ? await explainAssessmentWithAi(targetId, payload)
          : await explainAlertWithAi(targetId, payload);
      setResult(data);
    } catch (err) {
      const msg = extractApiErrorMessage(err);
      setError(msg);
      showToast({ variant: 'critical', title: 'Explanation Failed', description: msg });
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <Button
        variant="secondary"
        size="sm"
        leftIcon={<Sparkles className="h-3.5 w-3.5" />}
        onClick={() => {
          setResult(null);
          setError(null);
          setOpen(true);
        }}
      >
        {label}
      </Button>

      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="ZORO AI Threat Explanation"
        description="Structured defensive analysis with strict PII redaction and local deterministic fallback."
      >
        <div className="space-y-4 text-xs">
          {!result && !loading && (
            <div className="space-y-3">
              <div className="rounded-xl border border-[#39414D]/75 bg-[#121519]/75 p-3.5 text-[#94A3B8]">
                <p className="font-medium text-[#D6DFE8]">Privacy Disclosure</p>
                <p className="mt-1 leading-relaxed">
                  Local deterministic analysis never leaves this server. If you opt into external
                  Google Gemini analysis (when enabled on backend), only allowlisted numeric
                  features, risk levels, and sanitized reason codes are transmitted — never emails,
                  names, raw IPs, coordinates, tokens, or MFA secrets.
                </p>
              </div>
              <label className="flex items-start gap-2.5 text-[#D6DFE8]">
                <input
                  type="checkbox"
                  checked={useExternal}
                  onChange={(e) => {
                    setUseExternal(e.target.checked);
                    if (!e.target.checked) setConsent(false);
                  }}
                  className="mt-0.5 rounded border-[#39414D]"
                />
                <span>Use external Google Gemini API if enabled on the server</span>
              </label>
              {useExternal && (
                <label className="flex items-start gap-2.5 text-[#94A3B8]">
                  <input
                    type="checkbox"
                    checked={consent}
                    onChange={(e) => setConsent(e.target.checked)}
                    className="mt-0.5 rounded border-[#39414D]"
                  />
                  <span>I acknowledge sanitized non-PII context may be sent to Google Gemini.</span>
                </label>
              )}
              {error && <p className="text-[#FCA5A5]">{error}</p>}
              <Button
                variant="primary"
                size="sm"
                disabled={useExternal && !consent}
                onClick={() => void runExplain()}
              >
                Generate Explanation
              </Button>
            </div>
          )}

          {loading && (
            <div className="flex items-center justify-center gap-2 py-8 text-[#94A3B8]">
              <LoadingSpinner size="sm" label="Analyzing security signal" />
              <span>Generating structured explanation…</span>
            </div>
          )}

          {result && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#39414D] bg-[#1A1E24] px-3 py-2">
                <span className="inline-flex items-center gap-1.5 font-medium text-[#D6DFE8]">
                  <ShieldCheck className="h-3.5 w-3.5 text-[#22C55E]" />
                  {result.provider === 'gemini' ? 'Google Gemini (Sanitized)' : 'Local Deterministic Fallback'}
                </span>
                <span className="font-mono text-[10px] text-[#8995A5]">{result.model_name}</span>
              </div>
              <div>
                <p className="font-semibold text-[#F5F7FA]">Incident Summary</p>
                <p className="mt-1 leading-relaxed text-[#CBD5E1]">
                  {result.explanation.incident_summary}
                </p>
              </div>
              {[
                { title: 'Observed Signals', items: result.explanation.observed_signals },
                { title: 'Possible Benign Explanations', items: result.explanation.benign_explanations },
                { title: 'Possible Security Concerns', items: result.explanation.security_concerns },
                { title: 'Recommended Actions', items: result.explanation.recommended_actions },
                { title: 'Investigation Steps', items: result.explanation.investigation_steps },
                { title: 'Assessment Limitations', items: result.explanation.limitations },
              ].map((sec) =>
                sec.items.length > 0 ? (
                  <div key={sec.title}>
                    <p className="font-semibold text-[#D6DFE8]">{sec.title}</p>
                    <ul className="mt-1 list-disc space-y-1 pl-4 text-[#94A3B8]">
                      {sec.items.map((item, i) => (
                        <li key={i}>{item}</li>
                      ))}
                    </ul>
                  </div>
                ) : null,
              )}
            </div>
          )}
        </div>
      </Modal>
    </>
  );
}
