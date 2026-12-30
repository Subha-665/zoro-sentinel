import { motion } from 'framer-motion';
import { cn } from '../utils/cn';

interface RiskGaugeProps {
  score: number;
  label?: string;
  sublabel?: string;
  mlScore?: number | null;
  ruleScore?: number | null;
  modelVersion?: string | null;
  detectionSource?: string | null;
  assessedAt?: string | null;
  explanation?: string | null;
  showAdvisoryNote?: boolean;
  className?: string;
}

export function RiskGauge({
  score,
  label,
  sublabel,
  mlScore,
  ruleScore,
  modelVersion,
  detectionSource,
  assessedAt,
  explanation,
  showAdvisoryNote = false,
  className,
}: RiskGaugeProps) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(score) ? score : 0));
  const riskLevel = clamped <= 34 ? 'LOW' : clamped <= 69 ? 'MEDIUM' : 'HIGH';

  const strokeColor =
    riskLevel === 'LOW' ? '#22C55E' : riskLevel === 'MEDIUM' ? '#F59E0B' : '#EF4444';
  const textColor =
    riskLevel === 'LOW'
      ? 'text-[#86EFAC]'
      : riskLevel === 'MEDIUM'
        ? 'text-[#FCD34D]'
        : 'text-[#FCA5A5]';

  const radius = 78;
  const circumference = Math.PI * radius;
  const targetOffset = circumference * (1 - clamped / 100);

  // Subtle zone arcs: LOW (0-34%), MEDIUM (34-69%), HIGH (69-100%)
  const lowLen = circumference * 0.34;
  const medLen = circumference * 0.35;
  const highLen = circumference * 0.31;

  return (
    <div
      className={cn('flex flex-col items-center w-full', className)}
      aria-label={`Risk score ${clamped.toFixed(1)} out of 100, ${riskLevel} risk`}
    >
      <svg viewBox="0 0 200 118" className="w-full max-w-[238px] overflow-visible">
        {/* Outer Subtle Zone Reference Arcs */}
        <path
          d="M 14 102 A 86 86 0 0 1 186 102"
          fill="none"
          stroke="#22C55E"
          strokeOpacity="0.28"
          strokeWidth="3"
          strokeDasharray={`${lowLen * 1.1} ${circumference * 2}`}
        />
        <path
          d="M 14 102 A 86 86 0 0 1 186 102"
          fill="none"
          stroke="#F59E0B"
          strokeOpacity="0.28"
          strokeWidth="3"
          strokeDasharray={`${medLen * 1.1} ${circumference * 2}`}
          strokeDashoffset={-lowLen * 1.1}
        />
        <path
          d="M 14 102 A 86 86 0 0 1 186 102"
          fill="none"
          stroke="#EF4444"
          strokeOpacity="0.28"
          strokeWidth="3"
          strokeDasharray={`${highLen * 1.2} ${circumference * 2}`}
          strokeDashoffset={-(lowLen + medLen) * 1.1}
        />

        {/* Inner Track */}
        <path
          d="M 22 102 A 78 78 0 0 1 178 102"
          fill="none"
          stroke="#2C333D"
          strokeWidth="13"
          strokeLinecap="round"
        />

        {/* Animated Active Arc */}
        <motion.path
          d="M 22 102 A 78 78 0 0 1 178 102"
          fill="none"
          stroke={strokeColor}
          strokeWidth="13"
          strokeLinecap="round"
          strokeDasharray={circumference}
          initial={{ strokeDashoffset: circumference }}
          animate={{ strokeDashoffset: targetOffset }}
          transition={{ duration: 0.7, ease: [0.16, 1, 0.3, 1] }}
        />

        <text
          x="100"
          y="80"
          textAnchor="middle"
          fill="#F5F7FA"
          className="font-display text-4xl font-bold"
        >
          {Math.round(clamped)}
        </text>
        <text
          x="100"
          y="100"
          textAnchor="middle"
          fill="#8995A5"
          className="text-[10px] font-medium tracking-[0.2em] uppercase"
        >
          / 100 HYBRID INDEX
        </text>
      </svg>

      <div className="mt-1 flex flex-col items-center text-center">
        <span className={cn('text-xs font-semibold uppercase tracking-[0.18em]', textColor)}>
          {label ?? `${riskLevel} RISK`}
        </span>
        {sublabel && <span className="mt-0.5 text-[11px] text-[#8995A5]">{sublabel}</span>}
      </div>

      {(mlScore !== undefined || ruleScore !== undefined || modelVersion || detectionSource) && (
        <div className="mt-4 w-full space-y-2 border-t border-[#39414D]/70 pt-3 text-xs">
          {mlScore !== undefined && (
            <div className="flex justify-between">
              <span className="text-[#8995A5]">ML Anomaly Index (60%)</span>
              <span className="font-mono text-[#D6DFE8]">
                {mlScore !== null ? mlScore.toFixed(1) : 'Rules Fallback'}
              </span>
            </div>
          )}
          {ruleScore !== undefined && (
            <div className="flex justify-between">
              <span className="text-[#8995A5]">Rule-Based Score (40%)</span>
              <span className="font-mono text-[#D6DFE8]">
                {ruleScore !== null ? ruleScore.toFixed(1) : '—'}
              </span>
            </div>
          )}
          {detectionSource && (
            <div className="flex justify-between">
              <span className="text-[#8995A5]">Detection Source</span>
              <span className="font-mono text-[11px] text-[#D6DFE8]">{detectionSource}</span>
            </div>
          )}
          {modelVersion && (
            <div className="flex justify-between gap-2">
              <span className="text-[#8995A5]">Model Version</span>
              <span className="truncate font-mono text-[11px] text-[#94A3B8]">{modelVersion}</span>
            </div>
          )}
          {assessedAt && (
            <div className="flex justify-between gap-2">
              <span className="text-[#8995A5]">Assessed</span>
              <span className="text-[11px] text-[#D6DFE8]">
                {new Date(assessedAt).toLocaleString()}
              </span>
            </div>
          )}
        </div>
      )}

      {explanation && (
        <p className="mt-3 w-full rounded-lg border border-[#39414D]/65 bg-[#121519]/65 px-3 py-2 text-[11px] leading-relaxed text-[#94A3B8]">
          {explanation}
        </p>
      )}

      {showAdvisoryNote && (
        <p className="mt-2.5 text-center text-[10px] leading-relaxed text-[#8995A5]">
          Advisory behavioral score — not a calibrated attack probability or proof of unauthorized access.
        </p>
      )}
    </div>
  );
}
