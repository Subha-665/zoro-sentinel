import { Calendar } from 'lucide-react';
import { cn } from '../utils/cn';

export type DatePreset = '24h' | '7d' | '30d' | 'custom';

export interface DateRangeValue {
  preset: DatePreset;
  startDate: string;
  endDate: string;
}

interface DateRangeBarProps {
  value: DateRangeValue;
  onChange: (next: DateRangeValue) => void;
  className?: string;
}

const presets: Array<{ id: DatePreset; label: string }> = [
  { id: '24h', label: '24h' },
  { id: '7d', label: '7 days' },
  { id: '30d', label: '30 days' },
  { id: 'custom', label: 'Custom' },
];

export function toSummaryParams(range: DateRangeValue) {
  if (range.preset === '24h') return { days: 1 };
  if (range.preset === '7d') return { days: 7 };
  if (range.preset === 'custom' && (range.startDate || range.endDate)) {
    return {
      start_date: range.startDate ? `${range.startDate}T00:00:00Z` : undefined,
      end_date: range.endDate ? `${range.endDate}T23:59:59Z` : undefined,
    };
  }
  return { days: 30 };
}

export function DateRangeBar({ value, onChange, className }: DateRangeBarProps) {
  return (
    <div className={cn('flex flex-wrap items-center gap-2', className)}>
      <div
        role="group"
        aria-label="Analytics date range"
        className="inline-flex items-center rounded-xl border border-[#39414D] bg-[#121519]/90 p-1"
      >
        <Calendar className="ml-2 mr-1.5 h-3.5 w-3.5 text-[#8995A5]" aria-hidden="true" />
        {presets.map((p) => {
          const active = value.preset === p.id;
          return (
            <button
              key={p.id}
              type="button"
              onClick={() =>
                onChange({
                  preset: p.id,
                  startDate: p.id === 'custom' ? value.startDate : '',
                  endDate: p.id === 'custom' ? value.endDate : '',
                })
              }
              className={cn(
                'rounded-lg px-2.5 py-1 text-xs font-medium transition-colors',
                active
                  ? 'bg-[#242A31] text-[#F5F7FA] shadow-sm border border-[#39414D]'
                  : 'text-[#8995A5] hover:text-[#D6DFE8] border border-transparent',
              )}
            >
              {p.label}
            </button>
          );
        })}
      </div>

      {value.preset === 'custom' && (
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="date"
            aria-label="Custom range start date"
            value={value.startDate}
            onChange={(e) => onChange({ ...value, startDate: e.target.value })}
            className="h-8 rounded-lg border border-[#39414D] bg-[#121519] px-2.5 text-xs text-[#F5F7FA] focus:border-[#D6DFE8]/70 focus:outline-none"
          />
          <span className="text-xs text-[#8995A5]">to</span>
          <input
            type="date"
            aria-label="Custom range end date"
            value={value.endDate}
            onChange={(e) => onChange({ ...value, endDate: e.target.value })}
            className="h-8 rounded-lg border border-[#39414D] bg-[#121519] px-2.5 text-xs text-[#F5F7FA] focus:border-[#D6DFE8]/70 focus:outline-none"
          />
        </div>
      )}
    </div>
  );
}
