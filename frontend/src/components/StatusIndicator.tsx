import { cn } from '../utils/cn';
import type { StatusTone } from '../types/ui';

interface StatusIndicatorProps {
  tone: StatusTone;
  label: string;
  pulse?: boolean;
  size?: 'sm' | 'md';
  bordered?: boolean;
  className?: string;
}

const dotColors: Record<StatusTone, string> = {
  success: 'bg-[#22C55E]',
  warning: 'bg-[#F59E0B]',
  critical: 'bg-[#EF4444]',
  neutral: 'bg-[#8995A5]',
  checking: 'bg-[#D6DFE8]',
};

const pillStyles: Record<StatusTone, string> = {
  success: 'border-[#22C55E]/35 bg-[#22C55E]/10 text-[#86EFAC]',
  warning: 'border-[#F59E0B]/35 bg-[#F59E0B]/10 text-[#FCD34D]',
  critical: 'border-[#EF4444]/35 bg-[#EF4444]/10 text-[#FCA5A5]',
  neutral: 'border-[#39414D] bg-[#242A31]/80 text-[#94A3B8]',
  checking: 'border-[#39414D] bg-[#242A31]/80 text-[#D6DFE8]',
};

export function StatusIndicator({
  tone,
  label,
  pulse = false,
  size = 'sm',
  bordered = true,
  className,
}: StatusIndicatorProps) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-2 font-medium whitespace-nowrap',
        size === 'sm' ? 'text-xs' : 'text-sm',
        bordered && cn('rounded-full border px-2.5 py-1', pillStyles[tone]),
        !bordered && 'text-[#94A3B8]',
        className,
      )}
    >
      <span className="relative flex h-2 w-2 shrink-0">
        {pulse && (
          <span
            className={cn(
              'absolute inline-flex h-full w-full animate-ping rounded-full opacity-75',
              dotColors[tone],
            )}
          />
        )}
        <span className={cn('relative inline-flex h-2 w-2 rounded-full', dotColors[tone])} />
      </span>
      <span>{label}</span>
    </span>
  );
}
