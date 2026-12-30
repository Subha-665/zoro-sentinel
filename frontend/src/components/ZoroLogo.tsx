import { cn } from '../utils/cn';

interface ZoroLogoProps {
  size?: 'sm' | 'md' | 'lg';
  showWordmark?: boolean;
  showSubtitle?: boolean;
  showTagline?: boolean;
  className?: string;
}

const iconSizes = {
  sm: 'h-7 w-7',
  md: 'h-9 w-9',
  lg: 'h-12 w-12',
} as const;

export function ZoroLogo({
  size = 'md',
  showWordmark = true,
  showSubtitle = false,
  showTagline = false,
  className,
}: ZoroLogoProps) {
  return (
    <div className={cn('inline-flex min-w-0 items-center gap-3 select-none', className)}>
      <svg
        viewBox="0 0 64 64"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={cn(iconSizes[size], 'shrink-0 drop-shadow-[0_4px_12px_rgba(0,0,0,0.45)]')}
        role="img"
        aria-label="ZORO SENTINEL shield emblem"
      >
        <defs>
          <linearGradient id="zs-shield-surface" x1="10" y1="6" x2="54" y2="58" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#2D3540" />
            <stop offset="55%" stopColor="#1A1E24" />
            <stop offset="100%" stopColor="#121519" />
          </linearGradient>
          <linearGradient id="zs-platinum-stroke" x1="10" y1="4" x2="54" y2="60" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#F5F7FA" />
            <stop offset="48%" stopColor="#D6DFE8" />
            <stop offset="100%" stopColor="#8995A5" />
          </linearGradient>
          <linearGradient id="zs-inner-bevel" x1="32" y1="10" x2="32" y2="53" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#D6DFE8" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#8995A5" stopOpacity="0.06" />
          </linearGradient>
        </defs>

        <path
          d="M32 4L54 13.4V30.8C54 44.3 44.6 54.8 32 59.6C19.4 54.8 10 44.3 10 30.8V13.4L32 4Z"
          fill="url(#zs-shield-surface)"
          stroke="url(#zs-platinum-stroke)"
          strokeWidth="2.2"
        />
        <path
          d="M32 9.5L49 16.8V30.4C49 41.2 41.6 49.8 32 54C22.4 49.8 15 41.2 15 30.4V16.8L32 9.5Z"
          stroke="url(#zs-inner-bevel)"
          strokeWidth="1.2"
        />
        <path
          d="M21 21.5H43L23.5 41.5H43"
          stroke="url(#zs-platinum-stroke)"
          strokeWidth="4.2"
          strokeLinecap="square"
          strokeLinejoin="miter"
        />
        <path d="M29 14.5H35" stroke="#D6DFE8" strokeWidth="1.5" strokeOpacity="0.55" />
      </svg>

      {showWordmark && (
        <div className="min-w-0 flex flex-col leading-tight">
          <span
            className={cn(
              'font-display font-bold tracking-[0.14em] text-[#D6DFE8]',
              size === 'sm' && 'text-xs',
              size === 'md' && 'text-sm',
              size === 'lg' && 'text-lg',
            )}
          >
            ZORO SENTINEL
          </span>
          {showSubtitle && (
            <span
              className={cn(
                'mt-0.5 font-medium leading-snug text-[#8995A5] break-words',
                size === 'sm' && 'text-[10px]',
                size === 'md' && 'text-[11px]',
                size === 'lg' && 'text-xs',
              )}
            >
              Unauthorized Access &amp; Login Anomaly Detector
            </span>
          )}
          {showTagline && (
            <span className="mt-0.5 text-[9px] font-medium uppercase tracking-[0.18em] text-[#94A3B8]">
              DETECT &bull; DEFEND &bull; PROTECT
            </span>
          )}
        </div>
      )}
    </div>
  );
}
