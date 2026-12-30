import type { HTMLAttributes, ReactNode } from 'react';
import { cn } from '../utils/cn';

interface CardProps extends HTMLAttributes<HTMLDivElement> {
  variant?: 'default' | 'glass' | 'subtle';
  interactive?: boolean;
  padding?: 'none' | 'sm' | 'md' | 'lg';
  header?: ReactNode;
  footer?: ReactNode;
}

const variantClasses = {
  default: 'surface-titanium',
  glass: 'surface-glass',
  subtle: 'bg-[#1A1E24]/85 border border-[#39414D]/75',
} as const;

const paddingClasses = {
  none: '',
  sm: 'p-4',
  md: 'p-6',
  lg: 'p-8',
} as const;

export function Card({
  variant = 'default',
  interactive = false,
  padding = 'md',
  header,
  footer,
  className,
  children,
  ...props
}: CardProps) {
  return (
    <div
      className={cn(
        'relative rounded-2xl overflow-hidden',
        variantClasses[variant],
        interactive &&
          'transition-all duration-200 hover:border-[#8995A5]/70 hover:-translate-y-0.5 hover:shadow-[inset_0_1px_0_rgba(214,223,232,0.14),0_20px_44px_rgba(0,0,0,0.42)]',
        className,
      )}
      {...props}
    >
      {header && (
        <div className="border-b border-[#39414D]/70 px-6 py-4">{header}</div>
      )}
      <div className={paddingClasses[padding]}>{children}</div>
      {footer && (
        <div className="border-t border-[#39414D]/70 bg-[#121519]/40 px-6 py-3.5">
          {footer}
        </div>
      )}
    </div>
  );
}
