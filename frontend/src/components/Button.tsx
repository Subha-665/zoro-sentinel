import type { ButtonHTMLAttributes, ReactNode } from 'react';
import { cn } from '../utils/cn';
import { LoadingSpinner } from './LoadingSpinner';

export type ButtonVariant = 'primary' | 'secondary' | 'outline' | 'ghost' | 'danger';
export type ButtonSize = 'sm' | 'md' | 'lg';

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
  leftIcon?: ReactNode;
  rightIcon?: ReactNode;
  fullWidth?: boolean;
}

const variantClasses: Record<ButtonVariant, string> = {
  primary:
    'bg-platinum-metal text-[#121519] font-semibold border border-[#E6ECF2]/80 shadow-[inset_0_1px_0_rgba(255,255,255,0.65),0_8px_24px_rgba(0,0,0,0.28)] hover:brightness-105 active:brightness-95',
  secondary:
    'bg-[#242A31] text-[#F5F7FA] border border-[#39414D] hover:border-[#8995A5] hover:bg-[#2C333C] shadow-[inset_0_1px_0_rgba(214,223,232,0.08)]',
  outline:
    'bg-transparent text-[#D6DFE8] border border-[#39414D] hover:border-[#D6DFE8]/60 hover:bg-[#1A1E24]/80',
  ghost:
    'bg-transparent text-[#94A3B8] border border-transparent hover:text-[#F5F7FA] hover:bg-[#242A31]/70',
  danger:
    'bg-[#EF4444]/15 text-[#FCA5A5] border border-[#EF4444]/40 hover:bg-[#EF4444]/25',
};

const sizeClasses: Record<ButtonSize, string> = {
  sm: 'h-9 px-3.5 text-xs gap-1.5 rounded-lg',
  md: 'h-10.5 px-4.5 text-sm gap-2 rounded-lg',
  lg: 'h-12 px-6 text-sm gap-2.5 rounded-xl',
};

export function Button({
  variant = 'primary',
  size = 'md',
  loading = false,
  leftIcon,
  rightIcon,
  fullWidth = false,
  disabled,
  className,
  children,
  type = 'button',
  ...props
}: ButtonProps) {
  return (
    <button
      type={type}
      disabled={disabled || loading}
      className={cn(
        'inline-flex items-center justify-center font-medium tracking-[0.01em] transition-all duration-150 cursor-pointer',
        'disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D6DFE8]',
        variantClasses[variant],
        sizeClasses[size],
        fullWidth && 'w-full',
        className,
      )}
      {...props}
    >
      {loading ? <LoadingSpinner size="sm" label="Processing" /> : leftIcon}
      <span>{children}</span>
      {!loading && rightIcon}
    </button>
  );
}
