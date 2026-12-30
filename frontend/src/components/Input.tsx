import { forwardRef, useId, useState, type InputHTMLAttributes, type ReactNode } from 'react';
import { Eye, EyeOff } from 'lucide-react';
import { cn } from '../utils/cn';

interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  label?: string;
  helperText?: string;
  error?: string;
  leftIcon?: ReactNode;
  allowPasswordToggle?: boolean;
}

export const Input = forwardRef<HTMLInputElement, InputProps>(function Input(
  {
    label,
    helperText,
    error,
    leftIcon,
    allowPasswordToggle = false,
    type = 'text',
    id,
    className,
    ...props
  },
  ref,
) {
  const generatedId = useId();
  const inputId = id ?? generatedId;
  const [showPassword, setShowPassword] = useState(false);

  const isPassword = type === 'password' && allowPasswordToggle;
  const resolvedType = isPassword ? (showPassword ? 'text' : 'password') : type;
  const descriptionId = error || helperText ? `${inputId}-desc` : undefined;

  return (
    <div className="w-full space-y-1.5">
      {label && (
        <label
          htmlFor={inputId}
          className="block text-xs font-medium uppercase tracking-[0.12em] text-[#94A3B8]"
        >
          {label}
        </label>
      )}
      <div className="relative flex items-center">
        {leftIcon && (
          <span className="pointer-events-none absolute left-3.5 text-[#8995A5]">
            {leftIcon}
          </span>
        )}
        <input
          ref={ref}
          id={inputId}
          type={resolvedType}
          aria-invalid={Boolean(error)}
          aria-describedby={descriptionId}
          className={cn(
            'h-11 w-full rounded-lg border bg-[#121519]/90 px-3.5 text-sm text-[#F5F7FA] placeholder:text-[#64748B]',
            'transition-colors duration-150',
            'focus:border-[#D6DFE8]/75 focus:outline-none focus:ring-2 focus:ring-[#D6DFE8]/15',
            error ? 'border-[#EF4444]/70 focus:border-[#EF4444]' : 'border-[#39414D] hover:border-[#525D6D]',
            Boolean(leftIcon) && 'pl-10',
            isPassword && 'pr-11',
            className,
          )}
          {...props}
        />
        {isPassword && (
          <button
            type="button"
            onClick={() => setShowPassword((prev) => !prev)}
            aria-label={showPassword ? 'Hide password' : 'Show password'}
            className="absolute right-2.5 rounded-md p-1.5 text-[#8995A5] transition-colors hover:text-[#F5F7FA]"
          >
            {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
          </button>
        )}
      </div>
      {(error || helperText) && (
        <p
          id={descriptionId}
          className={cn('text-xs', error ? 'text-[#FCA5A5]' : 'text-[#94A3B8]')}
        >
          {error ?? helperText}
        </p>
      )}
    </div>
  );
});
