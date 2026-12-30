import { cn } from '../utils/cn';

interface PasswordStrengthMeterProps {
  password: string;
}

interface StrengthResult {
  score: number; // 0-4
  label: string;
  barColor: string;
  textColor: string;
}

function evaluateStrength(password: string): StrengthResult {
  if (!password) {
    return { score: 0, label: 'Minimum 12 characters', barColor: 'bg-[#39414D]', textColor: 'text-[#8995A5]' };
  }

  let points = 0;
  if (password.length >= 12) points += 1;
  if (password.length >= 16) points += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) points += 1;
  if (/\d/.test(password)) points += 1;
  if (/[^A-Za-z0-9]/.test(password)) points += 1;

  if (password.length < 12) {
    return {
      score: 1,
      label: `Too short (${password.length}/12 characters)`,
      barColor: 'bg-[#EF4444]',
      textColor: 'text-[#FCA5A5]',
    };
  }
  if (points <= 2) {
    return { score: 2, label: 'Fair — add length or variety', barColor: 'bg-[#F59E0B]', textColor: 'text-[#FCD34D]' };
  }
  if (points <= 3) {
    return { score: 3, label: 'Good', barColor: 'bg-[#D6DFE8]', textColor: 'text-[#D6DFE8]' };
  }
  return { score: 4, label: 'Strong', barColor: 'bg-[#22C55E]', textColor: 'text-[#86EFAC]' };
}

export function PasswordStrengthMeter({ password }: PasswordStrengthMeterProps) {
  const result = evaluateStrength(password);

  return (
    <div className="space-y-1.5 pt-1" aria-live="polite">
      <div className="grid grid-cols-4 gap-1.5" aria-hidden="true">
        {[1, 2, 3, 4].map((step) => (
          <div
            key={step}
            className={cn(
              'h-1 rounded-full transition-colors duration-200',
              step <= result.score ? result.barColor : 'bg-[#39414D]/70',
            )}
          />
        ))}
      </div>
      <p className={cn('text-[11px] font-medium', result.textColor)}>{result.label}</p>
    </div>
  );
}
