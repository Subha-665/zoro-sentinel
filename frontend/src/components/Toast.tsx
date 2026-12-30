import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { AlertTriangle, CheckCircle2, Info, ShieldAlert, X } from 'lucide-react';
import type { ToastMessage, ToastVariant } from '../types/ui';
import { cn } from '../utils/cn';

interface ToastContextValue {
  showToast: (toast: Omit<ToastMessage, 'id'>) => void;
  dismissToast: (id: string) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

const variantMeta: Record<
  ToastVariant,
  { icon: typeof Info; accent: string; border: string }
> = {
  info: {
    icon: Info,
    accent: 'text-[#D6DFE8]',
    border: 'border-[#39414D]',
  },
  success: {
    icon: CheckCircle2,
    accent: 'text-[#22C55E]',
    border: 'border-[#22C55E]/40',
  },
  warning: {
    icon: AlertTriangle,
    accent: 'text-[#F59E0B]',
    border: 'border-[#F59E0B]/40',
  },
  critical: {
    icon: ShieldAlert,
    accent: 'text-[#EF4444]',
    border: 'border-[#EF4444]/40',
  },
};

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const showToast = useCallback(
    ({ title, description, variant = 'info', durationMs = 4500 }: Omit<ToastMessage, 'id'>) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      setToasts((prev) => [...prev.slice(-3), { id, title, description, variant, durationMs }]);
      if (durationMs > 0) {
        window.setTimeout(() => dismissToast(id), durationMs);
      }
    },
    [dismissToast],
  );

  const value = useMemo(() => ({ showToast, dismissToast }), [showToast, dismissToast]);

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div
        aria-live="polite"
        aria-atomic="false"
        className="pointer-events-none fixed bottom-5 right-5 z-[60] flex w-full max-w-sm flex-col gap-2.5 px-4 sm:px-0"
      >
        <AnimatePresence>
          {toasts.map((toast) => {
            const meta = variantMeta[toast.variant];
            const Icon = meta.icon;
            return (
              <motion.div
                key={toast.id}
                layout
                initial={{ opacity: 0, y: 16, scale: 0.97 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={{ opacity: 0, x: 24, scale: 0.97 }}
                transition={{ duration: 0.2 }}
                role="status"
                className={cn(
                  'pointer-events-auto flex items-start gap-3 rounded-xl border bg-[#1A1E24]/95 p-4 backdrop-blur-xl shadow-[0_14px_36px_rgba(0,0,0,0.45)]',
                  meta.border,
                )}
              >
                <Icon className={cn('mt-0.5 h-4.5 w-4.5 shrink-0', meta.accent)} />
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-medium text-[#F5F7FA]">{toast.title}</p>
                  {toast.description && (
                    <p className="mt-1 text-xs leading-relaxed text-[#94A3B8]">
                      {toast.description}
                    </p>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => dismissToast(toast.id)}
                  aria-label="Dismiss notification"
                  className="rounded p-1 text-[#8995A5] transition-colors hover:text-[#F5F7FA]"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </motion.div>
            );
          })}
        </AnimatePresence>
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    throw new Error('useToast must be used within a ToastProvider.');
  }
  return ctx;
}
