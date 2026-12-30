export type StatusTone = 'success' | 'warning' | 'critical' | 'neutral' | 'checking';

export type ToastVariant = 'info' | 'success' | 'warning' | 'critical';

export interface ToastMessage {
  id: string;
  title: string;
  description?: string;
  variant: ToastVariant;
  durationMs?: number;
}
