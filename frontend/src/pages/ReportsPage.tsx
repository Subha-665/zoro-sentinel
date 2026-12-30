import { useCallback, useEffect, useState } from 'react';
import { Download, Eye, FileText } from 'lucide-react';
import { Button, Card, LoadingSpinner, useToast } from '../components';
import {
  downloadPdfReport,
  extractApiErrorMessage,
  fetchReportTypes,
  previewReport,
} from '../services/api';
import type { ReportPreviewResponse, ReportType, ReportTypeInfo } from '../types/phase7';
import { cn } from '../utils/cn';

function isoDaysAgo(days: number): string {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() - days);
  return d.toISOString().slice(0, 10);
}

export function ReportsPage() {
  const { showToast } = useToast();
  const [types, setTypes] = useState<ReportTypeInfo[]>([]);
  const [selectedType, setSelectedType] = useState<ReportType>('personal_security');
  const [startDate, setStartDate] = useState(isoDaysAgo(30));
  const [endDate, setEndDate] = useState(isoDaysAgo(0));
  const [preview, setPreview] = useState<ReportPreviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [previewing, setPreviewing] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadTypes = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchReportTypes(signal);
      setTypes(res.reports);
      if (res.reports.length > 0) {
        setSelectedType(res.reports[0].report_type);
      }
    } catch (err) {
      if (signal?.aborted) return;
      setError(extractApiErrorMessage(err));
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadTypes(controller.signal);
    return () => controller.abort();
  }, [loadTypes]);

  const toIsoStart = (dateStr: string) => `${dateStr}T00:00:00Z`;
  const toIsoEnd = (dateStr: string) => `${dateStr}T23:59:59Z`;

  const handlePreview = async () => {
    setPreviewing(true);
    setError(null);
    try {
      const res = await previewReport({
        report_type: selectedType,
        start_date: toIsoStart(startDate),
        end_date: toIsoEnd(endDate),
      });
      setPreview(res);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setPreviewing(false);
    }
  };

  const handleDownload = async () => {
    setDownloading(true);
    setError(null);
    try {
      const { blob, filename } = await downloadPdfReport({
        report_type: selectedType,
        start_date: toIsoStart(startDate),
        end_date: toIsoEnd(endDate),
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast({
        variant: 'success',
        title: 'PDF Report Downloaded',
        description: `Saved ${filename} securely without public storage.`,
      });
    } catch (err) {
      const msg = extractApiErrorMessage(err);
      setError(msg);
      showToast({ variant: 'critical', title: 'Report Generation Failed', description: msg });
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
            Server-Side Branded PDF Generator &middot; Rate-Limited
          </p>
          <h1 className="mt-1 flex items-center gap-2 font-display text-2xl font-semibold text-[#F5F7FA]">
            <FileText className="h-6 w-6 text-[#D6DFE8]" />
            Report Center
          </h1>
          <p className="mt-1 text-xs text-[#94A3B8]">
            Generate downloadable PDF reports directly from authorized database records. Reports are
            rendered in memory with zero secrets and never stored publicly.
          </p>
        </div>
      </Card>

      {loading ? (
        <div className="flex items-center justify-center py-14">
          <LoadingSpinner size="lg" label="Loading report catalog" />
        </div>
      ) : (
        <div className="grid gap-6 lg:grid-cols-[1.2fr_1fr]">
          <Card padding="md" header={<h2 className="font-display text-base font-semibold text-[#F5F7FA]">Select Report Type</h2>}>
            <div className="grid gap-3 sm:grid-cols-2">
              {types.map((rt) => (
                <button
                  key={rt.report_type}
                  type="button"
                  onClick={() => {
                    setSelectedType(rt.report_type);
                    setPreview(null);
                  }}
                  className={cn(
                    'rounded-xl border p-4 text-left transition-colors',
                    selectedType === rt.report_type
                      ? 'border-[#D6DFE8] bg-[#242A31]'
                      : 'border-[#39414D]/75 bg-[#121519]/70 hover:border-[#8995A5]',
                  )}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-display text-sm font-semibold text-[#F5F7FA]">{rt.title}</span>
                    {rt.admin_only && (
                      <span className="rounded border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-[#FCD34D]">
                        Admin
                      </span>
                    )}
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-[#94A3B8]">{rt.description}</p>
                </button>
              ))}
            </div>
          </Card>

          <Card padding="md" header={<h2 className="font-display text-base font-semibold text-[#F5F7FA]">Date Range &amp; Export</h2>}>
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-3">
                <label className="text-xs text-[#94A3B8]">
                  Start Date (UTC)
                  <input
                    type="date"
                    value={startDate}
                    max={endDate}
                    onChange={(e) => setStartDate(e.target.value)}
                    className="mt-1.5 w-full rounded-lg border border-[#39414D] bg-[#121519] px-3 py-2 text-xs text-[#F5F7FA]"
                  />
                </label>
                <label className="text-xs text-[#94A3B8]">
                  End Date (UTC)
                  <input
                    type="date"
                    value={endDate}
                    min={startDate}
                    onChange={(e) => setEndDate(e.target.value)}
                    className="mt-1.5 w-full rounded-lg border border-[#39414D] bg-[#121519] px-3 py-2 text-xs text-[#F5F7FA]"
                  />
                </label>
              </div>

              {error && (
                <div className="rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/10 p-3 text-xs text-[#FCA5A5]">
                  {error}
                </div>
              )}

              <div className="flex flex-wrap gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  loading={previewing}
                  leftIcon={<Eye className="h-3.5 w-3.5" />}
                  onClick={() => void handlePreview()}
                >
                  Preview Summary
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  loading={downloading}
                  leftIcon={<Download className="h-3.5 w-3.5" />}
                  onClick={() => void handleDownload()}
                >
                  Download PDF
                </Button>
              </div>

              {preview && (
                <div className="space-y-2 rounded-xl border border-[#39414D]/75 bg-[#121519]/75 p-4 text-xs">
                  <p className="font-semibold text-[#F5F7FA]">{preview.title}</p>
                  <div className="grid grid-cols-2 gap-2 text-[#94A3B8]">
                    {Object.entries(preview.metrics).map(([k, v]) => (
                      <div key={k} className="flex justify-between gap-2 border-b border-[#39414D]/40 py-1">
                        <span className="capitalize">{k.replace(/_/g, ' ')}</span>
                        <span className="font-semibold text-[#D6DFE8]">{String(v)}</span>
                      </div>
                    ))}
                  </div>
                  {preview.truncated && (
                    <p className="text-[10px] text-[#FCD34D]">Row cap reached; newest records will be included.</p>
                  )}
                </div>
              )}
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}
