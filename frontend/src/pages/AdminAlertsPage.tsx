import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  ClipboardList,
  Eye,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { AiExplainButton, Button, Card, LoadingSpinner, Modal, useToast } from '../components';
import { useSecuritySocket } from '../contexts/WebSocketContext';
import {
  acknowledgeAdminAlert,
  extractApiErrorMessage,
  fetchAdminAlertSummary,
  fetchAdminAlerts,
  fetchAdminAuditLogs,
  resolveAdminAlert,
} from '../services/api';
import type {
  AlertSummaryResponse,
  AuditLogPublic,
  SecurityAlertAdmin,
} from '../types/realtime';
import { cn } from '../utils/cn';

function severityBadge(sev: string): string {
  switch (sev.toLowerCase()) {
    case 'critical':
    case 'high':
      return 'border-[#EF4444]/40 bg-[#EF4444]/15 text-[#FCA5A5]';
    case 'medium':
      return 'border-[#F59E0B]/40 bg-[#F59E0B]/15 text-[#FCD34D]';
    case 'low':
      return 'border-[#22C55E]/40 bg-[#22C55E]/15 text-[#86EFAC]';
    default:
      return 'border-[#39414D] bg-[#1A1E24] text-[#D6DFE8]';
  }
}

export function AdminAlertsPage() {
  const { lastEvent } = useSecuritySocket();
  const { showToast } = useToast();

  const [tab, setTab] = useState<'incidents' | 'audit'>('incidents');
  const [summary, setSummary] = useState<AlertSummaryResponse | null>(null);
  const [alerts, setAlerts] = useState<SecurityAlertAdmin[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogPublic[]>([]);
  const [statusFilter, setStatusFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<SecurityAlertAdmin | null>(null);
  const [confirmAction, setConfirmAction] = useState<{
    alert: SecurityAlertAdmin;
    action: 'acknowledge' | 'resolve';
  } | null>(null);
  const [acting, setActing] = useState(false);

  const loadAll = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const [sumRes, listRes, auditRes] = await Promise.all([
          fetchAdminAlertSummary(signal),
          fetchAdminAlerts(
            {
              page: 1,
              page_size: 40,
              status: statusFilter || undefined,
              severity: severityFilter || undefined,
            },
            signal,
          ),
          fetchAdminAuditLogs({ page: 1, page_size: 40 }, signal),
        ]);
        setSummary(sumRes);
        setAlerts(listRes.alerts);
        setAuditLogs(auditRes.logs);
      } catch (err) {
        if (signal?.aborted) return;
        setError(extractApiErrorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [statusFilter, severityFilter],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadAll(controller.signal);
    return () => controller.abort();
  }, [loadAll]);

  useEffect(() => {
    if (
      lastEvent?.event_type === 'security_alert_created' ||
      lastEvent?.event_type === 'security_alert_updated'
    ) {
      void loadAll();
    }
  }, [lastEvent, loadAll]);

  const executeAction = async () => {
    if (!confirmAction) return;
    setActing(true);
    try {
      if (confirmAction.action === 'acknowledge') {
        await acknowledgeAdminAlert(confirmAction.alert.id);
        showToast({
          variant: 'success',
          title: 'Incident Acknowledged',
          description: 'Action recorded in the security audit trail.',
        });
      } else {
        await resolveAdminAlert(confirmAction.alert.id);
        showToast({
          variant: 'success',
          title: 'Incident Resolved',
          description: 'Action recorded in the security audit trail.',
        });
      }
      setConfirmAction(null);
      setSelected(null);
      await loadAll();
    } catch (err) {
      showToast({
        variant: 'critical',
        title: 'Incident Action Failed',
        description: extractApiErrorMessage(err),
      });
    } finally {
      setActing(false);
    }
  };

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              Admin Incident Management &middot; Audit Logged
            </p>
            <h1 className="mt-1 font-display text-2xl font-semibold text-[#F5F7FA]">
              Global Security Alerts
            </h1>
            <p className="mt-1 text-xs text-[#94A3B8]">
              Triage open, acknowledged, and resolved alerts. Policy mode defaults to{' '}
              <span className="font-mono text-[#D6DFE8]">MONITOR_ONLY</span> — ML scores never
              automatically block user accounts.
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            loading={loading}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => void loadAll()}
          >
            Refresh
          </Button>
        </div>
      </Card>

      {summary && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[
            { label: 'Total Incidents', value: summary.total_alerts, tone: 'text-[#F5F7FA]' },
            { label: 'Open Incidents', value: summary.open_alerts, tone: 'text-[#FCA5A5]' },
            { label: 'Acknowledged', value: summary.acknowledged_alerts, tone: 'text-[#FCD34D]' },
            { label: 'Resolved', value: summary.resolved_alerts, tone: 'text-[#86EFAC]' },
          ].map((k) => (
            <Card key={k.label} padding="md">
              <p className="text-[11px] uppercase tracking-[0.16em] text-[#8995A5]">{k.label}</p>
              <p className={cn('mt-2 font-display text-3xl font-bold', k.tone)}>{k.value}</p>
            </Card>
          ))}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant={tab === 'incidents' ? 'primary' : 'secondary'}
          size="sm"
          leftIcon={<ShieldAlert className="h-3.5 w-3.5" />}
          onClick={() => setTab('incidents')}
        >
          Incidents ({alerts.length})
        </Button>
        <Button
          variant={tab === 'audit' ? 'primary' : 'secondary'}
          size="sm"
          leftIcon={<ClipboardList className="h-3.5 w-3.5" />}
          onClick={() => setTab('audit')}
        >
          Security Audit Log ({auditLogs.length})
        </Button>
      </div>

      {tab === 'incidents' ? (
        <Card padding="none">
          <div className="flex flex-wrap items-center gap-3 border-b border-[#39414D]/60 p-4">
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter incident status"
              className="rounded-lg border border-[#39414D] bg-[#121519] px-3 py-2 text-xs text-[#D6DFE8]"
            >
              <option value="">All Statuses</option>
              <option value="open">Open</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="resolved">Resolved</option>
            </select>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter incident severity"
              className="rounded-lg border border-[#39414D] bg-[#121519] px-3 py-2 text-xs text-[#D6DFE8]"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          {loading && alerts.length === 0 ? (
            <div className="flex items-center justify-center gap-3 py-14 text-sm text-[#94A3B8]">
              <LoadingSpinner size="md" label="Loading incidents" />
              <span>Loading incidents…</span>
            </div>
          ) : error ? (
            <div className="p-6 text-sm text-[#FCA5A5]">{error}</div>
          ) : alerts.length === 0 ? (
            <div className="px-6 py-14 text-center">
              <ShieldCheck className="mx-auto mb-3 h-8 w-8 text-[#22C55E]" />
              <p className="font-display text-base font-medium text-[#F5F7FA]">No matching incidents</p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[780px] text-left text-xs">
                <thead className="border-b border-[#39414D]/70 bg-[#1A1E24]/70 text-[10px] uppercase tracking-[0.16em] text-[#8995A5]">
                  <tr>
                    <th className="px-4 py-3">Time</th>
                    <th className="px-4 py-3">Incident</th>
                    <th className="px-4 py-3">User</th>
                    <th className="px-4 py-3">Severity</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#39414D]/50">
                  {alerts.map((a) => (
                    <tr key={a.id} className="hover:bg-[#242A31]/50">
                      <td className="px-4 py-3 whitespace-nowrap text-[#94A3B8]">
                        {new Date(a.created_at).toLocaleString()}
                      </td>
                      <td className="px-4 py-3">
                        <p className="font-semibold text-[#F5F7FA]">{a.title}</p>
                        <p className="font-mono text-[10px] text-[#8995A5]">{a.alert_type}</p>
                      </td>
                      <td className="px-4 py-3 text-[#D6DFE8]">
                        {a.user_email || <span className="text-[#8995A5]">Unauthenticated</span>}
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={cn(
                            'rounded border px-2 py-0.5 text-[10px] font-semibold uppercase',
                            severityBadge(a.severity),
                          )}
                        >
                          {a.severity}
                        </span>
                      </td>
                      <td className="px-4 py-3 uppercase text-[#D6DFE8]">{a.status}</td>
                      <td className="px-4 py-3 text-right">
                        <div className="flex justify-end gap-1.5">
                          <Button
                            variant="ghost"
                            size="sm"
                            leftIcon={<Eye className="h-3.5 w-3.5" />}
                            onClick={() => setSelected(a)}
                          >
                            View
                          </Button>
                          {a.status === 'open' && (
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => setConfirmAction({ alert: a, action: 'acknowledge' })}
                            >
                              Acknowledge
                            </Button>
                          )}
                          {a.status !== 'resolved' && (
                            <Button
                              variant="secondary"
                              size="sm"
                              leftIcon={<CheckCircle2 className="h-3.5 w-3.5" />}
                              onClick={() => setConfirmAction({ alert: a, action: 'resolve' })}
                            >
                              Resolve
                            </Button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      ) : (
        <Card padding="none">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] text-left text-xs">
              <thead className="border-b border-[#39414D]/70 bg-[#1A1E24]/70 text-[10px] uppercase tracking-[0.16em] text-[#8995A5]">
                <tr>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Action</th>
                  <th className="px-4 py-3">Target</th>
                  <th className="px-4 py-3">Outcome</th>
                  <th className="px-4 py-3">Metadata</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#39414D]/50">
                {auditLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-[#242A31]/40">
                    <td className="px-4 py-3 whitespace-nowrap text-[#94A3B8]">
                      {new Date(log.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 font-mono text-[#D6DFE8]">{log.action_type}</td>
                    <td className="px-4 py-3 font-mono text-[#94A3B8]">{log.target_resource}</td>
                    <td className="px-4 py-3 uppercase text-[#D6DFE8]">{log.outcome}</td>
                    <td className="px-4 py-3 font-mono text-[10px] text-[#8995A5]">
                      {JSON.stringify(log.metadata_json)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      <Modal
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={selected?.title || 'Incident Detail'}
        description={selected ? `ID: ${selected.id}` : ''}
      >
        {selected && (
          <div className="space-y-3 text-xs text-[#94A3B8]">
            <p className="leading-relaxed text-[#F5F7FA]">{selected.description}</p>
            <div className="grid grid-cols-2 gap-3 rounded-xl border border-[#39414D]/70 bg-[#121519]/75 p-3">
              <div>
                <p className="text-[10px] uppercase text-[#8995A5]">Affected User</p>
                <p className="mt-1 text-[#D6DFE8]">{selected.user_email || 'Unauthenticated'}</p>
              </div>
              <div>
                <p className="text-[10px] uppercase text-[#8995A5]">Linked Login Event</p>
                <p className="mt-1 truncate font-mono text-[10px] text-[#D6DFE8]">
                  {selected.login_event_id || '—'}
                </p>
              </div>
              <div>
                <p className="text-[10px] uppercase text-[#8995A5]">Linked Assessment</p>
                <p className="mt-1 truncate font-mono text-[10px] text-[#D6DFE8]">
                  {selected.assessment_id || '—'}
                </p>
              </div>
              <div>
                <p className="text-[10px] uppercase text-[#8995A5]">Dedup Key</p>
                <p className="mt-1 truncate font-mono text-[10px] text-[#8995A5]">
                  {selected.deduplication_key.slice(0, 16)}…
                </p>
              </div>
            </div>
            <div className="pt-1">
              <AiExplainButton targetType="alert" targetId={selected.id} />
            </div>
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(confirmAction)}
        onClose={() => setConfirmAction(null)}
        title={
          confirmAction?.action === 'resolve'
            ? 'Confirm Incident Resolution'
            : 'Confirm Acknowledgement'
        }
        description="This administrative action is written permanently to the security audit log."
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setConfirmAction(null)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              loading={acting}
              onClick={() => void executeAction()}
            >
              Confirm {confirmAction?.action === 'resolve' ? 'Resolve' : 'Acknowledge'}
            </Button>
          </>
        }
      >
        <p className="text-sm text-[#94A3B8]">
          Incident: <span className="font-medium text-[#F5F7FA]">{confirmAction?.alert.title}</span>
        </p>
      </Modal>
    </div>
  );
}
