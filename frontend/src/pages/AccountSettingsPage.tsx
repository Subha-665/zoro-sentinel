import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Copy,
  KeyRound,
  LogOut,
  RefreshCw,
  Shield,
  ShieldCheck,
  ShieldOff,
  Smartphone,
  Trash2,
  User,
} from 'lucide-react';
import {
  Button,
  Card,
  Input,
  LoadingSpinner,
  Modal,
  StatusIndicator,
  useToast,
} from '../components';
import { useAuth } from '../contexts/AuthContext';
import {
  confirmMfaEnrollment,
  disableMfaAccount,
  enrollMfa,
  extractApiErrorMessage,
  fetchActiveSessions,
  fetchMfaStatus,
  regenerateMfaRecoveryCodes,
  revokeAllSessions,
  revokeOtherSessions,
  revokeSession,
} from '../services/api';
import type { SessionItem } from '../types/auth';
import type { MfaEnrollResponse, MfaStatusResponse } from '../types/realtime';

function formatTimestamp(iso: string | null): string {
  if (!iso) return '—';
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString();
}

export function AccountSettingsPage() {
  const { user, logout } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();

  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [mfaStatus, setMfaStatus] = useState<MfaStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [pendingRevoke, setPendingRevoke] = useState<SessionItem | null>(null);
  const [bulkAction, setBulkAction] = useState<'other' | 'all' | null>(null);
  const [revoking, setRevoking] = useState(false);

  // MFA enrollment/management state (secrets held strictly in transient memory).
  const [enrollData, setEnrollData] = useState<MfaEnrollResponse | null>(null);
  const [enrollCode, setEnrollCode] = useState('');
  const [mfaBusy, setMfaBusy] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [mfaModalAction, setMfaModalAction] = useState<'disable' | 'regen' | null>(null);
  const [mfaActionCode, setMfaActionCode] = useState('');

  const loadData = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const [sessRes, mfaRes] = await Promise.all([
        fetchActiveSessions(signal),
        fetchMfaStatus(signal),
      ]);
      setSessions(sessRes.sessions);
      setMfaStatus(mfaRes);
    } catch (err) {
      if (signal?.aborted) return;
      setError(extractApiErrorMessage(err));
    } finally {
      if (!signal?.aborted) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadData(controller.signal);
    return () => controller.abort();
  }, [loadData]);

  const confirmRevoke = async () => {
    if (!pendingRevoke) return;
    setRevoking(true);
    try {
      await revokeSession(pendingRevoke.id);
      const wasCurrent = pendingRevoke.is_current;
      setPendingRevoke(null);
      if (wasCurrent) {
        await logout();
        showToast({
          variant: 'success',
          title: 'Current Session Revoked',
          description: 'You have been signed out securely.',
        });
        navigate('/login', { replace: true });
        return;
      }
      showToast({
        variant: 'success',
        title: 'Session Revoked',
        description: 'The selected session family has been invalidated.',
      });
      await loadData();
    } catch (err) {
      showToast({
        variant: 'critical',
        title: 'Revocation Failed',
        description: extractApiErrorMessage(err),
      });
    } finally {
      setRevoking(false);
    }
  };

  const confirmBulkRevoke = async () => {
    if (!bulkAction) return;
    setRevoking(true);
    try {
      if (bulkAction === 'other') {
        const res = await revokeOtherSessions();
        setBulkAction(null);
        showToast({
          variant: 'success',
          title: 'Other Sessions Revoked',
          description: res.message,
        });
        await loadData();
      } else {
        const res = await revokeAllSessions();
        setBulkAction(null);
        await logout();
        showToast({
          variant: 'success',
          title: 'All Sessions Revoked',
          description: res.message,
        });
        navigate('/login', { replace: true });
      }
    } catch (err) {
      showToast({
        variant: 'critical',
        title: 'Bulk Revocation Failed',
        description: extractApiErrorMessage(err),
      });
    } finally {
      setRevoking(false);
    }
  };

  const handleStartEnroll = async () => {
    setMfaBusy(true);
    try {
      const data = await enrollMfa();
      setEnrollData(data);
      setEnrollCode('');
    } catch (err) {
      showToast({
        variant: 'critical',
        title: 'MFA Setup Failed',
        description: extractApiErrorMessage(err),
      });
    } finally {
      setMfaBusy(false);
    }
  };

  const handleConfirmEnroll = async () => {
    if (enrollCode.trim().length < 6) {
      showToast({
        variant: 'warning',
        title: 'Code Required',
        description: 'Enter the 6-digit code shown in your authenticator app.',
      });
      return;
    }
    setMfaBusy(true);
    try {
      const res = await confirmMfaEnrollment(enrollCode.trim());
      setEnrollData(null);
      setEnrollCode('');
      setRecoveryCodes(res.recovery_codes);
      showToast({
        variant: 'success',
        title: 'Two-Factor Authentication Enabled',
        description: 'Save your one-time recovery codes now.',
      });
      await loadData();
    } catch (err) {
      showToast({
        variant: 'critical',
        title: 'Verification Failed',
        description: extractApiErrorMessage(err),
      });
    } finally {
      setMfaBusy(false);
    }
  };

  const handleMfaModalSubmit = async () => {
    if (mfaActionCode.trim().length < 6) return;
    setMfaBusy(true);
    try {
      if (mfaModalAction === 'disable') {
        await disableMfaAccount(mfaActionCode.trim());
        showToast({
          variant: 'success',
          title: 'MFA Disabled',
          description: 'Two-factor authentication has been removed from your account.',
        });
      } else if (mfaModalAction === 'regen') {
        const res = await regenerateMfaRecoveryCodes(mfaActionCode.trim());
        setRecoveryCodes(res.recovery_codes);
        showToast({
          variant: 'success',
          title: 'Recovery Codes Regenerated',
          description: 'Previous recovery codes are now invalid.',
        });
      }
      setMfaModalAction(null);
      setMfaActionCode('');
      await loadData();
    } catch (err) {
      showToast({
        variant: 'critical',
        title: 'MFA Action Failed',
        description: extractApiErrorMessage(err),
      });
    } finally {
      setMfaBusy(false);
    }
  };

  const copyCodes = async () => {
    if (!recoveryCodes) return;
    try {
      await navigator.clipboard.writeText(recoveryCodes.join('\n'));
      showToast({ variant: 'success', title: 'Copied', description: 'Recovery codes copied.' });
    } catch {
      showToast({ variant: 'warning', title: 'Copy Failed', description: 'Select codes manually.' });
    }
  };

  if (!user) return null;

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              Account, MFA &amp; Session Security
            </p>
            <h1 className="mt-1 font-display text-2xl font-semibold text-[#F5F7FA]">
              Account Settings
            </h1>
            <p className="mt-1 text-sm text-[#94A3B8]">
              Manage your identity profile, TOTP multi-factor authentication, and active sessions.
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            loading={loading}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => void loadData()}
          >
            Refresh
          </Button>
        </div>
      </Card>

      {/* Profile Overview */}
      <Card
        padding="md"
        header={
          <div className="flex items-center gap-2.5">
            <User className="h-4.5 w-4.5 text-[#D6DFE8]" />
            <h2 className="font-display text-base font-semibold text-[#F5F7FA]">Profile Details</h2>
          </div>
        }
      >
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 text-sm">
          <div className="rounded-xl border border-[#39414D]/75 bg-[#121519]/75 p-4">
            <p className="text-[11px] uppercase tracking-[0.16em] text-[#8995A5]">Full Name</p>
            <p className="mt-1.5 font-medium text-[#F5F7FA]">{user.full_name}</p>
          </div>
          <div className="rounded-xl border border-[#39414D]/75 bg-[#121519]/75 p-4">
            <p className="text-[11px] uppercase tracking-[0.16em] text-[#8995A5]">Email Address</p>
            <p className="mt-1.5 font-medium text-[#F5F7FA]">{user.email}</p>
          </div>
          <div className="rounded-xl border border-[#39414D]/75 bg-[#121519]/75 p-4">
            <p className="text-[11px] uppercase tracking-[0.16em] text-[#8995A5]">Role &amp; Status</p>
            <div className="mt-1.5 flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1 rounded border border-[#39414D] bg-[#242A31] px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-[#D6DFE8]">
                <Shield className="h-3 w-3 text-[#8995A5]" />
                {user.role}
              </span>
              <StatusIndicator
                tone={user.is_active ? 'success' : 'critical'}
                label={user.is_active ? 'Active' : 'Disabled'}
              />
            </div>
          </div>
          <div className="rounded-xl border border-[#39414D]/75 bg-[#121519]/75 p-4">
            <p className="text-[11px] uppercase tracking-[0.16em] text-[#8995A5]">Account Created</p>
            <p className="mt-1.5 text-xs font-medium text-[#D6DFE8]">
              {formatTimestamp(user.created_at)}
            </p>
          </div>
          <div className="rounded-xl border border-[#39414D]/75 bg-[#121519]/75 p-4">
            <p className="text-[11px] uppercase tracking-[0.16em] text-[#8995A5]">Last Sign-In</p>
            <p className="mt-1.5 text-xs font-medium text-[#D6DFE8]">
              {formatTimestamp(user.last_login_at)}
            </p>
          </div>
          <div className="rounded-xl border border-[#39414D]/75 bg-[#121519]/75 p-4">
            <p className="text-[11px] uppercase tracking-[0.16em] text-[#8995A5]">Account ID</p>
            <p className="mt-1.5 truncate font-mono text-xs text-[#94A3B8]">{user.id}</p>
          </div>
        </div>
      </Card>

      {/* Optional TOTP MFA */}
      <Card
        padding="md"
        header={
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Smartphone className="h-4.5 w-4.5 text-[#D6DFE8]" />
              <h2 className="font-display text-base font-semibold text-[#F5F7FA]">
                Two-Factor Authentication (TOTP)
              </h2>
            </div>
            <StatusIndicator
              tone={mfaStatus?.enabled ? 'success' : 'warning'}
              label={mfaStatus?.enabled ? 'Enabled' : 'Not Enrolled'}
            />
          </div>
        }
      >
        {mfaStatus?.enabled ? (
          <div className="space-y-4">
            <div className="flex flex-col justify-between gap-4 rounded-xl border border-[#22C55E]/30 bg-[#22C55E]/10 p-4 sm:flex-row sm:items-center">
              <div className="space-y-1">
                <p className="flex items-center gap-2 text-sm font-medium text-[#86EFAC]">
                  <ShieldCheck className="h-4 w-4" />
                  TOTP MFA is protecting sign-ins
                </p>
                <p className="text-xs text-[#D6DFE8]">
                  Enrolled: {formatTimestamp(mfaStatus.enrolled_at)} &middot; Unused recovery codes:{' '}
                  <span className="font-semibold text-[#F5F7FA]">
                    {mfaStatus.recovery_codes_remaining}
                  </span>
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    setMfaActionCode('');
                    setMfaModalAction('regen');
                  }}
                >
                  Regenerate Codes
                </Button>
                <Button
                  variant="danger"
                  size="sm"
                  leftIcon={<ShieldOff className="h-3.5 w-3.5" />}
                  onClick={() => {
                    setMfaActionCode('');
                    setMfaModalAction('disable');
                  }}
                >
                  Disable MFA
                </Button>
              </div>
            </div>
          </div>
        ) : enrollData ? (
          <div className="grid gap-6 md:grid-cols-[200px_1fr] items-start">
            <div className="rounded-xl border border-[#39414D] bg-white p-3">
              <img
                src={enrollData.qr_code_svg}
                alt="Locally generated TOTP QR code"
                className="mx-auto h-40 w-40"
              />
            </div>
            <div className="space-y-4">
              <p className="text-xs leading-relaxed text-[#94A3B8]">
                Scan this locally generated QR code with your authenticator app (e.g., Aegis, 2FAS,
                Google Authenticator, or 1Password). Zero data is sent to external servers.
              </p>
              <div className="rounded-lg border border-[#39414D] bg-[#121519] p-3">
                <p className="text-[10px] uppercase tracking-wide text-[#8995A5]">
                  Manual Setup Key
                </p>
                <p className="mt-1 break-all font-mono text-xs text-[#F5F7FA]">
                  {enrollData.secret}
                </p>
              </div>
              <div className="flex flex-wrap items-end gap-3">
                <div className="w-48">
                  <Input
                    label="6-Digit Verification Code"
                    type="text"
                    placeholder="123456"
                    value={enrollCode}
                    onChange={(e) => setEnrollCode(e.target.value)}
                  />
                </div>
                <Button
                  variant="primary"
                  size="md"
                  loading={mfaBusy}
                  onClick={() => void handleConfirmEnroll()}
                >
                  Verify &amp; Enable
                </Button>
                <Button variant="ghost" size="md" onClick={() => setEnrollData(null)}>
                  Cancel
                </Button>
              </div>
            </div>
          </div>
        ) : (
          <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
            <p className="max-w-2xl text-xs leading-relaxed text-[#94A3B8]">
              Add an optional TOTP authenticator app for stronger protection against unauthorized
              access. Secrets are encrypted at rest with Fernet, replay-checked, and backed by 10
              single-use SHA-256 hashed recovery codes.
            </p>
            <Button
              variant="primary"
              size="sm"
              loading={mfaBusy}
              leftIcon={<ShieldCheck className="h-3.5 w-3.5" />}
              onClick={() => void handleStartEnroll()}
            >
              Enable TOTP MFA
            </Button>
          </div>
        )}
      </Card>

      {/* Active Sessions */}
      <Card
        padding="none"
        header={
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <KeyRound className="h-4.5 w-4.5 text-[#D6DFE8]" />
              <h2 className="font-display text-base font-semibold text-[#F5F7FA]">
                Active Sessions ({sessions.length})
              </h2>
            </div>
            <div className="flex flex-wrap gap-2">
              {sessions.length > 1 && (
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => setBulkAction('other')}
                >
                  Revoke Other Sessions
                </Button>
              )}
              {sessions.length > 0 && (
                <Button
                  variant="danger"
                  size="sm"
                  leftIcon={<LogOut className="h-3.5 w-3.5" />}
                  onClick={() => setBulkAction('all')}
                >
                  Revoke All
                </Button>
              )}
            </div>
          </div>
        }
      >
        <div className="p-6">
          {loading && sessions.length === 0 ? (
            <div className="flex items-center gap-3 py-6 text-sm text-[#94A3B8]">
              <LoadingSpinner size="sm" label="Loading sessions" />
              <span>Loading active sessions…</span>
            </div>
          ) : error ? (
            <div className="rounded-xl border border-[#EF4444]/40 bg-[#EF4444]/10 p-4 text-xs text-[#FCA5A5]">
              {error}
            </div>
          ) : sessions.length === 0 ? (
            <p className="text-sm text-[#94A3B8]">No active sessions found.</p>
          ) : (
            <div className="space-y-3">
              {sessions.map((session) => (
                <div
                  key={session.id}
                  className="flex flex-col justify-between gap-4 rounded-xl border border-[#39414D]/75 bg-[#121519]/70 p-4 sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs text-[#D6DFE8]">
                        {session.id.slice(0, 8)}…{session.id.slice(-6)}
                      </span>
                      {session.is_current && (
                        <StatusIndicator tone="success" label="Current Session" pulse />
                      )}
                    </div>
                    <p className="text-xs text-[#94A3B8]">
                      Issued:{' '}
                      <span className="text-[#D6DFE8]">{formatTimestamp(session.created_at)}</span>{' '}
                      &middot; Expires:{' '}
                      <span className="text-[#D6DFE8]">{formatTimestamp(session.expires_at)}</span>
                    </p>
                  </div>

                  <Button
                    variant="danger"
                    size="sm"
                    leftIcon={<Trash2 className="h-3.5 w-3.5" />}
                    onClick={() => setPendingRevoke(session)}
                  >
                    Revoke
                  </Button>
                </div>
              ))}
            </div>
          )}
        </div>
      </Card>

      {/* Single Session Revoke Modal */}
      <Modal
        open={Boolean(pendingRevoke)}
        onClose={() => setPendingRevoke(null)}
        title="Revoke Authentication Session"
        description={
          pendingRevoke?.is_current
            ? 'This is your current session. Revoking it will sign you out immediately.'
            : 'The selected session family will be permanently invalidated.'
        }
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setPendingRevoke(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              size="sm"
              loading={revoking}
              onClick={() => void confirmRevoke()}
            >
              Confirm Revoke
            </Button>
          </>
        }
      >
        <p className="text-sm text-[#94A3B8]">
          Session ID:{' '}
          <span className="font-mono text-xs text-[#D6DFE8]">{pendingRevoke?.id}</span>
        </p>
      </Modal>

      {/* Bulk Session Revoke Modal */}
      <Modal
        open={Boolean(bulkAction)}
        onClose={() => setBulkAction(null)}
        title={bulkAction === 'all' ? 'Revoke All Active Sessions' : 'Revoke Other Sessions'}
        description={
          bulkAction === 'all'
            ? 'All sessions including this browser will be invalidated immediately and live WebSocket streams disconnected.'
            : 'Every other active session will be revoked while keeping this session signed in.'
        }
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setBulkAction(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              size="sm"
              loading={revoking}
              onClick={() => void confirmBulkRevoke()}
            >
              Confirm
            </Button>
          </>
        }
      >
        <p className="text-xs text-[#94A3B8]">
          This action is logged in the security audit trail.
        </p>
      </Modal>

      {/* Disable / Regenerate MFA Modal */}
      <Modal
        open={Boolean(mfaModalAction)}
        onClose={() => setMfaModalAction(null)}
        title={
          mfaModalAction === 'disable'
            ? 'Disable Two-Factor Authentication'
            : 'Regenerate Recovery Codes'
        }
        description="Verify with a current 6-digit TOTP code or an unused recovery code."
        footer={
          <>
            <Button variant="ghost" size="sm" onClick={() => setMfaModalAction(null)}>
              Cancel
            </Button>
            <Button
              variant={mfaModalAction === 'disable' ? 'danger' : 'primary'}
              size="sm"
              loading={mfaBusy}
              onClick={() => void handleMfaModalSubmit()}
            >
              {mfaModalAction === 'disable' ? 'Confirm Disable' : 'Regenerate'}
            </Button>
          </>
        }
      >
        <Input
          label="TOTP or Recovery Code"
          type="text"
          placeholder="123456 or XXXX-XXXX-XXXX"
          value={mfaActionCode}
          onChange={(e) => setMfaActionCode(e.target.value)}
        />
      </Modal>

      {/* One-time Recovery Codes Modal */}
      <Modal
        open={Boolean(recoveryCodes)}
        onClose={() => setRecoveryCodes(null)}
        title="Save Your One-Time Recovery Codes"
        description="These codes will never be shown again. Only SHA-256 hashes are stored."
        footer={
          <>
            <Button
              variant="secondary"
              size="sm"
              leftIcon={<Copy className="h-3.5 w-3.5" />}
              onClick={() => void copyCodes()}
            >
              Copy Codes
            </Button>
            <Button variant="primary" size="sm" onClick={() => setRecoveryCodes(null)}>
              I Saved Them
            </Button>
          </>
        }
      >
        <div className="grid grid-cols-2 gap-2 rounded-xl border border-[#39414D] bg-[#121519] p-4 font-mono text-xs text-[#F5F7FA]">
          {recoveryCodes?.map((c) => (
            <div key={c} className="rounded bg-[#1A1E24] px-2.5 py-1.5 text-center">
              {c}
            </div>
          ))}
        </div>
      </Modal>
    </div>
  );
}
