import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Shield, Users } from 'lucide-react';
import { Button, Card, LoadingSpinner, StatusIndicator, useToast } from '../components';
import { useAuth } from '../contexts/AuthContext';
import {
  extractApiErrorMessage,
  fetchAdminUsers,
  updateAdminUserStatus,
} from '../services/api';
import type { User } from '../types/auth';

function formatTimestamp(iso: string | null): string {
  if (!iso) return 'Never';
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString();
}

export function AdminUsersPage() {
  const { user: currentUser } = useAuth();
  const { showToast } = useToast();

  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [updatingId, setUpdatingId] = useState<string | null>(null);

  const loadUsers = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchAdminUsers(signal);
      setUsers(data.users);
    } catch (err) {
      if (signal?.aborted) return;
      setError(extractApiErrorMessage(err));
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadUsers(controller.signal);
    return () => controller.abort();
  }, [loadUsers]);

  const handleToggleStatus = async (target: User) => {
    setUpdatingId(target.id);
    try {
      const updated = await updateAdminUserStatus(target.id, !target.is_active);
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      showToast({
        variant: 'success',
        title: updated.is_active ? 'Account Activated' : 'Account Deactivated',
        description: updated.is_active
          ? `${updated.email} can now sign in again.`
          : `${updated.email} was deactivated and all active sessions were revoked.`,
      });
    } catch (err) {
      showToast({
        variant: 'critical',
        title: 'Status Update Failed',
        description: extractApiErrorMessage(err),
      });
    } finally {
      setUpdatingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              Administrator RBAC Console
            </p>
            <h1 className="mt-1 font-display text-2xl font-semibold text-[#F5F7FA]">
              User Access Management
            </h1>
            <p className="mt-1 text-sm text-[#94A3B8]">
              Backend-enforced admin control for reviewing accounts and toggling activation status.
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            loading={loading}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => void loadUsers()}
          >
            Refresh Accounts
          </Button>
        </div>
      </Card>

      <Card
        padding="none"
        header={
          <div className="flex items-center gap-2.5">
            <Users className="h-4.5 w-4.5 text-[#D6DFE8]" />
            <h2 className="font-display text-base font-semibold text-[#F5F7FA]">
              Registered Accounts ({users.length})
            </h2>
          </div>
        }
      >
        <div className="overflow-x-auto">
          {loading && users.length === 0 ? (
            <div className="flex items-center gap-3 p-6 text-sm text-[#94A3B8]">
              <LoadingSpinner size="sm" label="Loading accounts" />
              <span>Loading accounts…</span>
            </div>
          ) : error ? (
            <div className="p-6 text-xs text-[#FCA5A5]">{error}</div>
          ) : (
            <table className="w-full min-w-[680px] border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-[#39414D]/70 bg-[#121519]/50 text-[11px] font-semibold uppercase tracking-[0.14em] text-[#8995A5]">
                  <th className="px-6 py-3.5">Account</th>
                  <th className="px-4 py-3.5">Role</th>
                  <th className="px-4 py-3.5">Status</th>
                  <th className="px-4 py-3.5">Last Login</th>
                  <th className="px-6 py-3.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#39414D]/50">
                {users.map((item) => {
                  const isSelf = item.id === currentUser?.id;
                  return (
                    <tr key={item.id} className="transition-colors hover:bg-[#121519]/35">
                      <td className="px-6 py-4">
                        <p className="font-medium text-[#F5F7FA]">
                          {item.full_name}
                          {isSelf && (
                            <span className="ml-2 text-[10px] uppercase tracking-[0.14em] text-[#8995A5]">
                              (You)
                            </span>
                          )}
                        </p>
                        <p className="text-xs text-[#94A3B8]">{item.email}</p>
                      </td>
                      <td className="px-4 py-4">
                        <span className="inline-flex items-center gap-1 rounded border border-[#39414D] bg-[#121519] px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-[#D6DFE8]">
                          <Shield className="h-3 w-3 text-[#8995A5]" />
                          {item.role}
                        </span>
                      </td>
                      <td className="px-4 py-4">
                        <StatusIndicator
                          tone={item.is_active ? 'success' : 'critical'}
                          label={item.is_active ? 'Active' : 'Disabled'}
                        />
                      </td>
                      <td className="px-4 py-4 text-xs text-[#94A3B8]">
                        {formatTimestamp(item.last_login_at)}
                      </td>
                      <td className="px-6 py-4 text-right">
                        <Button
                          variant={item.is_active ? 'danger' : 'secondary'}
                          size="sm"
                          disabled={isSelf}
                          loading={updatingId === item.id}
                          onClick={() => void handleToggleStatus(item)}
                        >
                          {item.is_active ? 'Deactivate' : 'Activate'}
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </Card>
    </div>
  );
}
