import { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import { Activity, Bell, ChevronDown, Cpu, Laptop, LogOut, Radar, Server, Settings, Shield, ShieldAlert, Siren, Users } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { useToast } from './Toast';
import { cn } from '../utils/cn';

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'ZS';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export function UserMenu() {
  const { user, isAdmin, logout } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const handleClickOutside = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const handleEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', handleClickOutside);
    window.addEventListener('keydown', handleEscape);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      window.removeEventListener('keydown', handleEscape);
    };
  }, [open]);

  if (!user) return null;

  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      await logout();
      setOpen(false);
      showToast({
        variant: 'success',
        title: 'Signed Out',
        description: 'Your session has been revoked and authentication cookies cleared.',
      });
      navigate('/login', { replace: true });
    } catch {
      showToast({
        variant: 'critical',
        title: 'Logout Issue',
        description: 'Local session cleared. Please verify connectivity if needed.',
      });
      navigate('/login', { replace: true });
    } finally {
      setLoggingOut(false);
    }
  };

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        aria-expanded={open}
        aria-haspopup="menu"
        className="inline-flex items-center gap-2.5 rounded-xl border border-[#39414D] bg-[#1A1E24] px-2.5 py-1.5 text-left transition-colors hover:border-[#8995A5]"
      >
        <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-[#242A31] text-xs font-semibold text-[#D6DFE8] border border-[#39414D]">
          {getInitials(user.full_name)}
        </span>
        <span className="hidden flex-col leading-tight sm:flex">
          <span className="max-w-[130px] truncate text-xs font-medium text-[#F5F7FA]">
            {user.full_name}
          </span>
          <span className="text-[10px] uppercase tracking-[0.14em] text-[#8995A5]">
            {user.role}
          </span>
        </span>
        <ChevronDown
          className={cn(
            'h-3.5 w-3.5 text-[#8995A5] transition-transform duration-150',
            open && 'rotate-180',
          )}
        />
      </button>

      <AnimatePresence>
        {open && (
          <motion.div
            role="menu"
            initial={{ opacity: 0, y: 6, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 4, scale: 0.98 }}
            transition={{ duration: 0.14 }}
            className="surface-titanium absolute right-0 mt-2 w-60 rounded-xl p-1.5 shadow-2xl"
          >
            <div className="border-b border-[#39414D]/70 px-3 py-2.5">
              <p className="truncate text-sm font-medium text-[#F5F7FA]">{user.full_name}</p>
              <p className="truncate text-xs text-[#94A3B8]">{user.email}</p>
              <span className="mt-2 inline-flex items-center gap-1 rounded border border-[#39414D] bg-[#121519] px-2 py-0.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-[#D6DFE8]">
                <Shield className="h-3 w-3 text-[#8995A5]" />
                Role: {user.role}
              </span>
            </div>

            <div className="py-1">
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setOpen(false);
                  navigate('/activity');
                }}
                className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[#D6DFE8] transition-colors hover:bg-[#242A31]"
              >
                <Activity className="h-4 w-4 text-[#8995A5]" />
                Login Activity
              </button>

              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setOpen(false);
                  navigate('/anomalies');
                }}
                className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[#D6DFE8] transition-colors hover:bg-[#242A31]"
              >
                <ShieldAlert className="h-4 w-4 text-[#8995A5]" />
                Anomaly Detection
              </button>

              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setOpen(false);
                  navigate('/alerts');
                }}
                className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[#D6DFE8] transition-colors hover:bg-[#242A31]"
              >
                <Siren className="h-4 w-4 text-[#8995A5]" />
                Security Alerts
              </button>

              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setOpen(false);
                  navigate('/notifications');
                }}
                className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[#D6DFE8] transition-colors hover:bg-[#242A31]"
              >
                <Bell className="h-4 w-4 text-[#8995A5]" />
                Notifications
              </button>

              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setOpen(false);
                  navigate('/devices');
                }}
                className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[#D6DFE8] transition-colors hover:bg-[#242A31]"
              >
                <Laptop className="h-4 w-4 text-[#8995A5]" />
                Known Devices
              </button>

              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setOpen(false);
                  navigate('/settings');
                }}
                className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[#D6DFE8] transition-colors hover:bg-[#242A31]"
              >
                <Settings className="h-4 w-4 text-[#8995A5]" />
                Account &amp; Sessions
              </button>

              {isAdmin && (
                <>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setOpen(false);
                      navigate('/admin/activity');
                    }}
                    className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[#D6DFE8] transition-colors hover:bg-[#242A31]"
                  >
                    <Radar className="h-4 w-4 text-[#8995A5]" />
                    Admin Telemetry
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setOpen(false);
                      navigate('/admin/alerts');
                    }}
                    className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[#D6DFE8] transition-colors hover:bg-[#242A31]"
                  >
                    <Siren className="h-4 w-4 text-[#8995A5]" />
                    Incident Alerts
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setOpen(false);
                      navigate('/admin/ml');
                    }}
                    className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[#D6DFE8] transition-colors hover:bg-[#242A31]"
                  >
                    <Cpu className="h-4 w-4 text-[#8995A5]" />
                    ML Model Monitor
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setOpen(false);
                      navigate('/admin/system');
                    }}
                    className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[#D6DFE8] transition-colors hover:bg-[#242A31]"
                  >
                    <Server className="h-4 w-4 text-[#8995A5]" />
                    System Health
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setOpen(false);
                      navigate('/admin');
                    }}
                    className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[#D6DFE8] transition-colors hover:bg-[#242A31]"
                  >
                    <Users className="h-4 w-4 text-[#8995A5]" />
                    Admin User Control
                  </button>
                </>
              )}
            </div>

            <div className="border-t border-[#39414D]/70 pt-1">
              <button
                type="button"
                role="menuitem"
                disabled={loggingOut}
                onClick={() => void handleLogout()}
                className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium text-[#FCA5A5] transition-colors hover:bg-[#EF4444]/15 disabled:opacity-50"
              >
                <LogOut className="h-4 w-4" />
                {loggingOut ? 'Signing out…' : 'Sign Out'}
              </button>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
