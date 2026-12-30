import { useEffect, useState } from 'react';
import { Link, Outlet, useLocation } from 'react-router-dom';
import { ChevronRight, Cpu, Menu, Radio, Server } from 'lucide-react';
import { NotificationBell, Sidebar, StatusIndicator, UserMenu } from '../components';
import { useAuth } from '../contexts/AuthContext';
import { useSecuritySocket } from '../contexts/WebSocketContext';
import { useBackendStatus } from '../hooks/useBackendStatus';
import { fetchAdminMlStatus } from '../services/api';

const ROUTE_TITLES: Record<string, { label: string; section?: string }> = {
  '/dashboard': { label: 'Security Overview' },
  '/activity': { label: 'Login Activity' },
  '/anomalies': { label: 'Anomaly Detection' },
  '/alerts': { label: 'Security Alerts' },
  '/notifications': { label: 'Notifications' },
  '/devices': { label: 'Known Devices' },
  '/threat-map': { label: 'Threat Map' },
  '/assistant': { label: 'ZORO AI Analyst' },
  '/reports': { label: 'Report Center' },
  '/settings': { label: 'Account Settings' },
  '/admin': { label: 'User Management', section: 'Admin' },
  '/admin/activity': { label: 'Global Login Activity', section: 'Admin' },
  '/admin/alerts': { label: 'Incident Alerts', section: 'Admin' },
  '/admin/analytics': { label: 'Advanced Analytics', section: 'Admin' },
  '/admin/simulator': { label: 'Security Simulator', section: 'Admin' },
  '/admin/ml': { label: 'ML Model Monitor', section: 'Admin' },
  '/admin/system': { label: 'System Health', section: 'Admin' },
};

export function DashboardLayout() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [mlAvailable, setMlAvailable] = useState<boolean | null>(null);
  const { isAdmin } = useAuth();
  const { connectionState } = useSecuritySocket();
  const { connected, loading } = useBackendStatus(true);
  const location = useLocation();

  useEffect(() => {
    if (!isAdmin) {
      setMlAvailable(null);
      return;
    }
    const controller = new AbortController();
    fetchAdminMlStatus(controller.signal)
      .then((res) => setMlAvailable(res.available))
      .catch(() => {
        if (!controller.signal.aborted) setMlAvailable(false);
      });
    return () => controller.abort();
  }, [isAdmin]);

  const routeMeta = ROUTE_TITLES[location.pathname] ?? { label: 'Workspace' };

  return (
    <div className="flex min-h-screen bg-[#121519]">
      <Sidebar
        collapsed={collapsed}
        onToggleCollapse={() => setCollapsed((prev) => !prev)}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-3 border-b border-[#39414D]/70 bg-[#121519]/90 px-4 backdrop-blur-xl sm:px-6 lg:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open sidebar navigation"
              className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#39414D] bg-[#1A1E24] text-[#D6DFE8] lg:hidden"
            >
              <Menu className="h-4.5 w-4.5" />
            </button>

            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-[11px] text-[#8995A5]">
                <Link to="/dashboard" className="hidden font-display font-semibold tracking-[0.1em] text-[#D6DFE8] hover:text-[#F5F7FA] sm:inline">
                  ZORO SENTINEL
                </Link>
                {routeMeta.section && (
                  <>
                    <ChevronRight className="hidden h-3 w-3 sm:inline" />
                    <span className="hidden sm:inline">{routeMeta.section}</span>
                  </>
                )}
                <ChevronRight className="hidden h-3 w-3 sm:inline" />
                <span className="truncate font-medium text-[#F5F7FA]">{routeMeta.label}</span>
              </div>
              <p className="hidden truncate text-[10px] font-medium text-[#8995A5] sm:block">
                Unauthorized Access &amp; Login Anomaly Detector
              </p>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2 sm:gap-2.5">
            <div className="hidden md:flex items-center gap-2">
              <StatusIndicator
                tone={loading ? 'checking' : connected ? 'success' : 'critical'}
                label={loading ? 'API…' : connected ? 'API Online' : 'API Offline'}
                pulse={connected}
              />
              {connectionState === 'connected' && (
                <span className="inline-flex items-center gap-1 rounded-full border border-[#22C55E]/35 bg-[#22C55E]/10 px-2.5 py-1 text-[11px] font-medium text-[#86EFAC]">
                  <Radio className="h-3 w-3" />
                  Live
                </span>
              )}
              {isAdmin && mlAvailable !== null && (
                <Link
                  to="/admin/ml"
                  title="ML Model Monitor"
                  className="inline-flex items-center gap-1.5 rounded-full border border-[#39414D] bg-[#1A1E24] px-2.5 py-1 text-[11px] font-medium text-[#D6DFE8] hover:border-[#8995A5]"
                >
                  <Cpu className="h-3 w-3 text-[#8995A5]" />
                  <span>{mlAvailable ? 'ML Active' : 'Rules Fallback'}</span>
                </Link>
              )}
              {isAdmin && (
                <Link
                  to="/admin/system"
                  aria-label="System Health"
                  title="System Health"
                  className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[#39414D] bg-[#1A1E24] text-[#8995A5] hover:border-[#8995A5] hover:text-[#F5F7FA]"
                >
                  <Server className="h-3.5 w-3.5" />
                </Link>
              )}
            </div>

            <NotificationBell />

            <UserMenu />
          </div>
        </header>

        <main className="flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <div className="mx-auto max-w-7xl">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
