import { Link, NavLink } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import {
  Activity,
  BarChart3,
  Bell,
  Bot,
  Cpu,
  FileText,
  FlaskConical,
  Globe,
  Laptop,
  LayoutDashboard,
  PanelLeftClose,
  PanelLeftOpen,
  Server,
  Settings,
  ShieldAlert,
  Siren,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { ZoroLogo } from './ZoroLogo';
import { cn } from '../utils/cn';

interface SidebarProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

interface NavEntry {
  label: string;
  to: string;
  icon: typeof LayoutDashboard;
  end?: boolean;
}

export function Sidebar({
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const { isAdmin } = useAuth();

  const items: NavEntry[] = isAdmin
    ? [
        { label: 'Security Overview', to: '/dashboard', icon: LayoutDashboard, end: true },
        { label: 'Global Login Activity', to: '/admin/activity', icon: Activity },
        { label: 'Anomaly Detection', to: '/anomalies', icon: ShieldAlert },
        { label: 'Incident Alerts', to: '/admin/alerts', icon: Siren },
        { label: 'Threat Map', to: '/threat-map', icon: Globe },
        { label: 'ZORO AI Analyst', to: '/assistant', icon: Bot },
        { label: 'Advanced Analytics', to: '/admin/analytics', icon: BarChart3 },
        { label: 'Security Simulator', to: '/admin/simulator', icon: FlaskConical },
        { label: 'Reports', to: '/reports', icon: FileText },
        { label: 'Notifications', to: '/notifications', icon: Bell },
        { label: 'ML Model Monitor', to: '/admin/ml', icon: Cpu },
        { label: 'User Management', to: '/admin', icon: Users, end: true },
        { label: 'System Health', to: '/admin/system', icon: Server },
        { label: 'Account Settings', to: '/settings', icon: Settings },
      ]
    : [
        { label: 'Security Overview', to: '/dashboard', icon: LayoutDashboard, end: true },
        { label: 'Login Activity', to: '/activity', icon: Activity },
        { label: 'Anomaly Detection', to: '/anomalies', icon: ShieldAlert },
        { label: 'Security Alerts', to: '/alerts', icon: Siren },
        { label: 'Known Devices', to: '/devices', icon: Laptop },
        { label: 'Threat Map', to: '/threat-map', icon: Globe },
        { label: 'ZORO AI Analyst', to: '/assistant', icon: Bot },
        { label: 'Reports', to: '/reports', icon: FileText },
        { label: 'Notifications', to: '/notifications', icon: Bell },
        { label: 'Account Settings', to: '/settings', icon: Settings },
      ];

  const renderInner = (isMobile: boolean) => {
    const mini = !isMobile && collapsed;
    return (
      <div className="flex h-full flex-col border-r border-[#39414D]/70 bg-[#1A1E24]">
        <div
          className={cn(
            'flex min-h-[4.5rem] items-center border-b border-[#39414D]/70 px-4 py-3',
            mini ? 'justify-center px-2' : 'justify-between gap-2',
          )}
        >
          <Link to="/" className="min-w-0 focus-visible:rounded-lg" onClick={onCloseMobile}>
            <ZoroLogo
              size="sm"
              showWordmark={!mini}
              showSubtitle={!mini}
              showTagline={!mini}
            />
          </Link>
          {isMobile && (
            <button
              type="button"
              onClick={onCloseMobile}
              aria-label="Close sidebar"
              className="shrink-0 rounded-lg p-1.5 text-[#8995A5] hover:bg-[#242A31] hover:text-[#F5F7FA]"
            >
              <X className="h-4.5 w-4.5" />
            </button>
          )}
        </div>

        <nav aria-label="Dashboard navigation" className="flex-1 space-y-1.5 overflow-y-auto px-2.5 py-5">
          {!mini && (
            <p className="px-3 pb-2 text-[10px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              {isAdmin ? 'Admin Console' : 'Security Console'}
            </p>
          )}

          {items.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                title={mini ? item.label : undefined}
                onClick={onCloseMobile}
                className={({ isActive }) =>
                  cn(
                    'flex items-center rounded-xl text-sm font-medium transition-colors',
                    mini ? 'justify-center p-2.5' : 'gap-3 px-3 py-2.5',
                    isActive
                      ? 'border border-[#39414D] bg-[#242A31] text-[#F5F7FA] shadow-[inset_0_1px_0_rgba(214,223,232,0.08)]'
                      : 'border border-transparent text-[#94A3B8] hover:bg-[#242A31]/60 hover:text-[#F5F7FA]',
                  )
                }
              >
                <Icon className="h-4 w-4 shrink-0 text-[#D6DFE8]" />
                {!mini && <span className="truncate">{item.label}</span>}
              </NavLink>
            );
          })}
        </nav>

        <div className="border-t border-[#39414D]/70 p-3">
          {!isMobile && (
            <button
              type="button"
              onClick={onToggleCollapse}
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              className={cn(
                'flex w-full items-center rounded-lg border border-[#39414D]/70 bg-[#121519]/70 text-xs text-[#94A3B8] transition-colors hover:border-[#8995A5]/60 hover:text-[#F5F7FA]',
                mini ? 'justify-center p-2' : 'justify-between px-3 py-2',
              )}
            >
              {!mini && <span>Collapse Sidebar</span>}
              {mini ? (
                <PanelLeftOpen className="h-4 w-4" />
              ) : (
                <PanelLeftClose className="h-4 w-4" />
              )}
            </button>
          )}
          {!mini && (
            <p className="mt-2.5 px-1 text-[10px] leading-relaxed text-[#8995A5]">
              {isAdmin ? 'Role: Administrator' : 'Role: Standard Operator'} &middot; Protected by
              HttpOnly sessions &amp; CSRF.
            </p>
          )}
        </div>
      </div>
    );
  };

  return (
    <>
      <aside
        className={cn(
          'hidden shrink-0 transition-[width] duration-200 lg:block',
          collapsed ? 'w-[72px]' : 'w-72',
        )}
      >
        {renderInner(false)}
      </aside>

      <AnimatePresence>
        {mobileOpen && (
          <div className="fixed inset-0 z-50 lg:hidden">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={onCloseMobile}
              className="absolute inset-0 bg-[#0A0C0F]/80 backdrop-blur-sm"
            />
            <motion.aside
              initial={{ x: -292 }}
              animate={{ x: 0 }}
              exit={{ x: -292 }}
              transition={{ duration: 0.22, ease: [0.16, 1, 0.3, 1] }}
              className="relative z-10 h-full w-72 shadow-2xl"
            >
              {renderInner(true)}
            </motion.aside>
          </div>
        )}
      </AnimatePresence>
    </>
  );
}
