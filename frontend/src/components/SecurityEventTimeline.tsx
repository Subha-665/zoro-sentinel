import {
  CheckCircle2,
  Globe,
  KeyRound,
  LogOut,
  ShieldAlert,
  Smartphone,
  XCircle,
} from 'lucide-react';
import { StatusIndicator } from './StatusIndicator';
import type { LoginEventPublic } from '../types/activity';
import type { StatusTone } from '../types/ui';

interface SecurityEventTimelineProps {
  events: LoginEventPublic[];
  onSelectEvent?: (event: LoginEventPublic) => void;
  emptyMessage?: string;
}

function eventMeta(ev: LoginEventPublic): {
  icon: typeof CheckCircle2;
  color: string;
  title: string;
  description: string;
  tone: StatusTone;
  badge: string;
} {
  if (ev.event_type === 'logout') {
    return {
      icon: LogOut,
      color: 'text-[#8995A5]',
      title: 'Session Signed Out',
      description: `${ev.browser} · ${ev.operating_system}`,
      tone: 'neutral',
      badge: 'Logout',
    };
  }
  if (ev.event_type === 'session_revoked') {
    return {
      icon: KeyRound,
      color: 'text-[#D6DFE8]',
      title: 'Session Revoked',
      description: `Revoked from ${ev.ip_address}`,
      tone: 'neutral',
      badge: 'Revoked',
    };
  }
  if (ev.login_status === 'failed' || ev.login_status === 'rate_limited') {
    return {
      icon: ev.login_status === 'rate_limited' ? ShieldAlert : XCircle,
      color: ev.login_status === 'rate_limited' ? 'text-[#F59E0B]' : 'text-[#EF4444]',
      title:
        ev.login_status === 'rate_limited'
          ? 'Rate-Limited Login Attempt'
          : 'Failed Authentication Attempt',
      description: `${ev.browser} · ${ev.ip_address} (${ev.city}, ${ev.country})`,
      tone: ev.login_status === 'rate_limited' ? 'warning' : 'critical',
      badge: ev.risk_level ?? (ev.login_status === 'rate_limited' ? 'Limited' : 'Failed'),
    };
  }
  if (ev.risk_level === 'HIGH' || ev.risk_level === 'MEDIUM') {
    return {
      icon: ShieldAlert,
      color: ev.risk_level === 'HIGH' ? 'text-[#EF4444]' : 'text-[#F59E0B]',
      title: `${ev.risk_level === 'HIGH' ? 'High' : 'Medium'}-Risk Authentication Review`,
      description: `Successful login · ${ev.browser} · ${ev.ip_address}`,
      tone: ev.risk_level === 'HIGH' ? 'critical' : 'warning',
      badge: `${ev.risk_level} (${ev.risk_score?.toFixed(0) ?? 0})`,
    };
  }
  if (ev.is_new_device) {
    return {
      icon: Smartphone,
      color: 'text-[#F59E0B]',
      title: 'New Advisory Device Recognized',
      description: `${ev.browser} · ${ev.operating_system} (${ev.device_type})`,
      tone: 'warning',
      badge: 'New Device',
    };
  }
  if (ev.is_new_ip) {
    return {
      icon: Globe,
      color: 'text-[#D6DFE8]',
      title: 'New IP Address Observed',
      description: `${ev.ip_address} · ${ev.city}, ${ev.country}`,
      tone: 'neutral',
      badge: 'New IP',
    };
  }
  return {
    icon: CheckCircle2,
    color: 'text-[#22C55E]',
    title: 'Successful Authentication',
    description: `${ev.browser} · ${ev.operating_system} · ${ev.ip_address}`,
    tone: 'success',
    badge: ev.risk_level ? `${ev.risk_level} (${ev.risk_score?.toFixed(0) ?? 0})` : 'Success',
  };
}

export function SecurityEventTimeline({
  events,
  onSelectEvent,
  emptyMessage = 'No security events recorded in this period.',
}: SecurityEventTimelineProps) {
  if (events.length === 0) {
    return (
      <div className="rounded-xl border border-dashed border-[#39414D] bg-[#121519]/45 px-4 py-10 text-center text-xs text-[#8995A5]">
        {emptyMessage}
      </div>
    );
  }

  return (
    <ol className="relative space-y-3 border-l border-[#39414D]/70 pl-5">
      {events.map((ev) => {
        const meta = eventMeta(ev);
        const Icon = meta.icon;
        return (
          <li key={ev.id} className="relative">
            <span className="absolute -left-[29px] top-2.5 flex h-4.5 w-4.5 items-center justify-center rounded-full border border-[#39414D] bg-[#1A1E24]">
              <Icon className={`h-3 w-3 ${meta.color}`} />
            </span>

            <button
              type="button"
              onClick={() => onSelectEvent?.(ev)}
              className="flex w-full flex-col justify-between gap-2 rounded-xl border border-[#39414D]/65 bg-[#121519]/65 px-3.5 py-2.5 text-left transition-colors hover:border-[#8995A5]/60 hover:bg-[#1A1E24]/80 sm:flex-row sm:items-center"
            >
              <div className="min-w-0">
                <p className="text-xs font-medium text-[#F5F7FA]">{meta.title}</p>
                <p className="mt-0.5 truncate text-[11px] text-[#94A3B8]">{meta.description}</p>
                <p className="mt-1 text-[10px] text-[#8995A5]">
                  {new Date(ev.created_at).toLocaleString()}
                </p>
              </div>
              <div className="shrink-0">
                <StatusIndicator tone={meta.tone} label={meta.badge} />
              </div>
            </button>
          </li>
        );
      })}
    </ol>
  );
}
