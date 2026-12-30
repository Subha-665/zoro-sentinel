import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Bot, Info, Laptop, Monitor, RefreshCw, Smartphone, Tablet } from 'lucide-react';
import { Button, Card, LoadingSpinner, StatusIndicator } from '../components';
import { extractApiErrorMessage, fetchMyKnownDevices } from '../services/api';
import type { KnownDevicePublic } from '../types/activity';

function deviceIcon(deviceType: string) {
  switch (deviceType.toLowerCase()) {
    case 'mobile':
      return Smartphone;
    case 'tablet':
      return Tablet;
    case 'bot':
      return Bot;
    case 'desktop':
      return Monitor;
    default:
      return Laptop;
  }
}

function formatDate(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString();
}

export function KnownDevicesPage() {
  const [devices, setDevices] = useState<KnownDevicePublic[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadDevices = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchMyKnownDevices(signal);
      setDevices(data.devices);
    } catch (err) {
      if (signal?.aborted) return;
      setError(extractApiErrorMessage(err));
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadDevices(controller.signal);
    return () => controller.abort();
  }, [loadDevices]);

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              Advisory Device Recognition
            </p>
            <h1 className="mt-1 font-display text-2xl font-semibold text-[#F5F7FA]">
              Known Devices
            </h1>
            <p className="mt-1 max-w-2xl text-sm text-[#94A3B8]">
              Browsers and devices previously seen during a successful login using a privacy-first,
              server-hashed first-party cookie.
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            loading={loading}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => void loadDevices()}
          >
            Refresh
          </Button>
        </div>
      </Card>

      <div className="flex items-start gap-3 rounded-xl border border-[#39414D]/80 bg-[#1A1E24]/80 p-4 text-xs leading-relaxed text-[#94A3B8]">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#D6DFE8]" />
        <div>
          <p className="font-medium text-[#D6DFE8]">Advisory signal only — not verified identity</p>
          <p className="mt-1">
            A recognized cookie does <strong>not</strong> prove device ownership or guarantee trust.
            To revoke active logins, visit{' '}
            <Link to="/settings" className="font-medium text-[#D6DFE8] underline decoration-[#8995A5]/60 underline-offset-2 hover:text-[#F5F7FA]">
              Account Settings &amp; Active Sessions
            </Link>
            . Device blocking and hardware trust attestation are intentionally not implemented.
          </p>
        </div>
      </div>

      {error && (
        <Card padding="md">
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-[#FCA5A5]">
            <span>{error}</span>
            <Button variant="secondary" size="sm" onClick={() => void loadDevices()}>
              Retry
            </Button>
          </div>
        </Card>
      )}

      {loading && devices.length === 0 ? (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {[1, 2, 3].map((idx) => (
            <Card key={idx} padding="md">
              <div className="flex items-center gap-3">
                <LoadingSpinner size="sm" label="Loading devices" />
                <div className="h-4 w-28 animate-pulse rounded bg-[#39414D]/60" />
              </div>
              <div className="mt-4 h-14 animate-pulse rounded-lg bg-[#121519]/70" />
            </Card>
          ))}
        </div>
      ) : devices.length === 0 ? (
        <Card padding="lg" className="text-center">
          <Laptop className="mx-auto h-9 w-9 text-[#8995A5]/60" />
          <h2 className="mt-3 font-display text-base font-semibold text-[#F5F7FA]">
            No recognized devices yet
          </h2>
          <p className="mt-1.5 text-xs text-[#94A3B8]">
            Devices are registered strictly after a successful sign-in. Clearing browser cookies
            resets your advisory identifier.
          </p>
        </Card>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {devices.map((dev) => {
            const Icon = deviceIcon(dev.device_type);
            return (
              <Card key={dev.id} interactive padding="md">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#39414D] bg-[#121519]/90 text-[#D6DFE8]">
                      <Icon className="h-5 w-5" />
                    </div>
                    <div>
                      <p className="font-display text-sm font-semibold text-[#F5F7FA]">
                        {dev.device_label}
                      </p>
                      <p className="text-xs capitalize text-[#8995A5]">{dev.device_type}</p>
                    </div>
                  </div>
                  <StatusIndicator tone="neutral" label="Advisory" />
                </div>

                <div className="mt-5 space-y-2 rounded-xl border border-[#39414D]/70 bg-[#121519]/65 p-3.5 text-xs">
                  <div className="flex justify-between gap-2">
                    <span className="text-[#8995A5]">Browser</span>
                    <span className="text-[#F5F7FA]">{dev.browser}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-[#8995A5]">Operating System</span>
                    <span className="text-[#D6DFE8]">{dev.operating_system}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-[#8995A5]">First Seen</span>
                    <span className="text-[#94A3B8]">{formatDate(dev.first_seen_at)}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-[#8995A5]">Last Seen</span>
                    <span className="text-[#D6DFE8]">{formatDate(dev.last_seen_at)}</span>
                  </div>
                </div>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
