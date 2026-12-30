import 'leaflet/dist/leaflet.css';
import L from 'leaflet';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Globe, MapPin, RefreshCw, WifiOff } from 'lucide-react';
import { Button, Card, LoadingSpinner } from '../components';
import { useAuth } from '../contexts/AuthContext';
import {
  extractApiErrorMessage,
  fetchAdminGeoActivity,
  fetchMyGeoActivity,
} from '../services/api';
import type { GeoActivityPoint, GeoActivityResponse } from '../types/phase7';
import { cn } from '../utils/cn';

function pointColor(p: GeoActivityPoint): string {
  if (p.risk_level === 'HIGH') return '#EF4444';
  if (p.risk_level === 'MEDIUM') return '#F59E0B';
  if (p.login_status === 'failed' || p.login_status === 'rate_limited') return '#F59E0B';
  return '#22C55E';
}

interface ClusterBucket {
  lat: number;
  lng: number;
  items: GeoActivityPoint[];
}

function clusterPoints(points: GeoActivityPoint[], zoom: number): ClusterBucket[] {
  const cellDeg = zoom >= 8 ? 0.5 : zoom >= 5 ? 2.5 : zoom >= 3 ? 6 : 12;
  const buckets = new Map<string, ClusterBucket>();
  for (const pt of points) {
    const key = `${Math.floor(pt.latitude / cellDeg)}:${Math.floor(pt.longitude / cellDeg)}`;
    const existing = buckets.get(key);
    if (existing) {
      existing.items.push(pt);
      existing.lat = (existing.lat * (existing.items.length - 1) + pt.latitude) / existing.items.length;
      existing.lng = (existing.lng * (existing.items.length - 1) + pt.longitude) / existing.items.length;
    } else {
      buckets.set(key, { lat: pt.latitude, lng: pt.longitude, items: [pt] });
    }
  }
  return Array.from(buckets.values());
}

export function ThreatMapPage() {
  const { isAdmin } = useAuth();
  const [scope, setScope] = useState<'personal' | 'platform'>(isAdmin ? 'platform' : 'personal');
  const [days, setDays] = useState(30);
  const [riskFilter, setRiskFilter] = useState('');
  const [data, setData] = useState<GeoActivityResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [tileOffline, setTileOffline] = useState(false);
  const [selected, setSelected] = useState<GeoActivityPoint | null>(null);

  const mapContainerRef = useRef<HTMLDivElement>(null);
  const mapRef = useRef<L.Map | null>(null);
  const layerRef = useRef<L.LayerGroup | null>(null);
  const [zoomLevel, setZoomLevel] = useState(2);

  const loadGeo = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const params = { days, risk_level: riskFilter || undefined };
        const res =
          scope === 'platform' && isAdmin
            ? await fetchAdminGeoActivity(params, signal)
            : await fetchMyGeoActivity(params, signal);
        setData(res);
      } catch (err) {
        if (signal?.aborted) return;
        setError(extractApiErrorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [scope, isAdmin, days, riskFilter],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadGeo(controller.signal);
    return () => controller.abort();
  }, [loadGeo]);

  useEffect(() => {
    if (!mapContainerRef.current || mapRef.current) return;
    const map = L.map(mapContainerRef.current, {
      center: [20, 10],
      zoom: 2,
      minZoom: 1,
      maxZoom: 12,
      worldCopyJump: true,
    });
    const tiles = L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
      attribution: '&copy; OpenStreetMap contributors',
      maxZoom: 18,
    });
    tiles.on('tileerror', () => setTileOffline(true));
    tiles.addTo(map);
    const layer = L.layerGroup().addTo(map);
    map.on('zoomend', () => setZoomLevel(map.getZoom()));
    mapRef.current = map;
    layerRef.current = layer;

    return () => {
      map.remove();
      mapRef.current = null;
      layerRef.current = null;
    };
  }, []);

  const clusters = useMemo(
    () => (data ? clusterPoints(data.points, zoomLevel) : []),
    [data, zoomLevel],
  );

  useEffect(() => {
    const layer = layerRef.current;
    if (!layer) return;
    layer.clearLayers();
    for (const cluster of clusters) {
      if (cluster.items.length === 1) {
        const pt = cluster.items[0];
        const marker = L.circleMarker([pt.latitude, pt.longitude], {
          radius: 7,
          color: '#121519',
          weight: 1.5,
          fillColor: pointColor(pt),
          fillOpacity: 0.88,
        });
        marker.on('click', () => setSelected(pt));
        marker.addTo(layer);
      } else {
        const hasHigh = cluster.items.some((i) => i.risk_level === 'HIGH');
        const hasMed = cluster.items.some(
          (i) => i.risk_level === 'MEDIUM' || i.login_status === 'failed',
        );
        const bg = hasHigh ? '#EF4444' : hasMed ? '#F59E0B' : '#22C55E';
        const icon = L.divIcon({
          className: 'zs-cluster-icon',
          html: `<div style="background:${bg};color:#121519;border:2px solid #121519;border-radius:999px;width:30px;height:30px;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:700;">${cluster.items.length}</div>`,
          iconSize: [30, 30],
        });
        const marker = L.marker([cluster.lat, cluster.lng], { icon });
        marker.on('click', () => {
          mapRef.current?.setView([cluster.lat, cluster.lng], Math.min(10, zoomLevel + 2));
        });
        marker.addTo(layer);
      }
    }
  }, [clusters, zoomLevel]);

  return (
    <div className="space-y-6">
      <Card variant="glass" padding="md">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-[#8995A5]">
              Approximate Offline GeoIP Activity &middot; Advisory Only
            </p>
            <h1 className="mt-1 flex items-center gap-2 font-display text-2xl font-semibold text-[#F5F7FA]">
              <Globe className="h-6 w-6 text-[#D6DFE8]" />
              Global Login Activity Map
            </h1>
            <p className="mt-1 text-xs text-[#94A3B8]">
              IP geolocation is approximate and affected by VPNs, proxies, and mobile networks.
              Localhost/private IPs and missing GeoIP records are never fabricated.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {isAdmin && (
              <select
                value={scope}
                onChange={(e) => setScope(e.target.value as 'personal' | 'platform')}
                aria-label="Map data scope"
                className="rounded-lg border border-[#39414D] bg-[#121519] px-3 py-2 text-xs text-[#D6DFE8]"
              >
                <option value="platform">Platform Scope</option>
                <option value="personal">Personal Scope</option>
              </select>
            )}
            <select
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
              aria-label="Date range"
              className="rounded-lg border border-[#39414D] bg-[#121519] px-3 py-2 text-xs text-[#D6DFE8]"
            >
              <option value={7}>Last 7 Days</option>
              <option value={30}>Last 30 Days</option>
              <option value={90}>Last 90 Days</option>
            </select>
            <select
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value)}
              aria-label="Risk filter"
              className="rounded-lg border border-[#39414D] bg-[#121519] px-3 py-2 text-xs text-[#D6DFE8]"
            >
              <option value="">All Risk Levels</option>
              <option value="LOW">Low Risk</option>
              <option value="MEDIUM">Medium Risk</option>
              <option value="HIGH">High Risk</option>
            </select>
            <Button
              variant="secondary"
              size="sm"
              loading={loading}
              leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
              onClick={() => void loadGeo()}
            >
              Refresh
            </Button>
          </div>
        </div>
      </Card>

      {data && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[
            { label: 'Events Inspected', value: data.total_events_inspected },
            { label: 'Approx. Located Events', value: data.located_events_count },
            { label: 'Local / Unlocated Events', value: data.unlocated_events_count },
            { label: 'Offline GeoIP DB', value: data.geoip_configured ? 'Configured' : 'Not Configured' },
          ].map((k) => (
            <Card key={k.label} padding="md">
              <p className="text-[11px] uppercase tracking-[0.16em] text-[#8995A5]">{k.label}</p>
              <p className="mt-2 font-display text-2xl font-bold text-[#F5F7FA]">{k.value}</p>
            </Card>
          ))}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-[1fr_320px]">
        <Card padding="none" className="overflow-hidden">
          {tileOffline && (
            <div className="flex items-center gap-2 border-b border-[#F59E0B]/40 bg-[#F59E0B]/10 px-4 py-2 text-xs text-[#FCD34D]">
              <WifiOff className="h-4 w-4 shrink-0" />
              <span>Map tiles unavailable offline; coordinates & country summaries remain accessible.</span>
            </div>
          )}
          <div className="relative h-[430px] w-full bg-[#121519]">
            <div ref={mapContainerRef} className="h-full w-full" />
            {loading && (
              <div className="absolute inset-0 z-[500] flex items-center justify-center bg-[#121519]/70">
                <LoadingSpinner size="lg" label="Loading geolocation data" />
              </div>
            )}
            {!loading && data && data.located_events_count === 0 && (
              <div className="pointer-events-none absolute inset-0 z-[450] flex items-center justify-center bg-[#121519]/65 p-6 text-center">
                <div className="max-w-md rounded-2xl border border-[#39414D] bg-[#1A1E24]/95 p-6">
                  <MapPin className="mx-auto mb-2.5 h-7 w-7 text-[#8995A5]" />
                  <p className="font-display text-base font-semibold text-[#F5F7FA]">
                    No Approximate Locations Available
                  </p>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#94A3B8]">
                    {data.unlocated_events_count} login event(s) occurred from localhost/private
                    addresses or without a local GeoIP `.mmdb` database configured. No coordinates
                    have been fabricated.
                  </p>
                </div>
              </div>
            )}
          </div>
          {error && <div className="p-4 text-xs text-[#FCA5A5]">{error}</div>}
          <div className="flex flex-wrap items-center gap-4 border-t border-[#39414D]/60 px-4 py-2.5 text-[11px] text-[#94A3B8]">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full bg-[#22C55E]" /> Successful / Low
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full bg-[#F59E0B]" /> Failed / Medium
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full bg-[#EF4444]" /> High Risk
            </span>
          </div>
        </Card>

        <div className="space-y-4">
          <Card padding="md" header={<h2 className="font-display text-sm font-semibold text-[#F5F7FA]">Selected Location</h2>}>
            {selected ? (
              <div className="space-y-1.5 text-xs text-[#94A3B8]">
                <p className="font-semibold text-[#F5F7FA]">{selected.city}, {selected.country}</p>
                <p>Status: <span className="uppercase text-[#D6DFE8]">{selected.login_status}</span></p>
                <p>Risk: <span className="text-[#D6DFE8]">{selected.risk_level ?? 'N/A'} ({selected.risk_score ?? '—'})</span></p>
                <p>Device: <span className="text-[#D6DFE8]">{selected.browser} / {selected.operating_system}</span></p>
                <p>Masked IP: <span className="font-mono text-[#D6DFE8]">{selected.masked_ip}</span></p>
                <p className="text-[10px] text-[#8995A5]">Approximate: {selected.latitude}, {selected.longitude}</p>
              </div>
            ) : (
              <p className="text-xs text-[#94A3B8]">Click a marker on the map to inspect approximate login context.</p>
            )}
          </Card>

          <Card padding="md" header={<h2 className="font-display text-sm font-semibold text-[#F5F7FA]">Country Summary</h2>}>
            {!data || data.country_summary.length === 0 ? (
              <p className="text-xs text-[#94A3B8]">No country-level geolocation data recorded.</p>
            ) : (
              <div className="space-y-2 text-xs">
                {data.country_summary.slice(0, 8).map((c) => (
                  <div key={c.country} className="flex items-center justify-between rounded-lg border border-[#39414D]/60 bg-[#121519]/70 px-3 py-2">
                    <span className="font-medium text-[#F5F7FA]">{c.country}</span>
                    <span className="text-[#94A3B8]">{c.total} ({c.high_risk} high)</span>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      </div>

      {data && data.impossible_travel_advisories.length > 0 && (
        <Card
          padding="md"
          header={
            <div className="flex items-center gap-2 text-[#FCD34D]">
              <AlertTriangle className="h-4 w-4" />
              <h2 className="font-display text-sm font-semibold">Impossible-Travel Advisories (Advisory Only)</h2>
            </div>
          }
        >
          <div className="space-y-3">
            {data.impossible_travel_advisories.map((adv) => (
              <div
                key={`${adv.from_event_id}-${adv.to_event_id}`}
                className={cn('rounded-xl border border-[#F59E0B]/35 bg-[#F59E0B]/10 p-3.5 text-xs text-[#FCD34D]')}
              >
                <p className="font-medium text-[#F5F7FA]">{adv.message}</p>
                <p className="mt-1 text-[11px] text-[#CBD5E1]">{adv.disclaimer}</p>
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
