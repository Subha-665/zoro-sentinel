# ZORO SENTINEL — Geolocation Threat Map & Impossible-Travel Guide

## 1. Overview
The `/threat-map` page (`ThreatMapPage.tsx`) renders approximate login locations using **Leaflet** and OpenStreetMap-compatible tiles (`&copy; OpenStreetMap contributors`).

## 2. Privacy & Offline Design
- **No external IP lookups:** ZORO SENTINEL never sends user IP addresses to external geolocation APIs.
- **Optional local GeoIP database:** Configure `GEOIP_DB_PATH` in `backend/.env` (plus optional `geoip2` package) pointing to a local MaxMind/DB-IP `.mmdb` file.
- **Never fabricates coordinates:** Localhost (`127.0.0.1`, `::1`), private RFC 1918 addresses, and events without GeoIP coverage are counted honestly under `unlocated_events_count` and never plotted at fake coordinates.
- **Coordinate rounding & IP masking:** Returned latitudes/longitudes are rounded to 2 decimal places (`~1 km` precision), and IP addresses are masked (`mask_ip_address`).
- **Offline fallback:** If map tiles cannot load, a clear banner appears while country summaries and metrics remain available.
- **Zoom-aware clustering:** Client-side grid clustering groups nearby markers cleanly as you zoom in/out.

## 3. Impossible-Travel Advisory Detection
`detect_impossible_travel(...)` in `backend/app/services/geo_service.py` compares consecutive **successful** login events per user when valid approximate coordinates exist:
- Computes great-circle distance using the **Haversine formula** (`R = 6371.0 km`).
- Computes elapsed time and estimated speed (`km/h`).
- Emits an **advisory** warning only when `distance >= 500 km` AND `estimated_speed > 900 km/h`.
- **Separate from ML schema:** Does not alter Phase 4 `LoginBehaviorFeatures`, retrain `isoforest-20261230075820`, or automatically block accounts.
- VPNs, proxies, mobile carriers, and approximate IP geolocation frequently produce apparent rapid movement; impossible-travel advisories are never proof of compromise.
