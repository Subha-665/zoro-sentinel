# ZORO SENTINEL — Phase 3 Report (Login Activity Monitoring)

**Date:** 2026-12-30  
**Scope:** Phase 3 — Login Activity Monitoring only  
**Status:** Complete (ready for review & Phase 4 approval)

---

## 1. Login Telemetry Architecture

- **Automatic Collection:** Integrated directly into `/api/v1/auth/login`, `/api/v1/auth/logout`, and `DELETE /api/v1/auth/sessions/{session_id}` — no public telemetry submission endpoint exists.
- **Recorded Events:** Successful login, incorrect password (`invalid_password`), unknown account (`unknown_account`), inactive account (`inactive_account`), rate-limited login (`rate_limited`), logout (`logout`), and session revocation (`revoked`).
- **Rollback-Safe Persistence:** `record_login_event()` opens an independent SQLAlchemy session from `session_factory` so failed, unknown, inactive, and rate-limited events always persist even if the authentication transaction fails or rolls back.
- **Deduplication:** Nullable `request_id` combined with `UniqueConstraint("request_id", "event_type")` prevents duplicate event insertion on retried/concurrent requests carrying the same correlation ID.
- **Zero Secret Leakage:** Passwords, JWTs, refresh tokens, and raw cookie values are never stored in `login_events` or `known_devices`. Internal `failure_reason` values are excluded from unauthenticated responses and non-admin user endpoints.

---

## 2. Database Schema & Migrations

Migration revision: `220636807a18` (`create login_events and known_devices tables`, revises `f31fa6d45387`).
- Destructive round-trip (`upgrade → downgrade → upgrade`) verified on a **disposable SQLite database**.
- Real application database (`backend/zoro_sentinel.db`) upgraded non-destructively (`upgrade head`), preserving all existing Phase 2 user accounts and sessions.

### `login_events`
- Keys/relations: `id` (UUID PK), `user_id` (nullable UUID FK → `users.id` `ON DELETE SET NULL`), `session_id` (nullable UUID), `request_id` (nullable `VARCHAR(64)`)
- Classification: `event_type`, `login_status`, `failure_reason` (internal safe code)
- Client/IP: `ip_address` (`VARCHAR(45)`), `user_agent` (sanitized max 512 chars), `browser`, `browser_version`, `operating_system`, `device_type`, `device_identifier_hash` (HMAC-SHA256)
- Geolocation: `country`, `city`, `latitude`, `longitude` (offline optional `.mmdb` only; never fabricated)
- Signals/Features: `is_new_device`, `is_new_ip`, `failed_attempts_last_5_minutes`, `failed_attempts_last_15_minutes`, `login_hour_utc`, `created_at` (timezone-aware UTC)
- Indexes: single indexes on `user_id`, `ip_address`, `login_status`, `created_at`, `device_identifier_hash`; composite indexes `(user_id, created_at)`, `(ip_address, created_at)`, `(login_status, created_at)`; unique constraint `(request_id, event_type)`.

### `known_devices`
- `id` (UUID PK), `user_id` (FK → `users.id` `ON DELETE CASCADE`), `device_identifier_hash` (HMAC-SHA256), `browser`, `operating_system`, `device_type`, `first_seen_at`, `last_seen_at`
- Unique constraint: `(user_id, device_identifier_hash)`
- Updated **strictly after successful authentication**.

---

## 3. IP, Device & Offline Geolocation Approach

- **IP Extraction (`app/services/ip_service.py`):** Uses stdlib `ipaddress` for IPv4/IPv6 validation, normalization, and scope classification (`loopback`, `private`, `public`, `unknown`). Trusts `X-Forwarded-For` / `X-Real-IP` **only** when `request.client.host` matches `TRUSTED_PROXIES`, walking right-to-left to ignore spoofed leftmost headers. Public IPs are masked in non-admin responses (`8.8.8.***`).
- **Device & Browser Detection (`app/services/device_service.py`):** Control characters stripped and capped at 512 chars; parsed via maintained `user-agents` library (`desktop`, `mobile`, `tablet`, `bot`, `unknown`). Advisory first-party random `HttpOnly` cookie `zs_device_id` hashed via domain-separated HMAC-SHA256. No hardware fingerprinting or MAC collection.
- **Geolocation (`app/services/geolocation_service.py`):** Optional local `.mmdb` file via `GEOIP_DB_PATH` with `lru_cache(maxsize=2048)`. Zero external API calls. Returns `Localhost/Loopback`, `Private Network/Internal`, or `Unknown/Unknown` with `None` coordinates when unavailable.

---

## 4. Feature Extraction Schema (Phase 4 Ready — Leak-Free)

`app/services/feature_extraction.py` computes `LoginBehaviorFeatures` using **strictly `LoginEvent.created_at < reference_time`**:
1. `failed_attempts_last_5_minutes`
2. `failed_attempts_last_15_minutes`
3. `failed_attempts_last_60_minutes`
4. `login_hour_utc` (0–23)
5. `day_of_week_utc` (0=Monday .. 6=Sunday)
6. `is_new_device` (0/1)
7. `is_new_ip` (0/1)
8. `seconds_since_last_success` (`None` for cold start, `-1.0` in `to_feature_vector()`)
9. `distinct_ips_last_24h`
10. `distinct_devices_last_24h`
11. `recent_success_count_24h`
12. `recent_failed_count_24h`
13. `has_history` (cold-start indicator)

No Isolation Forest training or anomaly scoring is performed in Phase 3.

---

## 5. API Endpoints (`/api/v1`)

| Method | Path | Access | Notes |
| --- | --- | --- | --- |
| `GET` | `/activity/me` | Authenticated User | Bounded pagination (`page_size<=100`), status/device/browser/date/search filters, sort, masked public IP, no `failure_reason` |
| `GET` | `/activity/me/summary` | Authenticated User | Real KPIs + daily timeline, status, device, and browser distributions |
| `GET` | `/activity/me/devices` | Authenticated User | Own recognized advisory devices |
| `GET` | `/admin/activity` | Admin Role | Global telemetry with email/IP search, full validated IP, internal `failure_reason` |
| `GET` | `/admin/activity/summary` | Admin Role | Platform-wide real KPIs & distributions |
| `GET` | `/admin/activity/{event_id}` | Admin Role | Full event detail + leak-free Phase 4 feature snapshot |

---

## 6. Privacy & Retention Policies

- Default retention: **`TELEMETRY_RETENTION_DAYS=90`**.
- Safe CLI purge command: `python -m app.cli.purge_telemetry --dry-run` (or `--days <N>`).
- Verified `--dry-run` exited `0` (`Would delete 0 login event(s) older than 90 day(s).`).
- Note: Device cookies are advisory signals only and can be cleared by users; offline geolocation is approximate.

---

## 7. Verification Results

| Check | Result | Notes |
| --- | --- | --- |
| Backend pytest suite (`tests -v`) | **PASSED (35/35)** | 9 Phase 1 + 17 Phase 2 + 9 Phase 3 tests in `6.99s` (1 Starlette `httpx2` warning) |
| Alembic disposable round-trip | **PASSED** | `upgrade → downgrade → upgrade → 220636807a18 (head)` on disposable DB |
| Alembic real DB non-destructive upgrade | **PASSED** | Upgraded `f31fa6d45387 → 220636807a18 (head)` preserving existing data |
| Frontend `npm run typecheck` | **PASSED** | 0 TypeScript errors (`strict: true`) |
| Frontend `npm run build` | **PASSED** | Built cleanly in `7.98s` (chunk optimization queued for Phase 8) |
| Frontend `npm audit --audit-level=moderate` | **PASSED** | `0 vulnerabilities` |
| Backend `pip-audit -r requirements.txt` | **PASSED** | `No known vulnerabilities found` |
| Secret & web-storage scan | **PASSED** | 0 secrets; 0 `localStorage`/`sessionStorage` usages |
| Live E2E proxy smoke test (`localhost:5173`) | **PASSED** | Tested register → wrong pw → success login → `/activity/me` (2) → `/summary` → `/devices` (1) → admin `403` → logout → cleanup |
| SPA routes (`/activity`, `/admin/activity`) | **PASSED** | Both returned `200` from Vite dev server |
| Retention CLI `--dry-run` | **PASSED** | Exited `0` |
| Automated browser visual/interactive QA | **NOT EXECUTED** | Chrome remote debugging (`DevToolsActivePort`) unavailable on this machine (403) |

---

## 8. Known Limitations & Phase 4 Integration Plan

- **Documentation IP ranges:** Python 3.13 treats RFC 5737 test nets (`203.0.113.0/24`, `198.51.100.0/24`) as non-global (`is_private=True`). Tests use globally routable sample IPs (`8.8.8.8`, `1.1.1.1`).
- **Offline GeoIP:** No `.mmdb` file is bundled; public IPs report `Unknown` until a local database is configured via `GEOIP_DB_PATH`.
- **Phase 4 ML Integration Plan:**
  1. Add `scikit-learn`, `numpy`, `pandas`, `joblib` in `backend/app/ml/`.
  2. Export historical leak-free feature vectors via `extract_login_features(...).to_feature_vector()`.
  3. Train and persist an `IsolationForest` pipeline with versioned metadata (`joblib`).
  4. Score incoming login events in real time (0–100 normalized risk score) and surface scores inside `/activity`, `/admin/activity`, and `/dashboard`.
