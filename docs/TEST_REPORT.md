# ZORO SENTINEL — Final Test Report

## 1. Automated Backend Suite
- **Command:** `Set-Location backend; .\.venv\Scripts\python.exe -m pytest tests -v`
- **Result:** **`65 passed in 18.20s`** (`0` failed, `0` warnings)
- **Coverage breakdown:**
  - `tests/test_api.py` (9): root, health, status (Phases 1–8 `ready`), CORS, structured JSON errors, OpenAPI, DB backend detection, prod wildcard strip.
  - `tests/test_auth.py` (17): registration, Argon2id, duplicates, email/password validation, privilege escalation prevention, cookies, generic login errors, inactive rejection, rate limiting, JWT errors, refresh rotation & reuse detection, CSRF, logout, session isolation, RBAC, prod secret checks.
  - `tests/test_activity.py` (9): login/fail/unknown/rate-limit capture, dedupe, IP validation/masking/spoofed header rejection, UA parsing, offline geo, new/known device & IP, leak-free ML feature windows, ownership/RBAC, retention purge.
  - `tests/test_anomaly.py` (7): reproducible dataset & split isolation, preprocessing, lightweight train/load/tamper check, normalization & fallback, persistence/dedupe/auth resilience, API RBAC, retention cascade.
  - `tests/test_phase5.py` (2): admin overview/system health RBAC, histograms & custom date ranges.
  - `tests/test_realtime_phase6.py` (10): alert creation/dedupe, no critical new-device alert, notification ownership & alert RBAC, WS auth/origin/query-token/ping, policy defaults, bounded rate limiter, burst alert, full MFA lifecycle + replay + recovery codes, challenge expiration/5-attempt cap, bulk session revocation + reuse alert, audit sanitization + retention compat.
  - `tests/test_phase7.py` (6): AI disabled/missing-key/redaction/injection, mocked Gemini JSON & timeout fallback & rate limit, geo empty state & Haversine impossible travel, PDF generation & RBAC & zero secrets, simulator isolation & analytics RBAC, ML timeout fallback.
  - `tests/test_phase8_hardening.py` (5): security headers, prod HSTS/docs-off/TrustedHost, pinned ML hash rejection, predictor runtime stats & latency, graceful Redis bus fallback.

## 2. ML Latency Benchmark (Measured Locally)
- **Model:** `isoforest-20261230075820` (`50` sequential bounded calls)
- `min=10.10ms` · **`p50=12.22ms`** · **`p95=18.04ms`** · `max=71.88ms` (cold first call) · `avg=14.01ms` · `timeout_count=0`

## 3. Frontend Build & Audits
- `npm --prefix frontend run typecheck`: **Passed** (`0` errors)
- `npm --prefix frontend run build`: **Passed** (`0` warnings)
- `npm --prefix frontend audit --audit-level=moderate`: **`found 0 vulnerabilities`**
- `pip-audit -r requirements.txt`: `1` open advisory (`pillow 13.0.0`, `CVE-2026-137940`, no fix released yet)
- Secret / storage / HTML / branding scan: **0** violations

## 4. Unexecuted / Blocked Checks (Reported Honestly)
- **Docker build & compose smoke test:** Blocked (`docker` CLI not installed locally).
- **Live PostgreSQL & Redis integration tests:** Deferred to CI/Docker environment (no local Postgres/Redis/Docker service installed).
- **Playwright / Chrome browser visual QA:** Blocked (`DevToolsActivePort` missing / `403`; Playwright not installed; Windows Smart App Control preserved).
- **Live external Gemini API call:** Intentionally unexecuted (no real API key configured; disabled by default; mocked tests passed).
