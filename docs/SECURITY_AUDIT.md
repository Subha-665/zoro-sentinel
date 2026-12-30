# ZORO SENTINEL — Security Source-Code Audit

## 1. Controls Reviewed & Verified
| Domain | Control | Status |
| --- | --- | --- |
| Password Storage | Argon2id (`argon2-cffi`), dummy verify on unknown account | Verified |
| JWT & Sessions | 15m HS256 access, 7d SHA-256 rotating refresh, `HttpOnly` cookies, reuse revokes family | Verified + atomic race guard added |
| MFA (TOTP) | Fernet-encrypted secret, local SVG QR, `last_used_totp_step` replay guard, 10 SHA-256 single-use recovery codes | Verified + atomic race guard added |
| CSRF & Origin | Double-submit `X-CSRF-Token` + Origin check on state-changing requests & WebSockets | Verified |
| RBAC & IDOR | Backend dependencies (`require_admin`, strict `user_id` scoping on activity, anomalies, alerts, notifications, AI, reports, geo) | Verified |
| SQL Injection | Parameterized SQLAlchemy ORM queries throughout | Verified |
| XSS | Zero `dangerouslySetInnerHTML`; pure JSX `SafeMarkdown` | Verified |
| CSV Formula Injection | Prefix neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`) | Fixed in Phase 8 |
| Security Headers | `CSP`, `HSTS` (prod/HTTPS), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` | Hardened in Phase 8 |
| Trusted Hosts & Prod Docs | `TrustedHostMiddleware` (`ALLOWED_HOSTS`); `/docs` & `/openapi.json` disabled in prod | Added in Phase 8 |
| ML Artifact Security | Origin check + schema check + co-located `.sha256` + optional `EXPECTED_MODEL_SHA256` env pin + path containment | Hardened in Phase 8 |
| AI Privacy & Injection | Strict numeric allowlist, PII regex redaction, XML tag fencing, Pydantic validation, disabled by default | Verified |
| PDF Reports | Auth/RBAC, CSRF, rate limit, row cap, no secrets, `no-store` attachment headers | Verified |
| Simulator Isolation | Admin-only, synthetic vectors stored solely in `simulation_runs` | Verified |
| Secret Management | Zero hardcoded secrets in `backend/app` or `frontend/src`; `.env` gitignored | Verified |

## 2. Resolved Dependency Advisory (`CVE-2026-137940`)
- **Previously reported:** `pillow==13.0.0` (transitive dependency pulled in by `reportlab==5.2.0`), `CVE-2026-137940` (`ImageMath` `DIV_I`/`MOD_I` integer overflow leading to `SIGFPE` DoS on crafted mode `"I"` TIFF images; patched in `13.1.0`, not yet on PyPI when audited).
- **Resolution:** Replaced `reportlab` with a zero-dependency pure-Python PDF 1.4 generator (`backend/app/services/report_service.py`) preserving Titanium & Platinum header branding, KPI summary tables, colored vector risk bar chart, ML benchmark tables, pagination, and disclaimers — and **uninstalled both `reportlab` and `pillow`**.
- **Verification:** `pip-audit -r requirements.txt` reports **`No known vulnerabilities found`** (zero suppressed findings).

## 3. Portfolio vs. Production Readiness Distinction
- **Portfolio Release Ready:** Yes — core controls, tests, CI workflows, container configs, and honest documentation are complete.
- **Enterprise Production Certified:** **No** — live PostgreSQL/Redis multi-worker testing, Docker build execution, Playwright E2E testing, external penetration testing, and TLS termination must be completed in a real staging environment prior to serving live production users.
