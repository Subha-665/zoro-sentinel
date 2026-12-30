# ZORO SENTINEL — Phase 2 Report (Secure Authentication System)

**Date:** 2026-12-30  
**Scope:** Phase 2 — Secure Authentication System only  
**Status:** Complete (ready for review & Phase 3 approval)

---

## 1. Authentication Architecture

- **Password Storage:** Argon2id (`argon2-cffi`, `time_cost=3`, `memory_cost=65536` KiB, `parallelism=2`). Minimum 12 characters, supports long passwords/passphrases up to 1024 characters. Dummy Argon2id verification mitigates timing enumeration on unknown accounts.
- **Token Strategy:**
  - **Access Token:** Short-lived HS256 JWT (15 minutes) with claims `sub`, `sid`, `jti`, `typ="access"`, `role`, `iss`, `aud`, `iat`, `nbf`, `exp`. Verified strictly on signature, algorithm, expiration, not-before, issuer, audience, token type, active DB session, active user, and authoritative DB role.
  - **Refresh Token:** 384-bit CSPRNG opaque token (`secrets.token_urlsafe(48)`), 7-day expiry, stored strictly as SHA-256 hex digest in `auth_sessions`.
  - **Zero Browser Storage:** No tokens are returned in JSON response bodies or written to `localStorage`/`sessionStorage`.
- **Cookie Attributes:**
  - `zs_access_token`: `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age=900`, `Secure` enforced in production
  - `zs_refresh_token`: `HttpOnly`, `SameSite=Lax`, `Path=/api/v1/auth`, `Max-Age=604800`, `Secure` enforced in production
  - `zs_csrf_token`: Readable double-submit token (`SameSite=Lax`, `Path=/`, `Max-Age=604800`) echoed in `X-CSRF-Token` response header
- **CSRF Protection:** Constant-time double-submit validation (`hmac.compare_digest`) plus `Origin`/`Referer` allowlist checks enforced on `POST /auth/refresh`, `POST /auth/logout`, `DELETE /auth/sessions/{session_id}`, and `PATCH /admin/users/{user_id}/status`.
- **Localhost Cookie Configuration:** Vite proxies `/api` and `/health` from `http://localhost:5173` to `http://127.0.0.1:8000` so authentication cookies and CSRF cookies stay strictly same-origin during local HTTP development (`COOKIE_SECURE=false`). Production startup rejects `COOKIE_SECURE=false`, `DEBUG=true`, or weak/missing `JWT_SECRET_KEY`.
- **Frontend Single-Flight Refresh:** Axios interceptor coordinates concurrent `401` responses behind one shared `refreshPromise`, retries at most once (`_retry` guard), and skips auto-refresh when no CSRF cookie exists or on auth endpoints.

---

## 2. Database Schema & Migrations

Migration revision: `f31fa6d45387` (`create users and auth_sessions tables`) — verified with `upgrade head → downgrade base → upgrade head → current`.

### `users`
- `id`: UUID (PK)
- `full_name`: `VARCHAR(120)` NOT NULL
- `email`: `VARCHAR(320)` UNIQUE, INDEXED, NOT NULL (trimmed lowercase)
- `password_hash`: `VARCHAR(255)` NOT NULL (Argon2id)
- `role`: `VARCHAR(16)` NOT NULL (`CHECK role IN ('user', 'admin')`, default `'user'`)
- `is_active`: `BOOLEAN` NOT NULL (default `true`)
- `created_at`, `updated_at`: timezone-aware UTC datetime (`UTCDateTime` restoring UTC tzinfo on SQLite; `TIMESTAMPTZ` on PostgreSQL)
- `last_login_at`: nullable timezone-aware UTC datetime

### `auth_sessions`
- `id`: UUID (PK, session identifier `sid`)
- `family_id`: UUID INDEXED NOT NULL (tracks rotation lineage for reuse family revocation)
- `user_id`: UUID FK → `users.id` (`ON DELETE CASCADE`), INDEXED NOT NULL
- `refresh_token_hash`: `VARCHAR(64)` UNIQUE, INDEXED NOT NULL (SHA-256 hex digest)
- `created_at`, `expires_at`: timezone-aware UTC datetime NOT NULL
- `revoked_at`: nullable timezone-aware UTC datetime
- `replaced_by_session_id`: nullable UUID

SQLite connections execute `PRAGMA foreign_keys=ON` for cascade parity with PostgreSQL.

---

## 3. API Endpoints (`/api/v1`)

- `POST /auth/register` — `201 Created` (`409` safe duplicate message, `422` validation / extra fields forbidden)
- `POST /auth/login` — `200 OK` (`401` generic failure, `429` rate limited with `Retry-After`)
- `POST /auth/refresh` — `200 OK` (CSRF + refresh cookie; rotates token and revokes entire family on reuse)
- `POST /auth/logout` — `200 OK` (CSRF; revokes family and clears cookies)
- `GET /auth/me` — `200 OK` (protected; safe user projection)
- `GET /auth/sessions` — `200 OK` (protected; caller's active sessions only)
- `DELETE /auth/sessions/{session_id}` — `200 OK` (protected + CSRF; `404` for missing or cross-user sessions)
- `GET /admin/users` — `200 OK` (admin role required)
- `PATCH /admin/users/{user_id}/status` — `200 OK` (admin role + CSRF; blocks self-deactivation; revokes target's active sessions on deactivation)

Validation exception handler strips raw `input` values so passwords are never echoed in `422` error JSON.

---

## 4. Security Decisions & Known Limitations

- **No mass assignment:** `RegisterRequest`, `LoginRequest`, and `AdminUserStatusUpdateRequest` use `extra="forbid"`, and `register_user()` hardcodes `role="user"` and `is_active=True`.
- **In-memory login rate limiter limitation:** `LoginRateLimiter` stores sliding windows per Python process (`(client_ip, sha256(email))` plus per-IP cap). State resets on restart and is not shared across multiple workers or containers. Replace with Redis/distributed storage in Phase 7/8.
- **No default admin credentials:** First admin must be created explicitly using `python -m app.cli.create_admin` with interactive hidden `getpass` input.
- **Deferred features:** Login telemetry/IP history (Phase 3), Isolation Forest anomaly detection (Phase 4), live security analytics (Phase 5), and WebSocket alerts (Phase 6) are intentionally not implemented.
- **Python dependency audit:** `pip-audit` is not installed in the virtual environment and was not added as a global package; recommend running `pip-audit` in CI during Phase 8.

---

## 5. Verification Results

| Check | Result | Notes |
| --- | --- | --- |
| Backend pytest suite (`tests -v`) | **PASSED (26/26)** | All 9 Phase 1 tests + 17 Phase 2 auth/security tests (1 Starlette `httpx2` deprecation warning) |
| Alembic migration round-trip | **PASSED** | `upgrade head → downgrade base → upgrade head → f31fa6d45387 (head)` |
| Frontend `npm run typecheck` | **PASSED** | Zero TypeScript errors (`strict: true`) |
| Frontend `npm run build` | **PASSED** | Built cleanly in `7.36s` (chunk-size optimization deferred to Phase 8) |
| Frontend `npm audit --audit-level=moderate` | **PASSED** | `0 vulnerabilities` |
| Secret & web-storage scan | **PASSED** | 0 secrets; 0 `localStorage`/`sessionStorage` usages (only code comment) |
| Live auth flow via Vite proxy (`localhost:5173`) | **PASSED** | Tested register → login → me → sessions → CSRF reject → refresh rotation → admin 403 → logout → post-logout 401 → temporary user cleanup |
| Automated browser visual/interactive QA | **NOT EXECUTED** | Chrome remote debugging (`DevToolsActivePort`) unavailable on this machine (403) |

---

## 6. Administrator Initialization & Manual Testing Instructions

### Initialize First Administrator (PowerShell)
```powershell
cd backend
.\.venv\Scripts\Activate.ps1
python -m app.cli.create_admin
```

### Manual Browser Verification Checklist
1. Open `http://localhost:5173` and click **Get Started** (`/register`).
2. Verify password strength meter rejects passwords under 12 characters and shows strength feedback for longer passwords.
3. Register a standard account and confirm redirect to `/login` with success toast.
4. Sign in at `/login` and confirm redirect to `/dashboard` showing your name and role (`user`) in the top-right user menu.
5. Open `/settings` and verify profile details and your active session marked **Current Session**.
6. Attempt to visit `/admin` as a standard user and verify redirect to `/dashboard` with an authorization warning toast.
7. Sign out from the user menu, then try visiting `/dashboard` directly and verify redirect to `/login`.
8. Run `python -m app.cli.create_admin`, sign in with the admin account, visit `/admin`, and verify user listing & activation controls work (and self-deactivation is disabled).
