# Changelog

## [0.8.0] — Phase 8: Final Hardening & Deployment Readiness
- Added production security headers (`CSP`, `HSTS`, `Referrer-Policy`, `Permissions-Policy`), `TrustedHostMiddleware`, and restricted OpenAPI docs in production.
- Added external `EXPECTED_MODEL_SHA256` artifact pinning + path-traversal containment guard in `model_registry.py`.
- Added bounded in-flight semaphore backpressure and runtime latency tracking in `AnomalyPredictor`.
- Added optional `RedisEventBus` for cross-worker WebSocket and revocation fanout.
- Hardened `rotate_refresh_token` and `_consume_recovery_code` with atomic conditional SQL updates.
- Neutralized spreadsheet formula injection in CSV export (`AdminAnalyticsPage.tsx`).
- Added multi-stage `backend/Dockerfile`, `frontend/Dockerfile`, `docker-compose.yml`, `docker-compose.dev.yml`, `nginx/nginx.conf`, `.dockerignore` files, and GitHub Actions CI/Dependabot/community files.

## [0.7.0] — Phase 7: Advanced AI & Security Features
- Added optional `google-genai` threat analyst with strict PII redaction, prompt-injection fencing, and local deterministic fallback.
- Added `ZORO AI Analyst` (`/assistant`), Leaflet Threat Map (`/threat-map`) with Haversine impossible-travel advisory, ReportLab PDF Report Center (`/reports`), isolated Security Simulation Lab (`/admin/simulator`), and Advanced Analytics (`/admin/analytics`).

## [0.6.0] — Phase 6: Real-Time Security System
- Added `SecurityAlert`, `Notification`, `SecurityAuditLog`, and optional TOTP MFA (Fernet-encrypted secret, local SVG QR, replay prevention, SHA-256 single-use recovery codes).
- Added authenticated `WS /api/v1/ws/security`, `SecurityPolicyEngine` (default `MONITOR_ONLY`), bounded rate limiter, and bulk session revocation.

## [0.5.0] — Phase 5: Premium Security Dashboard
- Redesigned SOC-inspired Titanium & Platinum dashboard with route-level code splitting (reduced main chunk from `929.52 kB` to `108.23 kB`).

## [0.4.0] — Phase 4: AI/ML Anomaly Detection
- Trained Isolation Forest (`isoforest-20261230075820`) on 12,000 reproducible synthetic samples with hybrid 60/40 risk scoring and deterministic explanations.

## [0.3.0] — Phase 3: Login Activity Monitoring
- Added `LoginEvent`, `KnownDevice`, trusted-proxy IP parsing, offline GeoIP support, and leak-free ML feature extraction.

## [0.2.0] — Phase 2: Secure Authentication System
- Added Argon2id password hashing, 15m JWT access + 7d rotating refresh tokens in `HttpOnly` cookies, CSRF protection, and RBAC.

## [0.1.0] — Phase 1: Project Foundation
- Initialized React/Vite/Tailwind v4 frontend and FastAPI/SQLAlchemy/Alembic backend.
