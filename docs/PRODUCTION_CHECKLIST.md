# ZORO SENTINEL — Production Readiness Checklist

- [x] Strong CSPRNG `JWT_SECRET_KEY` (>=32 chars) enforced in `production`
- [x] Valid Fernet `MFA_ENCRYPTION_KEY` enforced in `production`
- [x] `COOKIE_SECURE=true` and `DEBUG=false` enforced in `production`
- [x] OpenAPI `/docs`, `/redoc`, `/openapi.json` disabled in `production`
- [x] `TrustedHostMiddleware` supported via `ALLOWED_HOSTS`
- [x] `CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` configured
- [x] External `EXPECTED_MODEL_SHA256` artifact pinning supported
- [x] Atomic DB guards for refresh-token rotation and single-use MFA recovery codes
- [x] Optional Redis pub/sub & distributed rate limiting wired with graceful dev fallback
- [x] Multi-stage non-root `Dockerfile`s, `docker-compose.yml`, and `nginx/nginx.conf` created
- [x] `.env`, `*.db`, `ml_data/`, `ml_artifacts/`, `*.mmdb` excluded in `.gitignore` & `.dockerignore`
- [ ] Run `docker compose up --build` on a host with Docker + PostgreSQL + Redis
- [ ] Configure real TLS certificate / reverse proxy (e.g., Caddy, Nginx + Certbot, or managed LB)
- [ ] Set `REQUIRE_REDIS_IN_PRODUCTION=true` for multi-worker deployments
- [ ] Upgrade `pillow` once upstream patches `CVE-2026-137940`
- [ ] Execute Playwright / manual browser visual QA across desktop, tablet, and mobile
- [ ] Configure automated PostgreSQL backups & restore drills (see `DATABASE_BACKUP_GUIDE.md`)
- [ ] Optionally configure local GeoIP `.mmdb` and/or `GEMINI_API_KEY` (with billing alerts)
