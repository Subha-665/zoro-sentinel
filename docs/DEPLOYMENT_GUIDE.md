# ZORO SENTINEL — Deployment Guide

## Option A: Local Docker Compose Deployment
Prerequisites: Docker Engine + Compose plugin.
1. Copy root `.env.example` to `.env.prod` and populate **strong random values**:
   - `POSTGRES_PASSWORD`
   - `JWT_SECRET_KEY`: `python -c "import secrets; print(secrets.token_urlsafe(48))"`
   - `MFA_ENCRYPTION_KEY`: `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`
   - `CORS_ORIGINS=https://your-domain.example` (or `http://localhost:8080` with `docker-compose.dev.yml`)
2. Start locally (HTTP dev override):
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.dev.yml --env-file .env.prod up --build
   ```
3. Build/generate the trusted ML artifact inside the backend container (optional; falls back cleanly to deterministic rules if omitted):
   ```bash
   docker compose exec backend python -m app.cli.generate_dataset
   docker compose exec backend python -m app.cli.train_model
   ```
4. Initialize the first administrator interactively:
   ```bash
   docker compose exec backend python -m app.cli.create_admin
   ```

## Option B: Hosted Frontend + Backend + Managed PostgreSQL & Redis
- **Backend:** Deploy `backend/Dockerfile` with managed PostgreSQL (`DATABASE_URL=postgresql+psycopg://...`) and managed Redis (`REDIS_URL=redis://...`), ensuring WebSocket upgrade support and persistent read-only volume for `/app/ml_artifacts`.
- **Frontend:** Build `frontend/` (`npm ci && npm run build`) and serve behind a CDN/proxy routing `/api/*` and `/api/v1/ws/*` same-origin to the backend so `HttpOnly` + `SameSite=Lax` cookies work seamlessly.
- **Required secrets:** `JWT_SECRET_KEY`, `MFA_ENCRYPTION_KEY`, `CORS_ORIGINS`, `ALLOWED_HOSTS`, `TRUSTED_PROXIES`, optional `EXPECTED_MODEL_SHA256`, optional `GEMINI_API_KEY`.

## Option C: Single VPS with Docker Compose & HTTPS Reverse Proxy
- Place Caddy or Nginx + Certbot in front of port `8080` to terminate TLS (`443` → `127.0.0.1:8080`), enforce HTTP→HTTPS redirect, and enable the commented `Strict-Transport-Security` header in `nginx/nginx.conf`.
- Enable `restart: unless-stopped` (already configured in `docker-compose.yml`), firewall ports `5432`/`6379`/`8000` off the public interface, and schedule daily PostgreSQL backups (`DATABASE_BACKUP_GUIDE.md`).

> **Note:** No hosting provider pricing/free tier is assumed. Do not deploy publicly without TLS and completing `PRODUCTION_CHECKLIST.md`.
