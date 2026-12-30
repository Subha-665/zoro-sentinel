# ZORO SENTINEL — Single-Origin Production Dockerfile (React SPA + FastAPI + WebSockets)
# Designed for Render Free Web Service (zero paid custom domain, same-origin HttpOnly cookies).

# Stage 1: Build React/Vite frontend (empty VITE_API_BASE_URL/VITE_WS_BASE_URL = same origin)
FROM node:22-alpine AS frontend-builder
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ .
ENV VITE_API_BASE_URL=""
ENV VITE_WS_BASE_URL=""
RUN npm run build

# Stage 2: Build Python virtualenv + install pinned deps (no Pillow / no ReportLab)
FROM python:3.13-slim AS python-builder
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY backend/requirements.txt .
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install -r requirements.txt "redis>=5.2.0"

# Stage 3: Minimal non-root runtime image with deterministic build-time Isolation Forest artifact
FROM python:3.13-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    SERVE_FRONTEND=true \
    FRONTEND_DIST_DIR=/app/static

RUN groupadd --gid 10001 zoro \
    && useradd --uid 10001 --gid zoro --shell /usr/sbin/nologin --create-home zoro

WORKDIR /app
COPY --from=python-builder /opt/venv /opt/venv
COPY --chown=zoro:zoro backend/app ./app
COPY --chown=zoro:zoro backend/alembic ./alembic
COPY --chown=zoro:zoro backend/alembic.ini ./alembic.ini
COPY --from=frontend-builder --chown=zoro:zoro /frontend/dist ./static

RUN mkdir -p /app/ml_artifacts /app/ml_data && chown -R zoro:zoro /app/ml_artifacts /app/ml_data

USER zoro

# Deterministically generate synthetic dataset & train trusted Isolation Forest artifact at build time
# (never commits private telemetry or binary .joblib files to Git; works on ephemeral free filesystems).
RUN python -m app.cli.generate_dataset --samples 12000 --seed 42 \
    && python -m app.cli.train_model \
    && rm -rf /app/ml_data/*

EXPOSE 10000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD python -c "import os, urllib.request; p=os.environ.get('PORT','10000'); urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=3)" || exit 1

CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-10000} --workers 1"]
