"""ZORO SENTINEL — FastAPI Application Entry Point (Phase 1)."""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import sessionmaker
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging, request_id_ctx
from app.database.session import build_engine, check_database_connection
from app.ml.predictor import AnomalyPredictor
from app.realtime.manager import SecurityWebSocketManager
from app.realtime.redis_bus import RedisEventBus
from app.schemas.common import DatabaseHealth, HealthResponse, RootResponse
from app.security.cookies import CSRF_HEADER_NAME
from app.security.rate_limit import create_rate_limiter
from app.services.anomaly_service import sync_model_registry_entry
from app.services.policy_engine import SecurityPolicyEngine

logger = logging.getLogger("zoro_sentinel.app")


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Application factory enabling clean testing and environment isolation."""
    settings = custom_settings or get_settings()
    configure_logging(level=settings.log_level, log_format=settings.log_format)
    db_engine = build_engine(settings)
    session_factory = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=db_engine,
        expire_on_commit=False,
    )
    login_rate_limiter = create_rate_limiter(
        redis_url=settings.redis_url,
        max_attempts=settings.login_rate_limit_max_attempts,
        window_seconds=settings.login_rate_limit_window_seconds,
        max_buckets=settings.rate_limit_max_buckets,
    )
    anomaly_predictor = AnomalyPredictor(
        expected_artifact_sha256=settings.expected_model_sha256,
        max_in_flight=settings.ml_max_in_flight,
    )
    ws_manager = SecurityWebSocketManager(
        max_connections_per_user=settings.ws_max_connections_per_user
    )
    redis_bus = RedisEventBus(redis_url=settings.redis_url)
    policy_engine = SecurityPolicyEngine(mode=settings.security_policy_mode)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.settings = settings
        application.state.db_engine = db_engine
        application.state.session_factory = session_factory
        application.state.login_rate_limiter = login_rate_limiter
        application.state.anomaly_predictor = anomaly_predictor
        application.state.ws_manager = ws_manager
        application.state.redis_bus = redis_bus
        application.state.policy_engine = policy_engine
        ws_manager.bind_loop(asyncio.get_running_loop())
        if settings.redis_url.strip():
            connected = redis_bus.connect()
            if settings.require_redis_in_production and settings.environment == "production" and not connected:
                raise RuntimeError("REDIS_URL is required and unreachable in production.")
            if connected:
                ws_manager.attach_redis_bus(redis_bus)
                await redis_bus.start_listener(ws_manager.handle_remote_event)
        db_connected, db_error = check_database_connection(db_engine)
        if db_connected and settings.environment != "test":
            sync_model_registry_entry(session_factory, anomaly_predictor)
        logger.info(
            "Starting %s (%s) — environment=%s database=%s connected=%s ml_available=%s",
            settings.app_name,
            settings.app_phase,
            settings.environment,
            settings.database_backend,
            db_connected,
            anomaly_predictor.is_available,
            extra={
                "extra_fields": {
                    "phase": settings.app_phase,
                    "environment": settings.environment,
                    "database_backend": settings.database_backend,
                    "database_connected": db_connected,
                    "database_error": db_error,
                    "ml_available": anomaly_predictor.is_available,
                }
            },
        )
        yield
        await redis_bus.close()
        anomaly_predictor.shutdown()
        db_engine.dispose()
        logger.info("Shutting down %s", settings.app_name)

    app = FastAPI(
        title=settings.app_name,
        description=(
            "Unauthorized Access & Login Anomaly Detector. "
            f"{settings.app_tagline} ({settings.app_phase})"
        ),
        version=settings.app_version,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url="/redoc" if settings.docs_enabled else None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.db_engine = db_engine
    app.state.session_factory = session_factory
    app.state.login_rate_limiter = login_rate_limiter
    app.state.anomaly_predictor = anomaly_predictor
    app.state.ws_manager = ws_manager
    app.state.redis_bus = redis_bus
    app.state.policy_engine = policy_engine

    if settings.allowed_host_list:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_host_list)

    # Restricted development CORS configuration sourced from environment.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-Request-ID", CSRF_HEADER_NAME],
        expose_headers=["X-Request-ID", CSRF_HEADER_NAME],
    )

    @app.middleware("http")
    async def request_context_middleware(
        request: Request, call_next
    ) -> Response:
        req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        token = request_id_ctx.set(req_id)
        started = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            request_id_ctx.reset(token)

        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        if request.url.path.startswith("/api/"):
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        elif not request.url.path.startswith(("/docs", "/redoc")):
            if settings.serve_frontend:
                response.headers["Content-Security-Policy"] = (
                    "default-src 'self'; script-src 'self'; "
                    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                    "font-src 'self' https://fonts.gstatic.com data:; "
                    "img-src 'self' data: blob: https://*.tile.openstreetmap.org; "
                    "connect-src 'self' ws: wss:; frame-ancestors 'none'; "
                    "base-uri 'self'; form-action 'self'"
                )
            else:
                response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        if settings.cookie_secure or settings.environment == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        logger.info(
            "%s %s -> %s (%.2fms)",
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
            extra={
                "extra_fields": {
                    "request_id": req_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                    "duration_ms": duration_ms,
                }
            },
        )
        return response

    register_exception_handlers(app, debug=settings.debug)

    @app.get("/", response_model=RootResponse, tags=["Meta"], summary="Service root")
    async def root() -> RootResponse:
        return RootResponse(
            service=settings.app_name,
            tagline=settings.app_tagline,
            version=settings.app_version,
            phase=settings.app_phase,
            environment=settings.environment,
            docs_url="/docs",
            health_url="/health",
            api_status_url=f"{settings.api_v1_prefix}/status",
        )

    @app.get(
        "/health",
        response_model=HealthResponse,
        tags=["Health"],
        summary="Health check",
    )
    async def health(request: Request) -> HealthResponse:
        active_settings: Settings = request.app.state.settings
        active_engine = request.app.state.db_engine
        db_connected, db_error = check_database_connection(active_engine)
        return HealthResponse(
            status="ok" if db_connected else "degraded",
            service=active_settings.app_name,
            version=active_settings.app_version,
            environment=active_settings.environment,
            timestamp=datetime.now(timezone.utc).isoformat(),
            database=DatabaseHealth(
                backend=active_settings.database_backend,
                connected=db_connected,
                error=db_error,
            ),
        )

    app.include_router(api_v1_router, prefix=settings.api_v1_prefix)

    # Single-Origin Deployment: Serve compiled React SPA when SERVE_FRONTEND=true.
    if settings.serve_frontend:
        dist_dir = (
            Path(settings.frontend_dist_dir).resolve()
            if settings.frontend_dist_dir.strip()
            else (Path(__file__).resolve().parents[2] / "static").resolve()
        )
        index_file = dist_dir / "index.html"
        if index_file.is_file():
            assets_dir = dist_dir / "assets"
            if assets_dir.is_dir():
                app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="spa-assets")

            # Override JSON root with SPA index.html strictly when serving single-origin.
            app.router.routes = [
                r for r in app.router.routes if not (getattr(r, "path", None) == "/" and "GET" in getattr(r, "methods", set()))
            ]

            @app.get("/", include_in_schema=False)
            async def spa_root() -> FileResponse:
                return FileResponse(index_file)

            @app.get("/{full_path:path}", include_in_schema=False)
            async def spa_catch_all(full_path: str) -> FileResponse:
                if full_path.startswith("api/") or full_path in ("api", "docs", "redoc", "openapi.json"):
                    raise HTTPException(status_code=404, detail="Not Found")
                candidate = (dist_dir / full_path).resolve()
                if candidate.is_relative_to(dist_dir) and candidate.is_file():
                    return FileResponse(candidate)
                return FileResponse(index_file)

    return app


app = create_app()
