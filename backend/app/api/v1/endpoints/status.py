"""API v1 status endpoint reporting Phase 1 platform readiness."""

from __future__ import annotations

import time
from datetime import datetime, timezone

from fastapi import APIRouter, Request

from app.core.config import Settings, get_settings
from app.database.session import check_database_connection
from app.schemas.common import ApiStatusResponse, DatabaseHealth, ModuleStatus

router = APIRouter(tags=["Status"])

_START_TIME = time.monotonic()


def _planned_modules() -> list[ModuleStatus]:
    return [
        ModuleStatus(name="Project Foundation", phase="Phase 1", status="ready"),
        ModuleStatus(name="Authentication System", phase="Phase 2", status="ready"),
        ModuleStatus(name="Login Activity Monitoring", phase="Phase 3", status="ready"),
        ModuleStatus(name="AI/ML Anomaly Detection", phase="Phase 4", status="ready"),
        ModuleStatus(name="Security Dashboard Analytics", phase="Phase 5", status="ready"),
        ModuleStatus(name="Real-Time WebSocket Alerts", phase="Phase 6", status="ready"),
        ModuleStatus(name="Advanced Threat Features", phase="Phase 7", status="ready"),
        ModuleStatus(name="Testing, Optimization & Deployment", phase="Phase 8", status="ready"),
    ]


@router.get(
    "/status",
    response_model=ApiStatusResponse,
    summary="Get API v1 foundation status",
)
async def get_api_status(request: Request) -> ApiStatusResponse:
    """Return service metadata, database connectivity, and phase module readiness."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    db_engine = getattr(request.app.state, "db_engine", None)
    db_connected, db_error = check_database_connection(db_engine)
    overall = "operational" if db_connected else "degraded"

    return ApiStatusResponse(
        service=settings.app_name,
        tagline=settings.app_tagline,
        api_version="v1",
        app_version=settings.app_version,
        phase=settings.app_phase,
        environment=settings.environment,
        status=overall,
        uptime_seconds=round(max(0.0, time.monotonic() - _START_TIME), 2),
        timestamp=datetime.now(timezone.utc).isoformat(),
        database=DatabaseHealth(
            backend=settings.database_backend,
            connected=db_connected,
            error=db_error,
        ),
        cors_origins_configured=len(settings.cors_origin_list),
        modules=_planned_modules(),
    )
