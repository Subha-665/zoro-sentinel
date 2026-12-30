"""Phase 7 Geolocation Threat Map & Impossible-Travel Advisory endpoints."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.database.session import get_db
from app.models.user import User
from app.schemas.phase7 import GeoActivityResponse
from app.security.dependencies import get_current_user, require_admin
from app.services.geo_service import query_geo_activity

user_geo_router = APIRouter(prefix="/geo", tags=["Threat Map & Geolocation"])
admin_geo_router = APIRouter(prefix="/admin/geo", tags=["Admin Threat Map"])


def _get_settings(request: Request) -> Settings:
    return getattr(request.app.state, "settings", None) or get_settings()


@user_geo_router.get(
    "/activity",
    response_model=GeoActivityResponse,
    summary="Get approximate login locations for the authenticated user",
)
async def get_my_geo_activity(
    request: Request,
    days: int = Query(default=30, ge=1, le=365),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    risk_level: str | None = Query(default=None, pattern="^(LOW|MEDIUM|HIGH|low|medium|high)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> GeoActivityResponse:
    return query_geo_activity(
        db,
        settings=_get_settings(request),
        user_id=current_user.id,
        days=days,
        start_date=start_date,
        end_date=end_date,
        risk_level=risk_level,
    )


@admin_geo_router.get(
    "/activity",
    response_model=GeoActivityResponse,
    summary="Get authorized platform-wide approximate login locations (Admin only)",
)
async def get_admin_geo_activity(
    request: Request,
    days: int = Query(default=30, ge=1, le=365),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    risk_level: str | None = Query(default=None, pattern="^(LOW|MEDIUM|HIGH|low|medium|high)$"),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> GeoActivityResponse:
    return query_geo_activity(
        db,
        settings=_get_settings(request),
        user_id=None,
        days=days,
        start_date=start_date,
        end_date=end_date,
        risk_level=risk_level,
    )
