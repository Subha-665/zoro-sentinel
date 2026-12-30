"""Phase 7 Admin-only Advanced Security Analytics endpoint."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.user import User
from app.schemas.phase7 import AdvancedAnalyticsResponse
from app.security.dependencies import require_admin
from app.services.analytics_service import build_advanced_analytics

analytics_router = APIRouter(prefix="/admin/analytics", tags=["Admin Advanced Analytics"])


@analytics_router.get(
    "",
    response_model=AdvancedAnalyticsResponse,
    summary="Get operational platform security analytics (Admin only)",
)
async def get_admin_analytics(
    request: Request,
    days: int = Query(default=30, ge=1, le=365),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdvancedAnalyticsResponse:
    return build_advanced_analytics(
        db,
        days=days,
        start_date=start_date,
        end_date=end_date,
        predictor=getattr(request.app.state, "anomaly_predictor", None),
    )
