"""Protected Phase 4 Anomaly Detection and Admin ML Monitoring API endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.ml.predictor import AnomalyPredictor
from app.models.user import User
from app.schemas.anomaly import (
    AnomalyAssessmentAdmin,
    AnomalyAssessmentPublic,
    AnomalySortBy,
    AnomalySummaryResponse,
    DetectionSourceFilter,
    MlMetricsResponse,
    MlStatusResponse,
    PaginatedAdminAnomaliesResponse,
    PaginatedUserAnomaliesResponse,
    SortOrder,
)
from app.security.dependencies import get_current_user, require_admin
from app.services.anomaly_service import (
    build_anomaly_summary,
    build_ml_metrics,
    build_ml_status,
    get_assessment_by_id,
    query_assessments,
)

user_anomalies_router = APIRouter(prefix="/anomalies", tags=["Anomaly Detection"])
admin_anomalies_router = APIRouter(prefix="/admin/anomalies", tags=["Admin Anomalies"])
admin_ml_router = APIRouter(prefix="/admin/ml", tags=["Admin ML Monitoring"])


def _get_predictor(request: Request) -> AnomalyPredictor | None:
    return getattr(request.app.state, "anomaly_predictor", None)


@user_anomalies_router.get(
    "/me",
    response_model=PaginatedUserAnomaliesResponse,
    summary="List anomaly assessments for the authenticated user",
)
async def get_my_anomalies(
    page: int = Query(default=1, ge=1, le=1000),
    page_size: int = Query(default=20, ge=1, le=100),
    risk_level: str | None = Query(default=None, pattern="^(LOW|MEDIUM|HIGH|low|medium|high)$"),
    detection_source: DetectionSourceFilter | None = Query(default=None),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    search: str | None = Query(default=None, max_length=100),
    sort_by: AnomalySortBy = Query(default="created_at"),
    sort_order: SortOrder = Query(default="desc"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedUserAnomaliesResponse:
    items, total, total_pages = query_assessments(
        db,
        user_id=current_user.id,
        admin_view=False,
        page=page,
        page_size=page_size,
        risk_level=risk_level,
        detection_source=detection_source,
        start_date=start_date,
        end_date=end_date,
        search=search,
        sort_by=sort_by,
        sort_order=sort_order,
    )
    return PaginatedUserAnomaliesResponse(
        assessments=[i for i in items if isinstance(i, AnomalyAssessmentPublic)],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@user_anomalies_router.get(
    "/me/summary",
    response_model=AnomalySummaryResponse,
    summary="Get real anomaly assessment summary for the authenticated user",
)
async def get_my_anomaly_summary(
    days: int = Query(default=30, ge=1, le=365),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AnomalySummaryResponse:
    return build_anomaly_summary(
        db,
        user_id=current_user.id,
        days=days,
        start_date=start_date,
        end_date=end_date,
    )


@user_anomalies_router.get(
    "/me/{assessment_id}",
    response_model=AnomalyAssessmentPublic,
    summary="Get a specific anomaly assessment owned by the current user",
)
async def get_my_anomaly_detail(
    assessment_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AnomalyAssessmentPublic:
    detail = get_assessment_by_id(
        db, assessment_id=assessment_id, user_id=current_user.id, admin_view=False
    )
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Anomaly assessment not found.",
        )
    return detail  # type: ignore[return-value]


@admin_anomalies_router.get(
    "",
    response_model=PaginatedAdminAnomaliesResponse,
    summary="List platform-wide anomaly assessments (Admin only)",
)
async def get_admin_anomalies(
    page: int = Query(default=1, ge=1, le=1000),
    page_size: int = Query(default=25, ge=1, le=100),
    risk_level: str | None = Query(default=None, pattern="^(LOW|MEDIUM|HIGH|low|medium|high)$"),
    detection_source: DetectionSourceFilter | None = Query(default=None),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    search: str | None = Query(default=None, max_length=100),
    sort_by: AnomalySortBy = Query(default="created_at"),
    sort_order: SortOrder = Query(default="desc"),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> PaginatedAdminAnomaliesResponse:
    items, total, total_pages = query_assessments(
        db,
        user_id=None,
        admin_view=True,
        page=page,
        page_size=page_size,
        risk_level=risk_level,
        detection_source=detection_source,
        start_date=start_date,
        end_date=end_date,
        search=search,
        sort_by=sort_by,
        sort_order=sort_order,
    )
    return PaginatedAdminAnomaliesResponse(
        assessments=[i for i in items if isinstance(i, AnomalyAssessmentAdmin)],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@admin_anomalies_router.get(
    "/summary",
    response_model=AnomalySummaryResponse,
    summary="Get platform-wide anomaly summary (Admin only)",
)
async def get_admin_anomaly_summary(
    days: int = Query(default=30, ge=1, le=365),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AnomalySummaryResponse:
    return build_anomaly_summary(
        db,
        user_id=None,
        days=days,
        start_date=start_date,
        end_date=end_date,
    )


@admin_anomalies_router.get(
    "/{assessment_id}",
    response_model=AnomalyAssessmentAdmin,
    summary="Get detailed admin anomaly assessment including feature snapshot",
)
async def get_admin_anomaly_detail(
    assessment_id: uuid.UUID,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AnomalyAssessmentAdmin:
    detail = get_assessment_by_id(
        db, assessment_id=assessment_id, user_id=None, admin_view=True
    )
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Anomaly assessment not found.",
        )
    return detail  # type: ignore[return-value]


@admin_ml_router.get(
    "/status",
    response_model=MlStatusResponse,
    summary="Inspect loaded ML model status and detection mode (Admin only)",
)
async def get_ml_status(
    request: Request,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> MlStatusResponse:
    return build_ml_status(db, _get_predictor(request))


@admin_ml_router.get(
    "/metrics",
    response_model=MlMetricsResponse,
    summary="Inspect held-out evaluation metrics for active model (Admin only)",
)
async def get_ml_metrics(
    request: Request,
    _admin: User = Depends(require_admin),
) -> MlMetricsResponse:
    return build_ml_metrics(_get_predictor(request))
