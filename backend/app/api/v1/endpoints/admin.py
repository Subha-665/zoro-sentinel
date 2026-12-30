"""Administrator-only RBAC endpoints (Phase 2)."""

from __future__ import annotations

import logging
import uuid

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.database.base import utc_now
from app.database.session import SessionLocal, check_database_connection, get_db
from app.ml.config import FEATURE_SCHEMA_VERSION
from app.ml.predictor import AnomalyPredictor
from app.models.activity import KnownDevice, LoginEvent
from app.models.anomaly import AnomalyAssessment
from app.models.user import User
from app.realtime.manager import SecurityWebSocketManager
from app.schemas.auth import (
    AdminUserListResponse,
    AdminUserStatusUpdateRequest,
    UserPublic,
)
from app.schemas.common import DatabaseHealth
from app.security.dependencies import require_admin, require_csrf
from app.services.alert_service import create_security_alert
from app.services.audit_service import record_audit_log
from app.services.auth_service import revoke_all_user_sessions


class AdminOverviewResponse(BaseModel):
    """Safe read-only account counts for admin platform overview."""

    total_users: int
    active_users: int
    inactive_users: int
    admin_count: int


class MlHealthInfo(BaseModel):
    available: bool
    detection_mode: str
    model_version: str | None = None
    feature_schema_version: str


class TelemetryCountsInfo(BaseModel):
    total_login_events: int
    total_assessments: int
    total_known_devices: int


class SystemHealthResponse(BaseModel):
    """Verifiable system health snapshot without fabricated host/CPU/memory metrics."""

    api_status: str
    app_version: str
    environment: str
    timestamp: str
    database: DatabaseHealth
    ml_model: MlHealthInfo
    telemetry: TelemetryCountsInfo

logger = logging.getLogger("zoro_sentinel.api.admin")

router = APIRouter(prefix="/admin", tags=["Administration"])


@router.get(
    "/users",
    response_model=AdminUserListResponse,
    summary="List registered user accounts (Admin only)",
)
async def list_users(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminUserListResponse:
    """Return safe account metadata for administrators."""
    total = db.query(User).count()
    rows = (
        db.query(User)
        .order_by(User.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return AdminUserListResponse(
        users=[UserPublic.model_validate(user) for user in rows],
        total=total,
    )


@router.patch(
    "/users/{user_id}/status",
    response_model=UserPublic,
    dependencies=[Depends(require_csrf)],
    summary="Activate or deactivate a user account (Admin only)",
)
async def update_user_status(
    user_id: uuid.UUID,
    payload: AdminUserStatusUpdateRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> UserPublic:
    """Toggle account active status; revokes all active sessions when deactivating."""
    if user_id == admin.id and not payload.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot deactivate their own account.",
        )

    target = db.query(User).filter(User.id == user_id).first()
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User account not found.",
        )

    target.is_active = payload.is_active
    target.updated_at = utc_now()
    db.commit()
    db.refresh(target)

    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    session_factory: sessionmaker[Session] = getattr(
        request.app.state, "session_factory", SessionLocal
    )
    ws_manager: SecurityWebSocketManager | None = getattr(
        request.app.state, "ws_manager", None
    )

    if not payload.is_active:
        revoke_all_user_sessions(db, user_id=target.id)
        create_security_alert(
            session_factory,
            settings=settings,
            alert_type="admin_account_deactivated",
            severity="high",
            title="Account Deactivated by Administrator",
            description="All active sessions for this account were revoked due to administrative deactivation.",
            user_id=target.id,
            reason_codes=["admin_account_deactivated"],
            dedup_scope=f"deactivate:{target.id}",
            ws_manager=ws_manager,
        )
        if ws_manager is not None:
            await ws_manager.disconnect_user(target.id, reason="account_disabled")

    record_audit_log(
        db,
        actor_user_id=admin.id,
        action_type="admin_account_activated" if payload.is_active else "admin_account_deactivated",
        target_resource=f"user:{target.id}",
        metadata={"is_active": target.is_active},
    )

    logger.info(
        "Admin updated user activation status",
        extra={
            "extra_fields": {
                "event": "admin_user_status_updated",
                "admin_id": str(admin.id),
                "target_user_id": str(target.id),
                "is_active": target.is_active,
            }
        },
    )
    return UserPublic.model_validate(target)


@router.get(
    "/overview",
    response_model=AdminOverviewResponse,
    summary="Get safe account totals for administrator overview (Admin only)",
)
async def get_admin_overview(
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminOverviewResponse:
    total_users = int(db.query(func.count(User.id)).scalar() or 0)
    active_users = int(
        db.query(func.count(User.id)).filter(User.is_active.is_(True)).scalar() or 0
    )
    admin_count = int(
        db.query(func.count(User.id)).filter(User.role == "admin").scalar() or 0
    )
    return AdminOverviewResponse(
        total_users=total_users,
        active_users=active_users,
        inactive_users=max(0, total_users - active_users),
        admin_count=admin_count,
    )


@router.get(
    "/system/health",
    response_model=SystemHealthResponse,
    summary="Inspect verifiable API, DB, ML, and telemetry status (Admin only)",
)
async def get_admin_system_health(
    request: Request,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> SystemHealthResponse:
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    active_engine = getattr(request.app.state, "db_engine", None)
    db_connected, db_error = check_database_connection(active_engine)

    predictor: AnomalyPredictor | None = getattr(request.app.state, "anomaly_predictor", None)
    ml_available = bool(predictor and predictor.is_available and predictor.metadata)
    ml_info = MlHealthInfo(
        available=ml_available,
        detection_mode="ml_hybrid" if ml_available else "rules_fallback",
        model_version=predictor.metadata.model_version if ml_available and predictor.metadata else None,
        feature_schema_version=predictor.metadata.feature_schema_version
        if ml_available and predictor.metadata
        else FEATURE_SCHEMA_VERSION,
    )

    telemetry = TelemetryCountsInfo(
        total_login_events=int(db.query(func.count(LoginEvent.id)).scalar() or 0),
        total_assessments=int(db.query(func.count(AnomalyAssessment.id)).scalar() or 0),
        total_known_devices=int(db.query(func.count(KnownDevice.id)).scalar() or 0),
    )

    return SystemHealthResponse(
        api_status="operational" if db_connected else "degraded",
        app_version=settings.app_version,
        environment=settings.environment,
        timestamp=datetime.now(timezone.utc).isoformat(),
        database=DatabaseHealth(
            backend=settings.database_backend,
            connected=db_connected,
            error=db_error,
        ),
        ml_model=ml_info,
        telemetry=telemetry,
    )
