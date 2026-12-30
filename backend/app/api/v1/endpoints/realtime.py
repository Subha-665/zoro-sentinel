"""Phase 6 WebSocket, Notifications, Security Alerts, and Audit Log API endpoints."""

from __future__ import annotations

import asyncio
import math
import uuid
from datetime import datetime

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.database.base import utc_now
from app.database.session import SessionLocal, get_db
from app.models.realtime import Notification, SecurityAlert, SecurityAuditLog
from app.models.session import AuthSession
from app.models.user import User
from app.realtime.manager import SecurityWebSocketManager, build_event_envelope
from app.schemas.realtime import (
    AlertSeverity,
    AlertStatus,
    AlertSummaryResponse,
    AuditLogPublic,
    NotificationPublic,
    PaginatedAdminAlertsResponse,
    PaginatedAuditLogsResponse,
    PaginatedNotificationsResponse,
    PaginatedUserAlertsResponse,
    SecurityAlertAdmin,
    SecurityAlertPublic,
    UnreadCountResponse,
)
from app.security.cookies import ACCESS_COOKIE_NAME
from app.security.dependencies import get_current_user, require_admin, require_csrf
from app.security.tokens import decode_access_token
from app.services.alert_service import (
    _to_admin_alert,
    _to_public_alert,
    build_alert_summary,
    list_notifications,
    query_alerts,
)
from app.services.audit_service import record_audit_log

ws_router = APIRouter(tags=["Real-Time WebSocket"])
notifications_router = APIRouter(prefix="/notifications", tags=["Notifications"])
user_alerts_router = APIRouter(prefix="/alerts", tags=["Security Alerts"])
admin_alerts_router = APIRouter(prefix="/admin/alerts", tags=["Admin Alerts"])
admin_audit_router = APIRouter(prefix="/admin/audit-logs", tags=["Admin Audit Logs"])


def _get_ws_manager(request: Request) -> SecurityWebSocketManager | None:
    return getattr(request.app.state, "ws_manager", None)


@ws_router.websocket("/ws/security")
async def security_websocket(websocket: WebSocket) -> None:
    """Authenticated WebSocket authenticated strictly via HttpOnly cookie (never query params)."""
    settings: Settings = getattr(websocket.app.state, "settings", None) or get_settings()
    session_factory: sessionmaker[Session] = getattr(
        websocket.app.state, "session_factory", SessionLocal
    )
    manager: SecurityWebSocketManager | None = getattr(
        websocket.app.state, "ws_manager", None
    )

    # Reject any query-string token attempts explicitly.
    if any(k in websocket.query_params for k in ("token", "access_token", "jwt")):
        await websocket.close(code=4401, reason="Query string tokens forbidden")
        return

    # Validate Origin allowlist before accepting handshake.
    origin = (websocket.headers.get("origin") or "").rstrip("/")
    allowed_origins = set(settings.cors_origin_list)
    if origin and origin not in allowed_origins:
        await websocket.close(code=4403, reason="Origin not permitted")
        return

    raw_token = websocket.cookies.get(ACCESS_COOKIE_NAME)
    if not raw_token or manager is None:
        await websocket.close(code=4401, reason="Authentication required")
        return

    claims = decode_access_token(raw_token, settings)
    if claims is None:
        await websocket.close(code=4401, reason="Invalid or expired token")
        return

    # Confirm session is active and user exists/active in DB.
    db = session_factory()
    try:
        sess = (
            db.query(AuthSession)
            .filter(
                AuthSession.id == claims.session_id,
                AuthSession.user_id == claims.user_id,
            )
            .first()
        )
        user = db.query(User).filter(User.id == claims.user_id).first()
        now = utc_now()
        if (
            sess is None
            or sess.revoked_at is not None
            or sess.expires_at <= now
            or user is None
            or not user.is_active
        ):
            await websocket.close(code=4401, reason="Session inactive or revoked")
            return
        is_admin = user.role == "admin"
    finally:
        db.close()

    await websocket.accept()
    manager.bind_loop(asyncio.get_running_loop())
    conn = await manager.register(
        websocket=websocket,
        user_id=claims.user_id,
        session_id=claims.session_id,
        is_admin=is_admin,
    )
    if conn is None:
        await websocket.close(code=4429, reason="Connection limit reached")
        return

    await websocket.send_json(
        build_event_envelope(
            event_type="connection_established",
            severity="info",
            payload={"role": "admin" if is_admin else "user"},
        )
    )

    async def _sender_loop() -> None:
        while True:
            try:
                msg = await asyncio.wait_for(
                    conn.queue.get(), timeout=settings.ws_heartbeat_seconds
                )
                await websocket.send_json(msg)
            except asyncio.TimeoutError:
                # Periodic heartbeat + live session validity check.
                chk_db = session_factory()
                try:
                    live = (
                        chk_db.query(AuthSession.revoked_at, AuthSession.expires_at)
                        .filter(AuthSession.id == claims.session_id)
                        .first()
                    )
                    if live is None or live[0] is not None or live[1] <= utc_now():
                        await websocket.close(code=4401, reason="Session expired")
                        return
                finally:
                    chk_db.close()
                await websocket.send_json(
                    build_event_envelope(
                        event_type="heartbeat", severity="info", payload={"ok": True}
                    )
                )

    sender_task = asyncio.create_task(_sender_loop())
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_json(
                    build_event_envelope(
                        event_type="pong", severity="info", payload={"ok": True}
                    )
                )
    except WebSocketDisconnect:
        pass
    finally:
        sender_task.cancel()
        try:
            await sender_task
        except (asyncio.CancelledError, Exception):
            pass
        await manager.unregister(conn)


@notifications_router.get(
    "",
    response_model=PaginatedNotificationsResponse,
    summary="List notifications belonging to the authenticated user",
)
async def get_my_notifications(
    page: int = Query(default=1, ge=1, le=500),
    page_size: int = Query(default=20, ge=1, le=100),
    unread_only: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedNotificationsResponse:
    items, total, total_pages = list_notifications(
        db,
        recipient_user_id=current_user.id,
        page=page,
        page_size=page_size,
        unread_only=unread_only,
    )
    return PaginatedNotificationsResponse(
        notifications=items, total=total, page=page, page_size=page_size, total_pages=total_pages
    )


@notifications_router.get(
    "/unread-count",
    response_model=UnreadCountResponse,
    summary="Get unread notification count for the authenticated user",
)
async def get_unread_count(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UnreadCountResponse:
    cnt = int(
        db.query(Notification)
        .filter(
            Notification.recipient_user_id == current_user.id,
            Notification.is_read.is_(False),
        )
        .count()
    )
    return UnreadCountResponse(unread_count=cnt)


@notifications_router.patch(
    "/{notification_id}/read",
    response_model=NotificationPublic,
    dependencies=[Depends(require_csrf)],
    summary="Mark a notification as read",
)
async def mark_notification_read(
    notification_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> NotificationPublic:
    row = (
        db.query(Notification)
        .filter(
            Notification.id == notification_id,
            Notification.recipient_user_id == current_user.id,
        )
        .first()
    )
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found."
        )
    if not row.is_read:
        row.is_read = True
        row.read_at = utc_now()
        db.commit()
        db.refresh(row)

    manager = _get_ws_manager(request)
    if manager is not None:
        await manager.send_to_user(
            current_user.id,
            build_event_envelope(
                event_type="notification_read",
                severity="info",
                payload={"notification_id": str(row.id)},
            ),
        )
    return NotificationPublic.model_validate(row)


@notifications_router.post(
    "/read-all",
    response_model=dict[str, int],
    dependencies=[Depends(require_csrf)],
    summary="Mark all of the current user's notifications as read",
)
async def mark_all_notifications_read(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    now = utc_now()
    updated = (
        db.query(Notification)
        .filter(
            Notification.recipient_user_id == current_user.id,
            Notification.is_read.is_(False),
        )
        .update({Notification.is_read: True, Notification.read_at: now}, synchronize_session=False)
    )
    db.commit()
    manager = _get_ws_manager(request)
    if manager is not None and updated > 0:
        await manager.send_to_user(
            current_user.id,
            build_event_envelope(
                event_type="notification_read",
                severity="info",
                payload={"all": True, "updated": int(updated)},
            ),
        )
    return {"updated": int(updated)}


@user_alerts_router.get(
    "/me",
    response_model=PaginatedUserAlertsResponse,
    summary="List security alerts for the authenticated user",
)
async def get_my_alerts(
    page: int = Query(default=1, ge=1, le=500),
    page_size: int = Query(default=20, ge=1, le=100),
    severity: AlertSeverity | None = Query(default=None),
    alert_status: AlertStatus | None = Query(default=None, alias="status"),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    search: str | None = Query(default=None, max_length=100),
    sort_order: str = Query(default="desc", pattern="^(asc|desc)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedUserAlertsResponse:
    items, total, total_pages = query_alerts(
        db,
        user_id=current_user.id,
        admin_view=False,
        page=page,
        page_size=page_size,
        severity=severity,
        status_filter=alert_status,
        start_date=start_date,
        end_date=end_date,
        search=search,
        sort_order=sort_order,
    )
    return PaginatedUserAlertsResponse(
        alerts=items, total=total, page=page, page_size=page_size, total_pages=total_pages
    )


@user_alerts_router.get(
    "/me/{alert_id}",
    response_model=SecurityAlertPublic,
    summary="Get detail of a security alert owned by the authenticated user",
)
async def get_my_alert_detail(
    alert_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SecurityAlertPublic:
    row = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.id == alert_id, SecurityAlert.user_id == current_user.id)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    return _to_public_alert(row)


@admin_alerts_router.get(
    "",
    response_model=PaginatedAdminAlertsResponse,
    summary="List platform-wide security alerts (Admin only)",
)
async def get_admin_alerts(
    page: int = Query(default=1, ge=1, le=500),
    page_size: int = Query(default=25, ge=1, le=100),
    severity: AlertSeverity | None = Query(default=None),
    alert_status: AlertStatus | None = Query(default=None, alias="status"),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    search: str | None = Query(default=None, max_length=100),
    sort_order: str = Query(default="desc", pattern="^(asc|desc)$"),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> PaginatedAdminAlertsResponse:
    items, total, total_pages = query_alerts(
        db,
        user_id=None,
        admin_view=True,
        page=page,
        page_size=page_size,
        severity=severity,
        status_filter=alert_status,
        start_date=start_date,
        end_date=end_date,
        search=search,
        sort_order=sort_order,
    )
    return PaginatedAdminAlertsResponse(
        alerts=items, total=total, page=page, page_size=page_size, total_pages=total_pages
    )


@admin_alerts_router.get(
    "/summary",
    response_model=AlertSummaryResponse,
    summary="Get platform-wide alert summary (Admin only)",
)
async def get_admin_alert_summary(
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AlertSummaryResponse:
    return build_alert_summary(db, user_id=None)


@admin_alerts_router.get(
    "/{alert_id}",
    response_model=SecurityAlertAdmin,
    summary="Get admin security alert detail (Admin only)",
)
async def get_admin_alert_detail(
    alert_id: uuid.UUID,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> SecurityAlertAdmin:
    row = (
        db.query(SecurityAlert, User)
        .outerjoin(User, SecurityAlert.user_id == User.id)
        .filter(SecurityAlert.id == alert_id)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    return _to_admin_alert(row[0], row[1])


@admin_alerts_router.patch(
    "/{alert_id}/acknowledge",
    response_model=SecurityAlertAdmin,
    dependencies=[Depends(require_csrf)],
    summary="Acknowledge an open security alert (Admin only)",
)
async def acknowledge_alert(
    alert_id: uuid.UUID,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> SecurityAlertAdmin:
    row = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    if row.status == "resolved":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Resolved alerts cannot be reverted to acknowledged.",
        )
    row.status = "acknowledged"
    row.acknowledged_at = utc_now()
    db.commit()
    db.refresh(row)

    record_audit_log(
        db,
        actor_user_id=admin.id,
        action_type="alert_acknowledged",
        target_resource=f"security_alert:{row.id}",
        metadata={"severity": row.severity, "alert_type": row.alert_type},
    )

    manager = _get_ws_manager(request)
    if manager is not None:
        env = build_event_envelope(
            event_type="security_alert_updated",
            severity=row.severity,
            payload={"alert_id": str(row.id), "status": row.status},
        )
        await manager.broadcast_to_admins(env)
        if row.user_id is not None:
            await manager.send_to_user(row.user_id, env)

    owner = db.query(User).filter(User.id == row.user_id).first() if row.user_id else None
    return _to_admin_alert(row, owner)


@admin_alerts_router.patch(
    "/{alert_id}/resolve",
    response_model=SecurityAlertAdmin,
    dependencies=[Depends(require_csrf)],
    summary="Resolve a security alert (Admin only)",
)
async def resolve_alert(
    alert_id: uuid.UUID,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> SecurityAlertAdmin:
    row = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    now = utc_now()
    row.status = "resolved"
    if row.acknowledged_at is None:
        row.acknowledged_at = now
    row.resolved_at = now
    row.resolved_by = admin.id
    db.commit()
    db.refresh(row)

    record_audit_log(
        db,
        actor_user_id=admin.id,
        action_type="alert_resolved",
        target_resource=f"security_alert:{row.id}",
        metadata={"severity": row.severity, "alert_type": row.alert_type},
    )

    manager = _get_ws_manager(request)
    if manager is not None:
        env = build_event_envelope(
            event_type="security_alert_updated",
            severity=row.severity,
            payload={"alert_id": str(row.id), "status": row.status},
        )
        await manager.broadcast_to_admins(env)
        if row.user_id is not None:
            await manager.send_to_user(row.user_id, env)

    owner = db.query(User).filter(User.id == row.user_id).first() if row.user_id else None
    return _to_admin_alert(row, owner)


@admin_audit_router.get(
    "",
    response_model=PaginatedAuditLogsResponse,
    summary="Inspect security audit logs (Admin only)",
)
async def get_admin_audit_logs(
    page: int = Query(default=1, ge=1, le=500),
    page_size: int = Query(default=30, ge=1, le=100),
    action_type: str | None = Query(default=None, max_length=64),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> PaginatedAuditLogsResponse:
    query = db.query(SecurityAuditLog)
    if action_type:
        query = query.filter(SecurityAuditLog.action_type == action_type)
    total = int(query.count())
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
    rows = (
        query.order_by(SecurityAuditLog.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    items = [
        AuditLogPublic(
            id=r.id,
            actor_user_id=r.actor_user_id,
            action_type=r.action_type,
            target_resource=r.target_resource,
            metadata_json=r.metadata_json or {},
            request_id=r.request_id,
            outcome=r.outcome,
            created_at=r.created_at,
        )
        for r in rows
    ]
    return PaginatedAuditLogsResponse(
        logs=items, total=total, page=page, page_size=page_size, total_pages=total_pages
    )
