"""Rollback-safe security alert generation, deduplication, and notification delivery."""

from __future__ import annotations

import hashlib
import logging
import math
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.database.base import utc_now
from app.models.realtime import Notification, SecurityAlert
from app.models.user import User
from app.realtime.manager import SecurityWebSocketManager, build_event_envelope
from app.schemas.realtime import (
    AlertSummaryResponse,
    NotificationPublic,
    SecurityAlertAdmin,
    SecurityAlertPublic,
    SeverityCount,
)

logger = logging.getLogger("zoro_sentinel.alerts")


def _build_dedup_key(
    *,
    alert_type: str,
    user_id: uuid.UUID | None,
    scope: str,
    cooldown_minutes: int,
    now: datetime,
) -> str:
    # Time-bucket key enforces cooldown window to prevent notification flooding.
    epoch_bucket = int(now.timestamp()) // max(60, cooldown_minutes * 60)
    raw = f"{alert_type}:{user_id or 'anon'}:{scope}:{epoch_bucket}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:64]


def _normalize_dt(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def create_security_alert(
    session_factory: sessionmaker[Session],
    *,
    settings: Settings,
    alert_type: str,
    severity: str,
    title: str,
    description: str,
    user_id: uuid.UUID | None = None,
    login_event_id: uuid.UUID | None = None,
    assessment_id: uuid.UUID | None = None,
    reason_codes: list[str] | None = None,
    dedup_scope: str = "",
    notify_admins: bool = True,
    ws_manager: SecurityWebSocketManager | None = None,
    created_at: datetime | None = None,
) -> SecurityAlert | None:
    """Create a deduplicated alert & per-recipient notifications in an independent DB tx."""
    now = _normalize_dt(created_at) or utc_now()
    safe_severity = (
        severity if severity in ("info", "low", "medium", "high", "critical") else "medium"
    )
    dedup_key = _build_dedup_key(
        alert_type=alert_type,
        user_id=user_id,
        scope=dedup_scope or (str(login_event_id) if login_event_id else "global"),
        cooldown_minutes=settings.alert_cooldown_minutes,
        now=now,
    )

    db = session_factory()
    try:
        existing = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.deduplication_key == dedup_key)
            .first()
        )
        if existing is not None:
            return None

        alert = SecurityAlert(
            id=uuid.uuid4(),
            user_id=user_id,
            login_event_id=login_event_id,
            assessment_id=assessment_id,
            alert_type=alert_type[:64],
            severity=safe_severity,
            title=title[:160],
            description=description[:1000],
            reason_codes=list(reason_codes or []),
            status="open",
            deduplication_key=dedup_key,
            created_at=now,
        )
        db.add(alert)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            return None

        # Determine recipients (target user + active admins for oversight).
        recipient_ids: set[uuid.UUID] = set()
        if user_id is not None:
            recipient_ids.add(user_id)
        if notify_admins:
            admins = (
                db.query(User.id)
                .filter(User.role == "admin", User.is_active.is_(True))
                .all()
            )
            for (admin_id,) in admins:
                recipient_ids.add(admin_id)

        notifications_created: list[Notification] = []
        for rec_id in recipient_ids:
            notif = Notification(
                id=uuid.uuid4(),
                recipient_user_id=rec_id,
                alert_id=alert.id,
                title=alert.title,
                message=alert.description[:500],
                severity=safe_severity,
                is_read=False,
                created_at=now,
            )
            db.add(notif)
            notifications_created.append(notif)

        db.commit()
        db.refresh(alert)

        if ws_manager is not None:
            alert_env = build_event_envelope(
                event_type="security_alert_created",
                severity=safe_severity,
                payload={
                    "alert_id": str(alert.id),
                    "alert_type": alert.alert_type,
                    "title": alert.title,
                    "severity": alert.severity,
                    "status": alert.status,
                },
            )
            ws_manager.emit_from_sync(
                envelope=alert_env,
                target_user_id=user_id,
                notify_admins=notify_admins,
            )
            for notif in notifications_created:
                notif_env = build_event_envelope(
                    event_type="notification_created",
                    severity=safe_severity,
                    payload={
                        "notification_id": str(notif.id),
                        "alert_id": str(alert.id),
                        "title": notif.title,
                        "message": notif.message,
                        "severity": notif.severity,
                        "is_read": False,
                    },
                )
                ws_manager.emit_from_sync(
                    envelope=notif_env,
                    target_user_id=notif.recipient_user_id,
                    notify_admins=False,
                )

        return alert
    except Exception as exc:
        db.rollback()
        logger.error("Failed creating security alert: %s", exc.__class__.__name__)
        return None
    finally:
        db.close()


def evaluate_and_emit_login_alerts(
    session_factory: sessionmaker[Session],
    *,
    settings: Settings,
    user_id: uuid.UUID | None,
    login_event_id: uuid.UUID,
    assessment_id: uuid.UUID | None,
    login_status: str,
    risk_level: str,
    final_risk_score: float,
    failed_attempts_5m: int,
    is_new_device: bool,
    is_new_ip: bool,
    reason_codes: list[str],
    ws_manager: SecurityWebSocketManager | None = None,
    created_at: datetime | None = None,
) -> list[SecurityAlert]:
    """Generate calibrated, deduplicated advisory alerts for notable login signals."""
    created: list[SecurityAlert] = []
    codes = set(reason_codes)

    def _emit(
        *,
        alert_type: str,
        severity: str,
        title: str,
        description: str,
        scope: str,
        notify_admins: bool = True,
    ) -> None:
        alert = create_security_alert(
            session_factory,
            settings=settings,
            alert_type=alert_type,
            severity=severity,
            title=title,
            description=description,
            user_id=user_id,
            login_event_id=login_event_id,
            assessment_id=assessment_id,
            reason_codes=reason_codes,
            dedup_scope=scope,
            notify_admins=notify_admins,
            ws_manager=ws_manager,
            created_at=created_at,
        )
        if alert is not None:
            created.append(alert)

    if login_status == "rate_limited":
        _emit(
            alert_type="login_rate_limited",
            severity="high",
            title="Login Rate Limit Activated",
            description="Repeated authentication attempts triggered temporary rate limiting.",
            scope="rate_limit",
        )
        return created

    if failed_attempts_5m >= 3:
        _emit(
            alert_type="repeated_failed_logins",
            severity="high" if failed_attempts_5m >= 5 else "medium",
            title="Repeated Failed Login Attempts",
            description=f"{failed_attempts_5m} failed attempts observed within a 5-minute window.",
            scope="failed_burst",
        )

    if risk_level == "HIGH":
        _emit(
            alert_type="high_risk_login_assessment",
            severity="high",
            title="High-Risk Login Assessment (Advisory)",
            description=(
                f"Hybrid risk score reached {final_risk_score:.1f}/100. "
                "Advisory review recommended; not confirmed unauthorized access."
            ),
            scope="risk_high",
        )
    elif risk_level == "MEDIUM":
        _emit(
            alert_type="medium_risk_login_assessment",
            severity="medium",
            title="Medium-Risk Login Assessment (Advisory)",
            description=(
                f"Hybrid risk score reached {final_risk_score:.1f}/100. "
                "Unusual context observed; review recent login details if unexpected."
            ),
            scope="risk_medium",
        )

    # Never raise a critical alert solely because a device/IP is unfamiliar;
    # require corroborating failure/velocity signals.
    if is_new_device and (failed_attempts_5m >= 1 or is_new_ip) and risk_level != "LOW":
        _emit(
            alert_type="new_device_suspicious_context",
            severity="medium",
            title="New Device With Unusual Signals",
            description="An unrecognized device was observed alongside additional risk indicators.",
            scope="new_device_context",
        )

    if "abnormal_auth_frequency" in codes:
        _emit(
            alert_type="abnormal_auth_frequency",
            severity="medium",
            title="Abnormal Authentication Frequency",
            description="Authentication volume over the past 24 hours exceeded normal baseline.",
            scope="auth_freq",
        )

    return created


def _to_public_alert(row: SecurityAlert) -> SecurityAlertPublic:
    return SecurityAlertPublic(
        id=row.id,
        login_event_id=row.login_event_id,
        assessment_id=row.assessment_id,
        alert_type=row.alert_type,
        severity=row.severity,
        title=row.title,
        description=row.description,
        reason_codes=row.reason_codes or [],
        status=row.status,
        created_at=row.created_at,
        acknowledged_at=row.acknowledged_at,
        resolved_at=row.resolved_at,
    )


def _to_admin_alert(row: SecurityAlert, user: User | None) -> SecurityAlertAdmin:
    pub = _to_public_alert(row)
    return SecurityAlertAdmin(
        **pub.model_dump(),
        user_id=row.user_id,
        user_email=user.email if user else None,
        resolved_by=row.resolved_by,
        deduplication_key=row.deduplication_key,
    )


def query_alerts(
    db: Session,
    *,
    user_id: uuid.UUID | None = None,
    admin_view: bool = False,
    page: int = 1,
    page_size: int = 20,
    severity: str | None = None,
    status_filter: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    search: str | None = None,
    sort_order: str = "desc",
) -> tuple[list[Any], int, int]:
    query = db.query(SecurityAlert)
    if admin_view:
        query = query.outerjoin(User, SecurityAlert.user_id == User.id)
    if user_id is not None:
        query = query.filter(SecurityAlert.user_id == user_id)
    if severity:
        query = query.filter(SecurityAlert.severity == severity.lower())
    if status_filter:
        query = query.filter(SecurityAlert.status == status_filter.lower())
    if start_date:
        query = query.filter(SecurityAlert.created_at >= _normalize_dt(start_date))
    if end_date:
        query = query.filter(SecurityAlert.created_at <= _normalize_dt(end_date))
    if search and search.strip():
        pat = f"%{search.strip().lower()[:100]}%"
        conds = [
            func.lower(SecurityAlert.title).like(pat),
            func.lower(SecurityAlert.description).like(pat),
            func.lower(SecurityAlert.alert_type).like(pat),
        ]
        if admin_view:
            conds.append(func.lower(func.coalesce(User.email, "")).like(pat))
        query = query.filter(or_(*conds))

    total = int(query.count())
    order_col = SecurityAlert.created_at.asc() if sort_order == "asc" else SecurityAlert.created_at.desc()
    offset = (page - 1) * page_size
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1

    if admin_view:
        rows = query.add_entity(User).order_by(order_col).offset(offset).limit(page_size).all()
        return [_to_admin_alert(a, u) for a, u in rows], total, total_pages

    rows_only = query.order_by(order_col).offset(offset).limit(page_size).all()
    return [_to_public_alert(a) for a in rows_only], total, total_pages


def build_alert_summary(
    db: Session, *, user_id: uuid.UUID | None = None
) -> AlertSummaryResponse:
    query = db.query(SecurityAlert)
    if user_id is not None:
        query = query.filter(SecurityAlert.user_id == user_id)
    rows = query.order_by(SecurityAlert.created_at.desc()).limit(5000).all()
    sev_counts = Counter(r.severity for r in rows)
    return AlertSummaryResponse(
        total_alerts=len(rows),
        open_alerts=sum(1 for r in rows if r.status == "open"),
        acknowledged_alerts=sum(1 for r in rows if r.status == "acknowledged"),
        resolved_alerts=sum(1 for r in rows if r.status == "resolved"),
        severity_distribution=[
            SeverityCount(name=s, count=sev_counts.get(s, 0))
            for s in ("critical", "high", "medium", "low", "info")
        ],
    )


def list_notifications(
    db: Session,
    *,
    recipient_user_id: uuid.UUID,
    page: int = 1,
    page_size: int = 20,
    unread_only: bool = False,
) -> tuple[list[NotificationPublic], int, int]:
    query = db.query(Notification).filter(
        Notification.recipient_user_id == recipient_user_id
    )
    if unread_only:
        query = query.filter(Notification.is_read.is_(False))
    total = int(query.count())
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
    rows = (
        query.order_by(Notification.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return (
        [NotificationPublic.model_validate(r) for r in rows],
        total,
        total_pages,
    )
