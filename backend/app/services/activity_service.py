"""Login telemetry persistence, querying, aggregations, and retention purge service."""

from __future__ import annotations

import logging
import math
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.database.base import utc_now
from app.ml.predictor import AnomalyPredictor
from app.models.activity import KnownDevice, LoginEvent
from app.models.anomaly import AnomalyAssessment
from app.models.user import User
from app.realtime.manager import SecurityWebSocketManager, build_event_envelope
from app.services.alert_service import evaluate_and_emit_login_alerts
from app.services.anomaly_service import assess_and_persist_login_event
from app.schemas.activity import (
    ActivitySummaryResponse,
    DistributionItem,
    KnownDevicePublic,
    LoginEventAdmin,
    LoginEventDetailAdmin,
    LoginEventPublic,
    TimelinePoint,
)
from app.services.device_service import (
    hash_device_identifier,
    is_known_device_for_user,
    parse_device_info,
    upsert_known_device,
)
from app.services.feature_extraction import extract_login_features
from app.services.geolocation_service import resolve_geolocation
from app.services.ip_service import classify_ip_scope, mask_ip_address, parse_ip

logger = logging.getLogger("zoro_sentinel.activity")


def _normalize_dt(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _is_new_ip_for_user(
    db: Session,
    *,
    user_id: uuid.UUID | None,
    ip_address: str,
    reference_time: datetime,
) -> bool:
    if user_id is None:
        return False
    exists = (
        db.query(LoginEvent.id)
        .filter(
            LoginEvent.user_id == user_id,
            LoginEvent.event_type == "login",
            LoginEvent.login_status == "success",
            LoginEvent.ip_address == ip_address,
            LoginEvent.created_at < reference_time,
        )
        .first()
    )
    return exists is None


def record_login_event(
    session_factory: sessionmaker[Session],
    *,
    settings: Settings,
    event_type: str,
    login_status: str,
    ip_address: str,
    raw_user_agent: str | None,
    user_id: uuid.UUID | None = None,
    failure_reason: str | None = None,
    raw_device_token: str | None = None,
    session_id: uuid.UUID | None = None,
    request_id: str | None = None,
    created_at: datetime | None = None,
    predictor: AnomalyPredictor | None = None,
    ws_manager: SecurityWebSocketManager | None = None,
) -> LoginEvent | None:
    """Persist a login/logout/revocation event in an independent DB transaction.

    Using a separate session guarantees failed, unknown, inactive, and rate-limited
    attempts are still recorded even if the caller's transaction rolls back.
    """
    now = _normalize_dt(created_at) or utc_now()
    device_info = parse_device_info(raw_user_agent)
    device_hash = hash_device_identifier(raw_device_token, settings)
    geo = resolve_geolocation(ip_address, geoip_db_path=settings.geoip_db_path)

    # Deduplication guard on populated request_id + event_type.
    dedupe_request_id = request_id.strip()[:64] if request_id and request_id.strip() else None

    db = session_factory()
    try:
        if dedupe_request_id is not None:
            existing = (
                db.query(LoginEvent.id)
                .filter(
                    LoginEvent.request_id == dedupe_request_id,
                    LoginEvent.event_type == event_type,
                )
                .first()
            )
            if existing is not None:
                return None

        if user_id is not None and event_type == "login":
            known_device = is_known_device_for_user(
                db, user_id=user_id, device_identifier_hash=device_hash
            )
            is_new_device = bool(device_hash) and not known_device
            is_new_ip = _is_new_ip_for_user(
                db, user_id=user_id, ip_address=ip_address, reference_time=now
            )
        else:
            is_new_device = False
            is_new_ip = False

        features_dict: dict[str, object] | None = None
        if event_type == "login":
            features = extract_login_features(
                db,
                user_id=user_id,
                ip_address=ip_address,
                device_identifier_hash=device_hash,
                reference_time=now,
                is_new_device=is_new_device,
                is_new_ip=is_new_ip,
            )
            features_dict = features.model_dump()
            failed_5m = features.failed_attempts_last_5_minutes
            failed_15m = features.failed_attempts_last_15_minutes
        else:
            failed_5m = 0
            failed_15m = 0

        event = LoginEvent(
            id=uuid.uuid4(),
            user_id=user_id,
            event_type=event_type[:32],
            login_status=login_status[:32],
            failure_reason=failure_reason[:48] if failure_reason else None,
            ip_address=ip_address[:45],
            user_agent=device_info.user_agent,
            browser=device_info.browser,
            browser_version=device_info.browser_version,
            operating_system=device_info.operating_system,
            device_type=device_info.device_type,
            device_identifier_hash=device_hash,
            country=geo.country,
            city=geo.city,
            latitude=geo.latitude,
            longitude=geo.longitude,
            is_new_device=is_new_device,
            is_new_ip=is_new_ip,
            failed_attempts_last_5_minutes=failed_5m,
            failed_attempts_last_15_minutes=failed_15m,
            login_hour_utc=now.hour,
            session_id=session_id,
            request_id=dedupe_request_id,
            created_at=now,
        )
        db.add(event)
        try:
            db.commit()
        except IntegrityError:
            # Concurrent duplicate request_id + event_type ignored safely.
            db.rollback()
            return None

        db.refresh(event)

        # Update known devices strictly after a successful login authentication.
        if (
            event_type == "login"
            and login_status == "success"
            and user_id is not None
            and device_hash is not None
        ):
            upsert_known_device(
                db,
                user_id=user_id,
                device_identifier_hash=device_hash,
                device_info=device_info,
            )

        # Phase 4: Assess login events ONLY (never logout or session revocation).
        # Errors inside anomaly assessment never affect authentication decisions.
        assessment: AnomalyAssessment | None = None
        if event_type == "login" and features_dict is not None:
            assessment = assess_and_persist_login_event(
                session_factory,
                login_event_id=event.id,
                user_id=user_id,
                features_dict=features_dict,
                predictor=predictor,
                created_at=now,
                timeout_seconds=settings.ml_prediction_timeout_seconds,
            )

            # Phase 6: Emit calibrated, deduplicated advisory alerts & WS updates.
            try:
                evaluate_and_emit_login_alerts(
                    session_factory,
                    settings=settings,
                    user_id=user_id,
                    login_event_id=event.id,
                    assessment_id=assessment.id if assessment else None,
                    login_status=login_status,
                    risk_level=assessment.risk_level if assessment else "LOW",
                    final_risk_score=(
                        float(assessment.final_risk_score) if assessment else 0.0
                    ),
                    failed_attempts_5m=failed_5m,
                    is_new_device=is_new_device,
                    is_new_ip=is_new_ip,
                    reason_codes=list(assessment.reason_codes or []) if assessment else [],
                    ws_manager=ws_manager,
                    created_at=now,
                )
            except Exception as alert_exc:
                logger.warning(
                    "Non-fatal alert generation failure: %s",
                    alert_exc.__class__.__name__,
                )

        if ws_manager is not None:
            sev = "info"
            if assessment is not None:
                if assessment.risk_level == "HIGH":
                    sev = "high"
                elif assessment.risk_level == "MEDIUM":
                    sev = "medium"
            elif login_status in ("failed", "rate_limited"):
                sev = "warning"

            ws_manager.emit_from_sync(
                envelope=build_event_envelope(
                    event_type="login_activity_updated",
                    severity=sev,
                    payload={
                        "event_id": str(event.id),
                        "event_type": event_type,
                        "login_status": login_status,
                        "device_type": device_info.device_type,
                        "is_new_device": is_new_device,
                    },
                ),
                target_user_id=user_id,
                notify_admins=True,
            )
            if assessment is not None:
                ws_manager.emit_from_sync(
                    envelope=build_event_envelope(
                        event_type="anomaly_assessment_created",
                        severity=sev,
                        payload={
                            "assessment_id": str(assessment.id),
                            "login_event_id": str(event.id),
                            "risk_level": assessment.risk_level,
                            "final_risk_score": float(assessment.final_risk_score),
                            "detection_source": assessment.detection_source,
                        },
                    ),
                    target_user_id=user_id,
                    notify_admins=True,
                )

        logger.info(
            "Recorded login telemetry event",
            extra={
                "extra_fields": {
                    "event": "telemetry_recorded",
                    "event_type": event_type,
                    "login_status": login_status,
                    "has_user": user_id is not None,
                    "device_type": device_info.device_type,
                    "is_new_device": is_new_device,
                }
            },
        )
        return event
    except Exception as exc:
        db.rollback()
        logger.error("Failed to record telemetry event: %s", exc.__class__.__name__)
        return None
    finally:
        db.close()


def _to_public_event(
    event: LoginEvent,
    assessment: AnomalyAssessment | None = None,
) -> LoginEventPublic:
    ip_obj = parse_ip(event.ip_address)
    scope = classify_ip_scope(ip_obj)
    return LoginEventPublic(
        id=event.id,
        event_type=event.event_type,
        login_status=event.login_status,
        ip_address=mask_ip_address(event.ip_address),
        ip_scope=scope,
        browser=event.browser,
        browser_version=event.browser_version,
        operating_system=event.operating_system,
        device_type=event.device_type,
        country=event.country or "Unknown",
        city=event.city or "Unknown",
        location_approximate=True,
        is_new_device=event.is_new_device,
        is_new_ip=event.is_new_ip,
        failed_attempts_last_5_minutes=event.failed_attempts_last_5_minutes,
        failed_attempts_last_15_minutes=event.failed_attempts_last_15_minutes,
        login_hour_utc=event.login_hour_utc,
        created_at=event.created_at,
        assessment_id=assessment.id if assessment else None,
        risk_score=assessment.final_risk_score if assessment else None,
        risk_level=assessment.risk_level if assessment else None,
        detection_source=assessment.detection_source if assessment else None,
    )


def _to_admin_event(
    event: LoginEvent,
    user: User | None,
    assessment: AnomalyAssessment | None = None,
) -> LoginEventAdmin:
    ip_obj = parse_ip(event.ip_address)
    scope = classify_ip_scope(ip_obj)
    return LoginEventAdmin(
        id=event.id,
        user_id=event.user_id,
        user_email=user.email if user else None,
        user_full_name=user.full_name if user else None,
        event_type=event.event_type,
        login_status=event.login_status,
        failure_reason=event.failure_reason,
        ip_address=event.ip_address,
        ip_scope=scope,
        user_agent=event.user_agent,
        browser=event.browser,
        browser_version=event.browser_version,
        operating_system=event.operating_system,
        device_type=event.device_type,
        country=event.country or "Unknown",
        city=event.city or "Unknown",
        latitude=event.latitude,
        longitude=event.longitude,
        location_approximate=True,
        is_new_device=event.is_new_device,
        is_new_ip=event.is_new_ip,
        failed_attempts_last_5_minutes=event.failed_attempts_last_5_minutes,
        failed_attempts_last_15_minutes=event.failed_attempts_last_15_minutes,
        login_hour_utc=event.login_hour_utc,
        session_id=event.session_id,
        request_id=event.request_id,
        created_at=event.created_at,
        assessment_id=assessment.id if assessment else None,
        risk_score=assessment.final_risk_score if assessment else None,
        risk_level=assessment.risk_level if assessment else None,
        detection_source=assessment.detection_source if assessment else None,
    )


def query_events(
    db: Session,
    *,
    user_id: uuid.UUID | None = None,
    admin_view: bool = False,
    page: int = 1,
    page_size: int = 20,
    status_filter: str | None = None,
    device_type: str | None = None,
    browser: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    search: str | None = None,
    sort_order: str = "desc",
) -> tuple[list[LoginEventPublic] | list[LoginEventAdmin], int, int]:
    """Query login events with strict ownership filtering and bounded pagination."""
    query = db.query(LoginEvent)
    if admin_view:
        query = query.outerjoin(User, LoginEvent.user_id == User.id)
    if user_id is not None:
        query = query.filter(LoginEvent.user_id == user_id)

    if status_filter:
        query = query.filter(LoginEvent.login_status == status_filter)
    if device_type:
        query = query.filter(LoginEvent.device_type == device_type)
    if browser:
        query = query.filter(func.lower(LoginEvent.browser) == browser.strip().lower())

    norm_start = _normalize_dt(start_date)
    norm_end = _normalize_dt(end_date)
    if norm_start:
        query = query.filter(LoginEvent.created_at >= norm_start)
    if norm_end:
        query = query.filter(LoginEvent.created_at <= norm_end)

    if search and search.strip():
        pattern = f"%{search.strip().lower()[:100]}%"
        if admin_view:
            query = query.filter(
                or_(
                    func.lower(LoginEvent.browser).like(pattern),
                    func.lower(LoginEvent.operating_system).like(pattern),
                    func.lower(LoginEvent.ip_address).like(pattern),
                    func.lower(func.coalesce(LoginEvent.country, "")).like(pattern),
                    func.lower(func.coalesce(LoginEvent.city, "")).like(pattern),
                    func.lower(func.coalesce(User.email, "")).like(pattern),
                    func.lower(func.coalesce(User.full_name, "")).like(pattern),
                )
            )
        else:
            query = query.filter(
                or_(
                    func.lower(LoginEvent.browser).like(pattern),
                    func.lower(LoginEvent.operating_system).like(pattern),
                    func.lower(func.coalesce(LoginEvent.country, "")).like(pattern),
                    func.lower(func.coalesce(LoginEvent.city, "")).like(pattern),
                )
            )

    total = int(query.count())
    order_clause = (
        LoginEvent.created_at.asc()
        if sort_order == "asc"
        else LoginEvent.created_at.desc()
    )
    offset = (page - 1) * page_size
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1

    if admin_view:
        rows = (
            query.outerjoin(AnomalyAssessment, AnomalyAssessment.login_event_id == LoginEvent.id)
            .add_entity(User)
            .add_entity(AnomalyAssessment)
            .order_by(order_clause)
            .offset(offset)
            .limit(page_size)
            .all()
        )
        return [_to_admin_event(ev, usr, assess) for ev, usr, assess in rows], total, total_pages

    rows_only = (
        query.outerjoin(AnomalyAssessment, AnomalyAssessment.login_event_id == LoginEvent.id)
        .add_entity(AnomalyAssessment)
        .order_by(order_clause)
        .offset(offset)
        .limit(page_size)
        .all()
    )
    return [_to_public_event(ev, assess) for ev, assess in rows_only], total, total_pages


def get_admin_event_detail(
    db: Session, *, event_id: uuid.UUID
) -> LoginEventDetailAdmin | None:
    row = (
        db.query(LoginEvent, User)
        .outerjoin(User, LoginEvent.user_id == User.id)
        .filter(LoginEvent.id == event_id)
        .first()
    )
    if row is None:
        return None
    event, user = row
    base = _to_admin_event(event, user)
    features = extract_login_features(
        db,
        user_id=event.user_id,
        ip_address=event.ip_address,
        device_identifier_hash=event.device_identifier_hash,
        reference_time=event.created_at,
        is_new_device=event.is_new_device,
        is_new_ip=event.is_new_ip,
    )
    return LoginEventDetailAdmin(**base.model_dump(), features=features)


def list_known_devices(
    db: Session, *, user_id: uuid.UUID
) -> list[KnownDevicePublic]:
    rows = (
        db.query(KnownDevice)
        .filter(KnownDevice.user_id == user_id)
        .order_by(KnownDevice.last_seen_at.desc())
        .limit(100)
        .all()
    )
    return [
        KnownDevicePublic(
            id=row.id,
            device_label=f"Device {row.device_identifier_hash[:8]}",
            browser=row.browser,
            operating_system=row.operating_system,
            device_type=row.device_type,
            first_seen_at=row.first_seen_at,
            last_seen_at=row.last_seen_at,
        )
        for row in rows
    ]


def build_activity_summary(
    db: Session,
    *,
    user_id: uuid.UUID | None = None,
    days: int = 30,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
) -> ActivitySummaryResponse:
    """Compute real KPI summaries and Recharts distributions from recorded events."""
    norm_start = _normalize_dt(start_date) or (utc_now() - timedelta(days=days))
    norm_end = _normalize_dt(end_date)
    query = db.query(LoginEvent).filter(LoginEvent.created_at >= norm_start)
    if norm_end is not None:
        query = query.filter(LoginEvent.created_at <= norm_end)
    if user_id is not None:
        query = query.filter(LoginEvent.user_id == user_id)

    # Bounded safety cap for summary aggregation.
    events = query.order_by(LoginEvent.created_at.desc()).limit(5000).all()

    login_events = [e for e in events if e.event_type == "login"]
    successful = sum(1 for e in login_events if e.login_status == "success")
    failed = sum(1 for e in login_events if e.login_status == "failed")
    rate_limited = sum(1 for e in login_events if e.login_status == "rate_limited")
    new_devices = sum(1 for e in login_events if e.is_new_device)

    last_success_q = db.query(LoginEvent.created_at).filter(
        LoginEvent.event_type == "login",
        LoginEvent.login_status == "success",
    )
    if user_id is not None:
        last_success_q = last_success_q.filter(LoginEvent.user_id == user_id)
    last_success_row = last_success_q.order_by(LoginEvent.created_at.desc()).first()
    last_successful_login = last_success_row[0] if last_success_row else None

    known_q = db.query(func.count(KnownDevice.id))
    if user_id is not None:
        known_q = known_q.filter(KnownDevice.user_id == user_id)
    known_devices_count = int(known_q.scalar() or 0)

    # Timeline grouped by UTC date, plus hour-of-day and day-of-week histograms.
    daily: dict[str, dict[str, int]] = defaultdict(lambda: {"success": 0, "failed": 0, "other": 0})
    device_counts: Counter[str] = Counter()
    browser_counts: Counter[str] = Counter()
    hour_counts: Counter[int] = Counter()
    dow_counts: Counter[int] = Counter()

    for ev in events:
        dt_utc = ev.created_at.astimezone(timezone.utc)
        date_key = dt_utc.strftime("%Y-%m-%d")
        if ev.login_status == "success":
            daily[date_key]["success"] += 1
        elif ev.login_status in ("failed", "rate_limited"):
            daily[date_key]["failed"] += 1
        else:
            daily[date_key]["other"] += 1

        if ev.event_type == "login":
            device_counts[ev.device_type.capitalize()] += 1
            browser_counts[ev.browser or "Unknown"] += 1
            hour_counts[dt_utc.hour] += 1
            dow_counts[dt_utc.weekday()] += 1

    timeline = [
        TimelinePoint(
            date=date_key,
            success=counts["success"],
            failed=counts["failed"],
            other=counts["other"],
        )
        for date_key, counts in sorted(daily.items())
    ]

    status_breakdown = [
        DistributionItem(name="Successful", count=successful),
        DistributionItem(name="Failed", count=failed),
        DistributionItem(name="Rate Limited", count=rate_limited),
    ]
    device_distribution = [
        DistributionItem(name=name, count=count)
        for name, count in device_counts.most_common(6)
    ]
    browser_distribution = [
        DistributionItem(name=name, count=count)
        for name, count in browser_counts.most_common(6)
    ]
    hour_distribution = [
        DistributionItem(name=f"{h:02d}", count=hour_counts.get(h, 0))
        for h in range(24)
    ]
    dow_labels = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
    day_of_week_distribution = [
        DistributionItem(name=dow_labels[idx], count=dow_counts.get(idx, 0))
        for idx in range(7)
    ]

    return ActivitySummaryResponse(
        total_attempts=len(login_events),
        successful_logins=successful,
        failed_logins=failed,
        rate_limited_attempts=rate_limited,
        new_devices_detected=new_devices,
        known_devices_count=known_devices_count,
        last_successful_login=last_successful_login,
        status_breakdown=status_breakdown,
        timeline=timeline,
        device_distribution=device_distribution,
        browser_distribution=browser_distribution,
        hour_distribution=hour_distribution,
        day_of_week_distribution=day_of_week_distribution,
    )


def purge_expired_telemetry(
    db: Session,
    *,
    retention_days: int,
    dry_run: bool = False,
) -> int:
    """Safely delete login_events older than retention_days."""
    cutoff = utc_now() - timedelta(days=retention_days)
    query = db.query(LoginEvent).filter(LoginEvent.created_at < cutoff)
    count = int(query.count())
    if dry_run or count == 0:
        return count

    query.delete(synchronize_session=False)
    db.commit()
    logger.info(
        "Purged expired login telemetry events",
        extra={
            "extra_fields": {
                "event": "telemetry_purged",
                "deleted_count": count,
                "retention_days": retention_days,
            }
        },
    )
    return count
