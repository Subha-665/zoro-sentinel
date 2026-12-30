"""Authorized admin operational analytics (no fabricated metrics or ground-truth accuracy)."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database.base import utc_now
from app.ml.predictor import AnomalyPredictor
from app.models.activity import LoginEvent
from app.models.anomaly import AnomalyAssessment
from app.models.realtime import SecurityAlert, UserMfaConfig
from app.models.user import User
from app.schemas.phase7 import AdvancedAnalyticsResponse, DateTrendPoint, NamedCount


def _norm_dt(value: datetime | None, default: datetime) -> datetime:
    if value is None:
        return default
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def build_advanced_analytics(
    db: Session,
    *,
    days: int = 30,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    predictor: AnomalyPredictor | None = None,
) -> AdvancedAnalyticsResponse:
    now = utc_now()
    norm_end = _norm_dt(end_date, now)
    norm_start = _norm_dt(start_date, norm_end - timedelta(days=days))
    if norm_start > norm_end:
        norm_start = norm_end - timedelta(days=days)

    events = (
        db.query(LoginEvent)
        .filter(
            LoginEvent.event_type == "login",
            LoginEvent.created_at >= norm_start,
            LoginEvent.created_at <= norm_end,
        )
        .order_by(LoginEvent.created_at.desc())
        .limit(5000)
        .all()
    )
    assessments = (
        db.query(AnomalyAssessment)
        .filter(
            AnomalyAssessment.created_at >= norm_start,
            AnomalyAssessment.created_at <= norm_end,
        )
        .order_by(AnomalyAssessment.created_at.desc())
        .limit(5000)
        .all()
    )
    alerts = (
        db.query(SecurityAlert)
        .filter(
            SecurityAlert.created_at >= norm_start,
            SecurityAlert.created_at <= norm_end,
        )
        .limit(5000)
        .all()
    )

    total_logins = len(events)
    successful = sum(1 for e in events if e.login_status == "success")
    failed = sum(1 for e in events if e.login_status in ("failed", "rate_limited"))
    new_devices = sum(1 for e in events if e.is_new_device)

    total_users = int(db.query(func.count(User.id)).scalar() or 0)
    mfa_enabled = int(
        db.query(func.count(UserMfaConfig.id))
        .filter(UserMfaConfig.is_enabled.is_(True))
        .scalar()
        or 0
    )

    source_counts = Counter(a.detection_source for a in assessments)
    sev_counts = Counter(a.severity for a in alerts)
    status_counts = Counter(a.status for a in alerts)
    hour_counts: Counter[int] = Counter()
    dow_counts: Counter[int] = Counter()
    daily: dict[str, dict[str, int]] = defaultdict(
        lambda: {"success": 0, "failed": 0, "low": 0, "medium": 0, "high": 0}
    )

    for ev in events:
        dt = ev.created_at.astimezone(timezone.utc)
        key = dt.strftime("%Y-%m-%d")
        if ev.login_status == "success":
            daily[key]["success"] += 1
        elif ev.login_status in ("failed", "rate_limited"):
            daily[key]["failed"] += 1
        hour_counts[dt.hour] += 1
        dow_counts[dt.weekday()] += 1

    for assess in assessments:
        key = assess.created_at.astimezone(timezone.utc).strftime("%Y-%m-%d")
        lvl = assess.risk_level.lower()
        if lvl in ("low", "medium", "high"):
            daily[key][lvl] += 1

    dow_labels = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
    ml_ok = bool(predictor and predictor.is_available and predictor.metadata)

    return AdvancedAnalyticsResponse(
        start_date=norm_start,
        end_date=norm_end,
        total_login_attempts=total_logins,
        successful_logins=successful,
        failed_logins=failed,
        auth_success_rate_pct=round((successful / total_logins) * 100.0, 1) if total_logins > 0 else None,
        new_device_events=new_devices,
        new_device_rate_pct=round((new_devices / total_logins) * 100.0, 1) if total_logins > 0 else None,
        ml_available=ml_ok,
        model_version=predictor.metadata.model_version if ml_ok and predictor and predictor.metadata else None,
        total_users=total_users,
        mfa_enabled_users=mfa_enabled,
        mfa_enrollment_rate_pct=round((mfa_enabled / total_users) * 100.0, 1) if total_users > 0 else None,
        detection_source_distribution=[
            NamedCount(name=k, count=v) for k, v in source_counts.most_common()
        ],
        alert_severity_distribution=[
            NamedCount(name=k.capitalize(), count=sev_counts.get(k, 0))
            for k in ("low", "medium", "high", "critical")
        ],
        incident_resolution_stats=[
            NamedCount(name=k.capitalize(), count=status_counts.get(k, 0))
            for k in ("open", "acknowledged", "resolved")
        ],
        hour_distribution=[NamedCount(name=f"{h:02d}", count=hour_counts.get(h, 0)) for h in range(24)],
        day_of_week_distribution=[NamedCount(name=dow_labels[i], count=dow_counts.get(i, 0)) for i in range(7)],
        daily_trends=[DateTrendPoint(date=k, **v) for k, v in sorted(daily.items())],
    )
