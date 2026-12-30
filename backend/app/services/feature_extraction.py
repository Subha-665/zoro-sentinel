"""Leak-free login behavior feature extraction service (Phase 4 ML-ready).

Strictly uses events with `created_at < reference_time` so no future information
can leak into feature vectors during training or inference.
No ML model training or anomaly classification is performed in Phase 3.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from pydantic import BaseModel, Field
from sqlalchemy import and_, distinct, func, or_
from sqlalchemy.orm import Session

from app.models.activity import LoginEvent


class LoginBehaviorFeatures(BaseModel):
    """Structured numeric feature vector schema suitable for Phase 4 Isolation Forest."""

    failed_attempts_last_5_minutes: int = Field(ge=0)
    failed_attempts_last_15_minutes: int = Field(ge=0)
    failed_attempts_last_60_minutes: int = Field(ge=0)
    login_hour_utc: int = Field(ge=0, le=23)
    day_of_week_utc: int = Field(ge=0, le=6, description="0=Monday .. 6=Sunday")
    is_new_device: int = Field(ge=0, le=1)
    is_new_ip: int = Field(ge=0, le=1)
    seconds_since_last_success: float | None = Field(
        default=None,
        description="None for cold-start users without a prior successful login.",
    )
    distinct_ips_last_24h: int = Field(ge=0)
    distinct_devices_last_24h: int = Field(ge=0)
    recent_success_count_24h: int = Field(ge=0)
    recent_failed_count_24h: int = Field(ge=0)
    has_history: bool = Field(
        default=False,
        description="False when no prior login events exist for this user/IP context.",
    )

    def to_feature_vector(self) -> list[float]:
        """Convert to fixed-order numeric array for future Scikit-learn pipelines."""
        return [
            float(self.failed_attempts_last_5_minutes),
            float(self.failed_attempts_last_15_minutes),
            float(self.failed_attempts_last_60_minutes),
            float(self.login_hour_utc),
            float(self.day_of_week_utc),
            float(self.is_new_device),
            float(self.is_new_ip),
            -1.0 if self.seconds_since_last_success is None else float(self.seconds_since_last_success),
            float(self.distinct_ips_last_24h),
            float(self.distinct_devices_last_24h),
            float(self.recent_success_count_24h),
            float(self.recent_failed_count_24h),
        ]


def _normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _subject_filter(user_id: uuid.UUID | None, ip_address: str):
    if user_id is not None:
        return or_(LoginEvent.user_id == user_id, LoginEvent.ip_address == ip_address)
    return LoginEvent.ip_address == ip_address


def extract_login_features(
    db: Session,
    *,
    user_id: uuid.UUID | None,
    ip_address: str,
    device_identifier_hash: str | None,
    reference_time: datetime,
    is_new_device: bool,
    is_new_ip: bool,
) -> LoginBehaviorFeatures:
    """Compute point-in-time behavioral features using only prior events (`created_at < ref`)."""
    ref = _normalize_utc(reference_time)
    t_5m = ref - timedelta(minutes=5)
    t_15m = ref - timedelta(minutes=15)
    t_60m = ref - timedelta(minutes=60)
    t_24h = ref - timedelta(hours=24)

    failed_statuses = ("failed", "rate_limited")
    subj = _subject_filter(user_id, ip_address)

    def _count_failed_since(since: datetime) -> int:
        return int(
            db.query(func.count(LoginEvent.id))
            .filter(
                LoginEvent.event_type == "login",
                LoginEvent.login_status.in_(failed_statuses),
                LoginEvent.created_at >= since,
                LoginEvent.created_at < ref,
                subj,
            )
            .scalar()
            or 0
        )

    failed_5m = _count_failed_since(t_5m)
    failed_15m = _count_failed_since(t_15m)
    failed_60m = _count_failed_since(t_60m)

    if user_id is None:
        # Unknown account: scope 24h context to IP only.
        recent_success_24h = int(
            db.query(func.count(LoginEvent.id))
            .filter(
                LoginEvent.event_type == "login",
                LoginEvent.login_status == "success",
                LoginEvent.ip_address == ip_address,
                LoginEvent.created_at >= t_24h,
                LoginEvent.created_at < ref,
            )
            .scalar()
            or 0
        )
        recent_failed_24h = int(
            db.query(func.count(LoginEvent.id))
            .filter(
                LoginEvent.event_type == "login",
                LoginEvent.login_status.in_(failed_statuses),
                LoginEvent.ip_address == ip_address,
                LoginEvent.created_at >= t_24h,
                LoginEvent.created_at < ref,
            )
            .scalar()
            or 0
        )
        distinct_ips_24h = 1 if (recent_success_24h + recent_failed_24h) > 0 else 0
        distinct_devices_24h = int(
            db.query(func.count(distinct(LoginEvent.device_identifier_hash)))
            .filter(
                LoginEvent.event_type == "login",
                LoginEvent.ip_address == ip_address,
                LoginEvent.device_identifier_hash.is_not(None),
                LoginEvent.created_at >= t_24h,
                LoginEvent.created_at < ref,
            )
            .scalar()
            or 0
        )
        seconds_since_last_success = None
        has_history = (recent_success_24h + recent_failed_24h) > 0
    else:
        prior_success_row = (
            db.query(LoginEvent.created_at)
            .filter(
                LoginEvent.user_id == user_id,
                LoginEvent.event_type == "login",
                LoginEvent.login_status == "success",
                LoginEvent.created_at < ref,
            )
            .order_by(LoginEvent.created_at.desc())
            .first()
        )
        seconds_since_last_success = (
            max(0.0, (ref - _normalize_utc(prior_success_row[0])).total_seconds())
            if prior_success_row is not None
            else None
        )

        recent_success_24h = int(
            db.query(func.count(LoginEvent.id))
            .filter(
                LoginEvent.user_id == user_id,
                LoginEvent.event_type == "login",
                LoginEvent.login_status == "success",
                LoginEvent.created_at >= t_24h,
                LoginEvent.created_at < ref,
            )
            .scalar()
            or 0
        )
        recent_failed_24h = int(
            db.query(func.count(LoginEvent.id))
            .filter(
                LoginEvent.user_id == user_id,
                LoginEvent.event_type == "login",
                LoginEvent.login_status.in_(failed_statuses),
                LoginEvent.created_at >= t_24h,
                LoginEvent.created_at < ref,
            )
            .scalar()
            or 0
        )
        distinct_ips_24h = int(
            db.query(func.count(distinct(LoginEvent.ip_address)))
            .filter(
                LoginEvent.user_id == user_id,
                LoginEvent.event_type == "login",
                LoginEvent.created_at >= t_24h,
                LoginEvent.created_at < ref,
            )
            .scalar()
            or 0
        )
        distinct_devices_24h = int(
            db.query(func.count(distinct(LoginEvent.device_identifier_hash)))
            .filter(
                and_(
                    LoginEvent.user_id == user_id,
                    LoginEvent.event_type == "login",
                    LoginEvent.device_identifier_hash.is_not(None),
                    LoginEvent.created_at >= t_24h,
                    LoginEvent.created_at < ref,
                )
            )
            .scalar()
            or 0
        )
        has_prior_any = (
            db.query(LoginEvent.id)
            .filter(LoginEvent.user_id == user_id, LoginEvent.created_at < ref)
            .first()
            is not None
        )
        has_history = has_prior_any

    return LoginBehaviorFeatures(
        failed_attempts_last_5_minutes=failed_5m,
        failed_attempts_last_15_minutes=failed_15m,
        failed_attempts_last_60_minutes=failed_60m,
        login_hour_utc=ref.hour,
        day_of_week_utc=ref.weekday(),
        is_new_device=1 if (is_new_device and device_identifier_hash is not None) else 0,
        is_new_ip=1 if is_new_ip else 0,
        seconds_since_last_success=seconds_since_last_success,
        distinct_ips_last_24h=distinct_ips_24h,
        distinct_devices_last_24h=distinct_devices_24h,
        recent_success_count_24h=recent_success_24h,
        recent_failed_count_24h=recent_failed_24h,
        has_history=has_history,
    )
