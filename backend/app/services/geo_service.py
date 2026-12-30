"""Geolocation activity summaries & deterministic Haversine impossible-travel advisory service."""

from __future__ import annotations

import math
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.database.base import utc_now
from app.models.activity import LoginEvent
from app.models.anomaly import AnomalyAssessment
from app.schemas.phase7 import (
    GeoActivityPoint,
    GeoActivityResponse,
    GeoCountrySummary,
    ImpossibleTravelAdvisory,
)
from app.services.ip_service import mask_ip_address

EARTH_RADIUS_KM = 6371.0
IMPOSSIBLE_TRAVEL_MIN_KM = 500.0
IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH = 900.0  # commercial airliner envelope advisory threshold


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute great-circle distance in kilometers between two WGS-84 coordinates."""
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lam = math.radians(lon2 - lon1)
    a = math.sin(d_phi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(d_lam / 2.0) ** 2
    return 2.0 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(a)))


def detect_impossible_travel(
    events: list[tuple[LoginEvent, AnomalyAssessment | None]],
) -> list[ImpossibleTravelAdvisory]:
    """Compare consecutive successful logins per user when valid approximate coordinates exist.

    Strictly advisory and separate from the Phase 4 Isolation Forest feature schema.
    """
    by_user: dict[uuid.UUID, list[LoginEvent]] = defaultdict(list)
    for ev, _assess in events:
        if (
            ev.user_id is not None
            and ev.event_type == "login"
            and ev.login_status == "success"
            and ev.latitude is not None
            and ev.longitude is not None
        ):
            by_user[ev.user_id].append(ev)

    advisories: list[ImpossibleTravelAdvisory] = []
    for _uid, user_events in by_user.items():
        user_events.sort(key=lambda e: e.created_at)
        for prev_ev, curr_ev in zip(user_events, user_events[1:]):
            dt_hours = (curr_ev.created_at - prev_ev.created_at).total_seconds() / 3600.0
            if dt_hours <= 0:
                continue
            dist_km = haversine_km(
                float(prev_ev.latitude),  # type: ignore[arg-type]
                float(prev_ev.longitude),  # type: ignore[arg-type]
                float(curr_ev.latitude),  # type: ignore[arg-type]
                float(curr_ev.longitude),  # type: ignore[arg-type]
            )
            speed_kmh = dist_km / max(dt_hours, 1.0 / 3600.0)
            if dist_km >= IMPOSSIBLE_TRAVEL_MIN_KM and speed_kmh > IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH:
                prev_loc = f"{prev_ev.city or 'Unknown'}, {prev_ev.country or 'Unknown'}"
                curr_loc = f"{curr_ev.city or 'Unknown'}, {curr_ev.country or 'Unknown'}"
                advisories.append(
                    ImpossibleTravelAdvisory(
                        from_event_id=str(prev_ev.id),
                        to_event_id=str(curr_ev.id),
                        from_location=prev_loc,
                        to_location=curr_loc,
                        distance_km=round(dist_km, 1),
                        time_diff_hours=round(dt_hours, 2),
                        estimated_speed_kmh=round(speed_kmh, 1),
                        message=(
                            f"Approximate locations {prev_loc} → {curr_loc} are ~{dist_km:.0f} km apart "
                            f"within {dt_hours:.2f}h (~{speed_kmh:.0f} km/h). Advisory review recommended."
                        ),
                    )
                )
    return advisories[:50]


def _normalize_dt(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def query_geo_activity(
    db: Session,
    *,
    settings: Settings,
    user_id: uuid.UUID | None = None,
    days: int = 30,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    risk_level: str | None = None,
) -> GeoActivityResponse:
    """Return authorized approximate geolocation points (never fabricates missing/localhost coords)."""
    norm_start = _normalize_dt(start_date) or (utc_now() - timedelta(days=days))
    norm_end = _normalize_dt(end_date)

    q = (
        db.query(LoginEvent, AnomalyAssessment)
        .outerjoin(AnomalyAssessment, AnomalyAssessment.login_event_id == LoginEvent.id)
        .filter(LoginEvent.event_type == "login", LoginEvent.created_at >= norm_start)
    )
    if norm_end is not None:
        q = q.filter(LoginEvent.created_at <= norm_end)
    if user_id is not None:
        q = q.filter(LoginEvent.user_id == user_id)
    if risk_level:
        q = q.filter(AnomalyAssessment.risk_level == risk_level.upper())

    rows = q.order_by(LoginEvent.created_at.desc()).limit(1000).all()

    points: list[GeoActivityPoint] = []
    country_buckets: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "successful": 0, "failed": 0, "high_risk": 0}
    )
    unlocated = 0

    for ev, assess in rows:
        country = ev.country if ev.country and ev.country != "Unknown" else None
        if ev.latitude is None or ev.longitude is None:
            unlocated += 1
            continue
        # Round coordinates to ~1km precision for privacy minimization.
        points.append(
            GeoActivityPoint(
                event_id=str(ev.id),
                login_status=ev.login_status,
                risk_level=assess.risk_level if assess else None,
                risk_score=round(float(assess.final_risk_score), 1) if assess else None,
                country=country or "Unknown",
                city=ev.city or "Unknown",
                latitude=round(float(ev.latitude), 2),
                longitude=round(float(ev.longitude), 2),
                masked_ip=mask_ip_address(ev.ip_address),
                browser=ev.browser or "Unknown",
                operating_system=ev.operating_system or "Unknown",
                device_type=ev.device_type or "unknown",
                created_at=ev.created_at,
                approximate=True,
            )
        )
        b = country_buckets[country or "Unknown"]
        b["total"] += 1
        if ev.login_status == "success":
            b["successful"] += 1
        elif ev.login_status in ("failed", "rate_limited"):
            b["failed"] += 1
        if assess and assess.risk_level == "HIGH":
            b["high_risk"] += 1

    summaries = [
        GeoCountrySummary(country=name, **counts)
        for name, counts in sorted(country_buckets.items(), key=lambda x: -x[1]["total"])
    ]
    advisories = detect_impossible_travel(rows)
    geoip_configured = bool(settings.geoip_db_path.strip() and Path(settings.geoip_db_path.strip()).is_file())

    return GeoActivityResponse(
        scope="personal" if user_id is not None else "platform",
        geoip_configured=geoip_configured,
        total_events_inspected=len(rows),
        located_events_count=len(points),
        unlocated_events_count=unlocated,
        points=points,
        country_summary=summaries,
        impossible_travel_advisories=advisories,
    )
