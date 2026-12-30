"""Pydantic schemas for Phase 3 Login Activity Monitoring APIs."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.services.feature_extraction import LoginBehaviorFeatures

EventStatusFilter = Literal["success", "failed", "rate_limited", "logout", "revoked"]
DeviceTypeFilter = Literal["desktop", "mobile", "tablet", "bot", "unknown"]
SortOrder = Literal["asc", "desc"]


class DistributionItem(BaseModel):
    """Named bucket count for Recharts visualizations."""

    name: str
    count: int


class TimelinePoint(BaseModel):
    """Daily login activity bucket computed from real recorded events."""

    date: str
    success: int
    failed: int
    other: int


class LoginEventPublic(BaseModel):
    """User-scoped event projection (public IP masked, no internal failure reason)."""

    id: uuid.UUID
    event_type: str
    login_status: str
    ip_address: str
    ip_scope: str
    browser: str
    browser_version: str
    operating_system: str
    device_type: str
    country: str
    city: str
    location_approximate: bool = True
    is_new_device: bool
    is_new_ip: bool
    failed_attempts_last_5_minutes: int
    failed_attempts_last_15_minutes: int
    login_hour_utc: int
    created_at: datetime
    # Phase 4 advisory anomaly summary (None for logout/revocation events)
    assessment_id: uuid.UUID | None = None
    risk_score: float | None = None
    risk_level: str | None = None
    detection_source: str | None = None


class LoginEventAdmin(LoginEventPublic):
    """Admin-scoped event projection with full validated IP and internal classification."""

    user_id: uuid.UUID | None = None
    user_email: str | None = None
    user_full_name: str | None = None
    failure_reason: str | None = None
    user_agent: str
    latitude: float | None = None
    longitude: float | None = None
    session_id: uuid.UUID | None = None
    request_id: str | None = None


class LoginEventDetailAdmin(LoginEventAdmin):
    """Detailed admin event view including leak-free Phase 4 feature snapshot."""

    features: LoginBehaviorFeatures


class PaginatedUserEventsResponse(BaseModel):
    events: list[LoginEventPublic]
    total: int
    page: int
    page_size: int
    total_pages: int


class PaginatedAdminEventsResponse(BaseModel):
    events: list[LoginEventAdmin]
    total: int
    page: int
    page_size: int
    total_pages: int


class KnownDevicePublic(BaseModel):
    """Privacy-safe representation of a recognized advisory device."""

    id: uuid.UUID
    device_label: str
    browser: str
    operating_system: str
    device_type: str
    first_seen_at: datetime
    last_seen_at: datetime


class KnownDeviceListResponse(BaseModel):
    devices: list[KnownDevicePublic]
    total: int


class ActivitySummaryResponse(BaseModel):
    """Real summary KPIs and chart series computed strictly from stored events."""

    total_attempts: int = Field(ge=0)
    successful_logins: int = Field(ge=0)
    failed_logins: int = Field(ge=0)
    rate_limited_attempts: int = Field(ge=0)
    new_devices_detected: int = Field(ge=0)
    known_devices_count: int = Field(ge=0)
    last_successful_login: datetime | None = None
    status_breakdown: list[DistributionItem]
    timeline: list[TimelinePoint]
    device_distribution: list[DistributionItem]
    browser_distribution: list[DistributionItem]
    hour_distribution: list[DistributionItem] = Field(default_factory=list)
    day_of_week_distribution: list[DistributionItem] = Field(default_factory=list)
