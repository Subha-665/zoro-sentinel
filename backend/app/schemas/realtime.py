"""Pydantic schemas for Phase 6 Alerts, Notifications, Audit Logs, and TOTP MFA."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

AlertSeverity = Literal["info", "low", "medium", "high", "critical"]
AlertStatus = Literal["open", "acknowledged", "resolved"]


class SeverityCount(BaseModel):
    name: str
    count: int


class SecurityAlertPublic(BaseModel):
    id: uuid.UUID
    login_event_id: uuid.UUID | None = None
    assessment_id: uuid.UUID | None = None
    alert_type: str
    severity: str
    title: str
    description: str
    reason_codes: list[str]
    status: str
    created_at: datetime
    acknowledged_at: datetime | None = None
    resolved_at: datetime | None = None


class SecurityAlertAdmin(SecurityAlertPublic):
    user_id: uuid.UUID | None = None
    user_email: str | None = None
    resolved_by: uuid.UUID | None = None
    deduplication_key: str


class PaginatedUserAlertsResponse(BaseModel):
    alerts: list[SecurityAlertPublic]
    total: int
    page: int
    page_size: int
    total_pages: int


class PaginatedAdminAlertsResponse(BaseModel):
    alerts: list[SecurityAlertAdmin]
    total: int
    page: int
    page_size: int
    total_pages: int


class AlertSummaryResponse(BaseModel):
    total_alerts: int
    open_alerts: int
    acknowledged_alerts: int
    resolved_alerts: int
    severity_distribution: list[SeverityCount]


class NotificationPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    alert_id: uuid.UUID
    title: str
    message: str
    severity: str
    is_read: bool
    created_at: datetime
    read_at: datetime | None = None


class PaginatedNotificationsResponse(BaseModel):
    notifications: list[NotificationPublic]
    total: int
    page: int
    page_size: int
    total_pages: int


class UnreadCountResponse(BaseModel):
    unread_count: int


class MfaStatusResponse(BaseModel):
    enabled: bool
    recovery_codes_remaining: int
    enrolled_at: datetime | None = None


class MfaEnrollResponse(BaseModel):
    secret: str
    provisioning_uri: str
    qr_code_svg: str
    note: str = (
        "Save this secret in your authenticator app now. "
        "It will not be shown again once MFA is enabled."
    )


class MfaCodeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(min_length=6, max_length=24)


class MfaRecoveryCodesResponse(BaseModel):
    message: str
    recovery_codes: list[str]
    warning: str = (
        "Store these one-time recovery codes securely now. "
        "Only SHA-256 hashes are saved and they cannot be viewed again."
    )


class AuditLogPublic(BaseModel):
    id: uuid.UUID
    actor_user_id: uuid.UUID | None = None
    action_type: str
    target_resource: str
    metadata_json: dict[str, Any]
    request_id: str | None = None
    outcome: str
    created_at: datetime


class PaginatedAuditLogsResponse(BaseModel):
    logs: list[AuditLogPublic]
    total: int
    page: int
    page_size: int
    total_pages: int
