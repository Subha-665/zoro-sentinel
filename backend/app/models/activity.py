"""SQLAlchemy models for Phase 3 Login Activity Monitoring."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, UTCDateTime, utc_now

if TYPE_CHECKING:
    from app.models.user import User


class LoginEvent(Base):
    """Structured security telemetry event for login, logout, and session revocation."""

    __tablename__ = "login_events"
    __table_args__ = (
        Index("ix_login_events_user_created", "user_id", "created_at"),
        Index("ix_login_events_ip_created", "ip_address", "created_at"),
        Index("ix_login_events_status_created", "login_status", "created_at"),
        UniqueConstraint("request_id", "event_type", name="uq_login_events_request_event"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    login_status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    failure_reason: Mapped[str | None] = mapped_column(String(48), nullable=True)

    ip_address: Mapped[str] = mapped_column(String(45), index=True, nullable=False)
    user_agent: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    browser: Mapped[str] = mapped_column(String(64), nullable=False, default="Unknown")
    browser_version: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    operating_system: Mapped[str] = mapped_column(
        String(64), nullable=False, default="Unknown"
    )
    device_type: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unknown"
    )
    device_identifier_hash: Mapped[str | None] = mapped_column(
        String(64), index=True, nullable=True
    )

    country: Mapped[str | None] = mapped_column(String(100), nullable=True)
    city: Mapped[str | None] = mapped_column(String(100), nullable=True)
    latitude: Mapped[float | None] = mapped_column(Float, nullable=True)
    longitude: Mapped[float | None] = mapped_column(Float, nullable=True)

    is_new_device: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="0"
    )
    is_new_ip: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="0"
    )
    failed_attempts_last_5_minutes: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    failed_attempts_last_15_minutes: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    login_hour_utc: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )

    session_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), nullable=True
    )
    # Nullable so automated tests/internal calls without request_id do not collide;
    # populated HTTP requests are deduplicated by uq_login_events_request_event.
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), index=True, nullable=False, default=utc_now
    )

    user: Mapped[User | None] = relationship("User")


class KnownDevice(Base):
    """Advisory record of first-party hashed device identifiers seen after successful login."""

    __tablename__ = "known_devices"
    __table_args__ = (
        UniqueConstraint(
            "user_id", "device_identifier_hash", name="uq_known_devices_user_device"
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    device_identifier_hash: Mapped[str] = mapped_column(
        String(64), index=True, nullable=False
    )
    browser: Mapped[str] = mapped_column(String(64), nullable=False, default="Unknown")
    operating_system: Mapped[str] = mapped_column(
        String(64), nullable=False, default="Unknown"
    )
    device_type: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unknown"
    )
    first_seen_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False, default=utc_now
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False, default=utc_now
    )

    user: Mapped[User] = relationship("User")
