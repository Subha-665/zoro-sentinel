"""SQLAlchemy models for Phase 4 Anomaly Assessments and ML model registry metadata."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, UTCDateTime, utc_now

if TYPE_CHECKING:
    from app.models.activity import LoginEvent
    from app.models.user import User


class AnomalyAssessment(Base):
    """Stores one advisory hybrid risk assessment per login event."""

    __tablename__ = "anomaly_assessments"
    __table_args__ = (
        Index("ix_anomaly_user_created", "user_id", "created_at"),
        Index("ix_anomaly_risk_created", "risk_level", "created_at"),
        Index("ix_anomaly_score_created", "final_risk_score", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    login_event_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("login_events.id", ondelete="CASCADE"),
        unique=True,
        index=True,
        nullable=False,
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    raw_anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    normalized_ml_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    rule_based_score: Mapped[float] = mapped_column(Float, nullable=False)
    final_risk_score: Mapped[float] = mapped_column(Float, index=True, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    is_anomaly: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="0"
    )
    detection_source: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    reason_codes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    explanations: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    feature_snapshot: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    assessment_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="completed"
    )
    processing_time_ms: Mapped[float] = mapped_column(
        Float, nullable=False, default=0.0
    )
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), index=True, nullable=False, default=utc_now
    )

    login_event: Mapped[LoginEvent] = relationship("LoginEvent")
    user: Mapped[User | None] = relationship("User")


class ModelRegistryEntry(Base):
    """Audit record of locally trained and registered ML model artifacts."""

    __tablename__ = "ml_model_metadata"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    model_version: Mapped[str] = mapped_column(
        String(64), unique=True, index=True, nullable=False
    )
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    dataset_provenance: Mapped[str] = mapped_column(String(64), nullable=False)
    training_samples: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    configuration: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    metrics: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="1"
    )
    trained_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False, default=utc_now
    )
