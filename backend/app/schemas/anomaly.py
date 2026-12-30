"""Pydantic response schemas for Phase 4 Anomaly Detection and ML monitoring APIs."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.ml.schemas import ExplanationItem, RiskLevel

DetectionSourceFilter = Literal["ml_hybrid", "rules_fallback"]
AnomalySortBy = Literal["created_at", "final_risk_score"]
SortOrder = Literal["asc", "desc"]


class RiskDistributionItem(BaseModel):
    name: str
    count: int


class RiskTrendPoint(BaseModel):
    date: str
    avg_risk_score: float
    high_risk_count: int
    total_count: int


class AnomalyAssessmentPublic(BaseModel):
    """User-safe anomaly assessment projection (never exposes raw other-user features)."""

    id: uuid.UUID
    login_event_id: uuid.UUID
    model_version: str
    feature_schema_version: str
    normalized_ml_score: float | None = None
    rule_based_score: float
    final_risk_score: float
    risk_level: RiskLevel | str
    is_anomaly: bool
    detection_source: str
    reason_codes: list[str]
    explanations: list[ExplanationItem]
    assessment_status: str
    processing_time_ms: float
    created_at: datetime
    # Linked safe login metadata
    login_status: str | None = None
    browser: str | None = None
    operating_system: str | None = None
    device_type: str | None = None
    ip_address: str | None = None
    country: str | None = None
    city: str | None = None


class AnomalyAssessmentAdmin(AnomalyAssessmentPublic):
    """Admin projection adding account context, raw anomaly score, and feature snapshot."""

    user_id: uuid.UUID | None = None
    user_email: str | None = None
    raw_anomaly_score: float | None = None
    feature_snapshot: dict[str, Any] = Field(default_factory=dict)


class PaginatedUserAnomaliesResponse(BaseModel):
    assessments: list[AnomalyAssessmentPublic]
    total: int
    page: int
    page_size: int
    total_pages: int


class PaginatedAdminAnomaliesResponse(BaseModel):
    assessments: list[AnomalyAssessmentAdmin]
    total: int
    page: int
    page_size: int
    total_pages: int


class AnomalySummaryResponse(BaseModel):
    total_assessed: int = Field(ge=0)
    low_risk_count: int = Field(ge=0)
    medium_risk_count: int = Field(ge=0)
    high_risk_count: int = Field(ge=0)
    anomaly_count: int = Field(ge=0)
    average_risk_score: float = Field(ge=0.0, le=100.0)
    latest_assessment: AnomalyAssessmentPublic | None = None
    risk_distribution: list[RiskDistributionItem]
    detection_source_distribution: list[RiskDistributionItem]
    risk_trend: list[RiskTrendPoint]


class MlStatusResponse(BaseModel):
    available: bool
    detection_mode: str
    model_version: str | None = None
    algorithm: str | None = None
    feature_schema_version: str
    trained_at: str | None = None
    dataset_provenance: str | None = None
    training_samples: int | None = None
    validation_samples: int | None = None
    test_samples: int | None = None
    configuration: dict[str, Any] = Field(default_factory=dict)
    score_calibration: dict[str, float] = Field(default_factory=dict)
    load_error: str | None = None
    detection_source_distribution: list[RiskDistributionItem] = Field(default_factory=list)
    limitations: str = (
        "Model uses an unsupervised Isolation Forest trained on synthetic behavioral samples. "
        "Anomaly scores are advisory indices (0-100), not calibrated attack probabilities, "
        "and do not guarantee prevention of unauthorized access."
    )


class MlMetricsResponse(BaseModel):
    available: bool
    model_version: str | None = None
    dataset_provenance: str | None = None
    evaluation: dict[str, Any] = Field(default_factory=dict)
