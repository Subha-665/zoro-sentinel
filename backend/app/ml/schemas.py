"""Pydantic schemas for ML pipeline metadata, explanations, and risk assessments."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

RiskLevel = Literal["LOW", "MEDIUM", "HIGH"]
DetectionSource = Literal["ml_hybrid", "rules_fallback"]
SeverityLevel = Literal["info", "low", "medium", "high"]


class ExplanationItem(BaseModel):
    """Deterministic human-readable security explanation (not exact SHAP attribution)."""

    reason_code: str
    explanation: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    severity: SeverityLevel
    limitation: str = (
        "Rule-based contextual indicator; not an exact Isolation Forest feature attribution."
    )


class RuleEvaluationResult(BaseModel):
    """Output of deterministic rule-based risk evaluation."""

    rule_score: float = Field(ge=0.0, le=100.0)
    is_rule_anomaly: bool
    explanations: list[ExplanationItem]


class ModelPrediction(BaseModel):
    """Raw and normalized Isolation Forest prediction output."""

    raw_anomaly_score: float | None = None
    normalized_ml_score: float | None = Field(default=None, ge=0.0, le=100.0)
    is_ml_anomaly: bool = False
    model_version: str
    feature_schema_version: str
    available: bool = False


class RiskAssessmentOutput(BaseModel):
    """Complete advisory risk assessment produced for a single login event."""

    model_version: str
    feature_schema_version: str
    raw_anomaly_score: float | None = None
    normalized_ml_score: float | None = Field(default=None, ge=0.0, le=100.0)
    rule_based_score: float = Field(ge=0.0, le=100.0)
    final_risk_score: float = Field(ge=0.0, le=100.0)
    risk_level: RiskLevel
    is_anomaly: bool
    detection_source: DetectionSource
    reason_codes: list[str]
    explanations: list[ExplanationItem]
    feature_snapshot: dict[str, Any]
    assessment_status: Literal["completed", "failed"] = "completed"
    processing_time_ms: float = Field(ge=0.0)
    limitations: str = (
        "Advisory security signal derived from behavioral heuristics and an unsupervised "
        "Isolation Forest baseline trained on synthetic data. Not proof of unauthorized access "
        "and not a calibrated attack probability."
    )


class ModelMetadata(BaseModel):
    """Trusted local model provenance and calibration metadata."""

    model_version: str
    algorithm: str
    feature_schema_version: str
    feature_names: list[str]
    trusted_origin: str
    trained_at: str
    dataset_provenance: str
    training_samples: int
    validation_samples: int
    test_samples: int = 0
    configuration: dict[str, Any]
    score_calibration: dict[str, float]
    artifact_sha256: str
    evaluation_summary: dict[str, Any] = Field(default_factory=dict)


class ConfusionMatrixCounts(BaseModel):
    tn: int
    fp: int
    fn: int
    tp: int


class ClassificationMetrics(BaseModel):
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    false_negative_rate: float
    roc_auc: float | None = None
    pr_auc: float | None = None
    confusion_matrix: ConfusionMatrixCounts
    sample_count: int
