"""Centralized configuration and constants for Phase 4 ML Anomaly Detection."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

FEATURE_SCHEMA_VERSION = "v1.0"
ALGORITHM_NAME = "IsolationForest"
TRUSTED_ARTIFACT_ORIGIN = "zoro_sentinel_local_cli"

# Exact ordered list matching Phase 3 LoginBehaviorFeatures.to_feature_vector()
FEATURE_NAMES: tuple[str, ...] = (
    "failed_attempts_last_5_minutes",
    "failed_attempts_last_15_minutes",
    "failed_attempts_last_60_minutes",
    "login_hour_utc",
    "day_of_week_utc",
    "is_new_device",
    "is_new_ip",
    "seconds_since_last_success",
    "distinct_ips_last_24h",
    "distinct_devices_last_24h",
    "recent_success_count_24h",
    "recent_failed_count_24h",
)

BACKEND_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = BACKEND_ROOT / "ml_data"
DEFAULT_ARTIFACTS_DIR = BACKEND_ROOT / "ml_artifacts"
DEFAULT_DOCS_DIR = BACKEND_ROOT.parent / "docs"

RISK_LOW_MAX = 34.0
RISK_MEDIUM_MAX = 69.0


@dataclass(frozen=True)
class MLConfig:
    """Validated ML pipeline, training, and hybrid risk scoring configuration."""

    n_estimators: int = 200
    contamination: float = 0.05
    random_state: int = 42
    max_samples: str | int | float = "auto"
    n_jobs: int = 1

    # Hybrid scoring weights (must sum to 1.0)
    ml_weight: float = 0.60
    rule_weight: float = 0.40

    # Risk category boundaries (0-100 scale)
    low_max: float = RISK_LOW_MAX
    medium_max: float = RISK_MEDIUM_MAX

    # Dataset defaults
    default_total_samples: int = 12000
    feature_schema_version: str = FEATURE_SCHEMA_VERSION

    data_dir: Path = DEFAULT_DATA_DIR
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR

    def __post_init__(self) -> None:
        if self.n_estimators < 10 or self.n_estimators > 2000:
            raise ValueError("n_estimators must be between 10 and 2000.")
        if not (0.001 <= self.contamination <= 0.45):
            raise ValueError("contamination must be between 0.001 and 0.45.")
        if self.ml_weight < 0 or self.rule_weight < 0:
            raise ValueError("Hybrid risk weights must be non-negative.")
        if abs((self.ml_weight + self.rule_weight) - 1.0) > 1e-6:
            raise ValueError("ml_weight + rule_weight must equal 1.0.")
        if not (0 <= self.low_max < self.medium_max < 100):
            raise ValueError("Risk thresholds must satisfy 0 <= low_max < medium_max < 100.")


DEFAULT_ML_CONFIG = MLConfig()
