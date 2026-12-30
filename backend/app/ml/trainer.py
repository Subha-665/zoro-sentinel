"""Isolation Forest training pipeline with validation-only score calibration."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import f1_score
from sklearn.pipeline import Pipeline

from app.ml.config import (
    ALGORITHM_NAME,
    DEFAULT_ARTIFACTS_DIR,
    DEFAULT_DATA_DIR,
    DEFAULT_ML_CONFIG,
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    MLConfig,
)
from app.ml.dataset import LABEL_COL, load_dataset_bundle
from app.ml.model_registry import save_trusted_artifact
from app.ml.preprocessing import FeaturePreprocessor
from app.ml.schemas import ModelMetadata


def normalize_raw_score(
    raw_score: float,
    *,
    score_low: float,
    score_high: float,
    score_anchor: float | None = None,
) -> float:
    """Map IsolationForest decision_function score (lower = more anomalous) to 0-100 index.

    When `score_anchor` (the validation-tuned decision threshold) is supplied,
    uses a piecewise monotonic mapping so `score_anchor` aligns at 50.0,
    `score_high` maps to 0.0, and `score_low` maps to 100.0.
    Higher normalized score means more unusual behavior.
    NOT a calibrated attack probability.
    """
    value = float(raw_score)
    if score_anchor is not None and score_low < score_anchor < score_high:
        if value >= score_anchor:
            ratio = (score_high - value) / max(score_high - score_anchor, 1e-9)
            return round(float(np.clip(ratio * 50.0, 0.0, 50.0)), 2)
        ratio = (score_anchor - value) / max(score_anchor - score_low, 1e-9)
        return round(float(np.clip(50.0 + ratio * 50.0, 50.0, 100.0)), 2)

    span = score_high - score_low
    if span <= 1e-9:
        return 50.0
    ratio = (score_high - value) / span
    return round(float(np.clip(ratio * 100.0, 0.0, 100.0)), 2)


def _calibrate_on_validation(
    pipeline: Pipeline,
    val_df: pd.DataFrame,
) -> dict[str, float]:
    """Tune normalization bounds and F1-optimal threshold strictly on validation split."""
    x_val = val_df.loc[:, list(FEATURE_NAMES)]
    y_val = val_df[LABEL_COL].to_numpy(dtype=int)
    raw_scores = pipeline.decision_function(x_val)

    score_low = float(np.percentile(raw_scores, 2))
    score_high = float(np.percentile(raw_scores, 98))
    if score_high - score_low <= 1e-6:
        score_low = float(np.min(raw_scores))
        score_high = float(np.max(raw_scores))

    best_raw_anchor = float(np.percentile(raw_scores, 20))
    best_f1 = -1.0
    for thr in np.linspace(score_low, score_high, 60):
        preds = (raw_scores <= thr).astype(int)
        f1 = float(f1_score(y_val, preds, zero_division=0))
        if f1 > best_f1:
            best_f1 = f1
            best_raw_anchor = float(thr)

    return {
        "decision_score_p02": round(score_low, 6),
        "decision_score_p98": round(score_high, 6),
        "decision_score_anchor": round(best_raw_anchor, 6),
        "ml_anomaly_threshold": 50.0,
        "validation_best_f1": round(best_f1, 4),
    }


def train_isolation_forest(
    *,
    config: MLConfig = DEFAULT_ML_CONFIG,
    data_dir: Path = DEFAULT_DATA_DIR,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    dataset_provenance: str = "synthetic_generated",
) -> tuple[Pipeline, ModelMetadata]:
    """Fit Isolation Forest pipeline on train split, calibrate on validation, save artifact."""
    bundle = load_dataset_bundle(data_dir)
    train_df = bundle.train
    val_df = bundle.validation

    # Train strictly on training split (predominantly normal samples).
    x_train = train_df.loc[:, list(FEATURE_NAMES)]

    pipeline = Pipeline(
        steps=[
            ("preprocess", FeaturePreprocessor()),
            (
                "model",
                IsolationForest(
                    n_estimators=config.n_estimators,
                    contamination=config.contamination,
                    random_state=config.random_state,
                    max_samples=config.max_samples,
                    n_jobs=config.n_jobs,
                ),
            ),
        ]
    )
    pipeline.fit(x_train)

    calibration = _calibrate_on_validation(pipeline, val_df)
    timestamp = datetime.now(timezone.utc)
    version = f"isoforest-{timestamp.strftime('%Y%m%d%H%M%S')}"

    metadata_payload: dict[str, Any] = {
        "model_version": version,
        "algorithm": ALGORITHM_NAME,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "trained_at": timestamp.isoformat(),
        "dataset_provenance": dataset_provenance,
        "training_samples": int(len(train_df)),
        "validation_samples": int(len(val_df)),
        "test_samples": int(len(bundle.test)),
        "configuration": {
            "n_estimators": config.n_estimators,
            "contamination": config.contamination,
            "random_state": config.random_state,
            "max_samples": config.max_samples,
            "n_jobs": config.n_jobs,
            "ml_weight": config.ml_weight,
            "rule_weight": config.rule_weight,
            "low_max": config.low_max,
            "medium_max": config.medium_max,
        },
        "score_calibration": calibration,
        "evaluation_summary": {},
    }

    metadata = save_trusted_artifact(
        pipeline, metadata_payload, artifacts_dir=artifacts_dir
    )
    return pipeline, metadata
