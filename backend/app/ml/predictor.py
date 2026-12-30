"""Thread-safe singleton predictor with bounded execution and rules fallback."""

from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pandas as pd
from sklearn.pipeline import Pipeline

from app.ml.config import DEFAULT_ARTIFACTS_DIR, DEFAULT_ML_CONFIG, FEATURE_NAMES, MLConfig
from app.ml.model_registry import load_trusted_artifact
from app.ml.risk_engine import compute_hybrid_assessment
from app.ml.schemas import ModelMetadata, ModelPrediction, RiskAssessmentOutput
from app.ml.trainer import normalize_raw_score

logger = logging.getLogger("zoro_sentinel.ml.predictor")


class AnomalyPredictor:
    """Loads trusted Isolation Forest artifact once and scores login features safely."""

    def __init__(
        self,
        *,
        artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
        config: MLConfig = DEFAULT_ML_CONFIG,
        expected_artifact_sha256: str = "",
        max_in_flight: int = 4,
    ) -> None:
        self.artifacts_dir = artifacts_dir
        self.config = config
        self.expected_artifact_sha256 = expected_artifact_sha256
        self._lock = threading.Lock()
        self._stats_lock = threading.Lock()
        self._pipeline: Pipeline | None = None
        self._metadata: ModelMetadata | None = None
        self._load_error: str | None = None
        self._in_flight = threading.BoundedSemaphore(max(1, max_in_flight))
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="zs-ml-pred")
        self._prediction_count = 0
        self._timeout_count = 0
        self._total_latency_ms = 0.0
        self._max_latency_ms = 0.0
        self.reload()

    def reload(self) -> bool:
        pipeline, metadata, err = load_trusted_artifact(
            self.artifacts_dir,
            expected_artifact_sha256=self.expected_artifact_sha256,
        )
        with self._lock:
            self._pipeline = pipeline
            self._metadata = metadata
            self._load_error = err
        if pipeline is not None and metadata is not None:
            logger.info(
                "Loaded trusted ML model %s (schema=%s)",
                metadata.model_version,
                metadata.feature_schema_version,
            )
            return True
        logger.warning(
            "ML model unavailable (%s); using deterministic rules_fallback mode.",
            err,
        )
        return False

    @property
    def is_available(self) -> bool:
        with self._lock:
            return self._pipeline is not None and self._metadata is not None

    @property
    def metadata(self) -> ModelMetadata | None:
        with self._lock:
            return self._metadata

    @property
    def load_error(self) -> str | None:
        with self._lock:
            return self._load_error

    def predict_raw(self, features: dict[str, Any]) -> ModelPrediction:
        with self._lock:
            pipeline = self._pipeline
            metadata = self._metadata

        if pipeline is None or metadata is None:
            return ModelPrediction(
                available=False,
                model_version="rules-fallback-v1",
                feature_schema_version=self.config.feature_schema_version,
            )

        try:
            row = {name: float(features.get(name, 0.0) if features.get(name) is not None else -1.0) for name in FEATURE_NAMES}
            frame = pd.DataFrame([row], columns=list(FEATURE_NAMES))
            raw_score = float(pipeline.decision_function(frame)[0])

            cal = metadata.score_calibration
            norm_score = normalize_raw_score(
                raw_score,
                score_low=cal["decision_score_p02"],
                score_high=cal["decision_score_p98"],
                score_anchor=cal.get("decision_score_anchor"),
            )
            threshold = cal["ml_anomaly_threshold"]
            return ModelPrediction(
                raw_anomaly_score=raw_score,
                normalized_ml_score=norm_score,
                is_ml_anomaly=norm_score >= threshold,
                model_version=metadata.model_version,
                feature_schema_version=metadata.feature_schema_version,
                available=True,
            )
        except Exception as exc:
            logger.error("ML inference error (%s); falling back to rules.", exc.__class__.__name__)
            return ModelPrediction(
                available=False,
                model_version="rules-fallback-v1",
                feature_schema_version=self.config.feature_schema_version,
            )

    def assess(self, features: dict[str, Any]) -> RiskAssessmentOutput:
        """Compute hybrid risk assessment (or rules_fallback if model unavailable)."""
        started = time.perf_counter()
        prediction = self.predict_raw(features)
        threshold = (
            self._metadata.score_calibration.get("ml_anomaly_threshold", 55.0)
            if self._metadata is not None
            else 55.0
        )
        return compute_hybrid_assessment(
            features,
            prediction,
            config=self.config,
            ml_threshold=threshold,
            started_at=started,
        )

    def assess_bounded(self, features: dict[str, Any], *, timeout: float = 5.0) -> RiskAssessmentOutput:
        """Run assessment with bounded in-flight backpressure so timed-out work cannot accumulate."""
        if not self._in_flight.acquire(blocking=False):
            with self._stats_lock:
                self._timeout_count += 1
            raise TimeoutError("ML predictor backpressure cap reached")

        started = time.perf_counter()
        future = self._executor.submit(self.assess, features)

        def _release_on_done(_fut: Any) -> None:
            self._in_flight.release()

        future.add_done_callback(_release_on_done)
        try:
            result = future.result(timeout=timeout)
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            with self._stats_lock:
                self._prediction_count += 1
                self._total_latency_ms += elapsed_ms
                if elapsed_ms > self._max_latency_ms:
                    self._max_latency_ms = elapsed_ms
            return result
        except TimeoutError:
            future.cancel()
            with self._stats_lock:
                self._timeout_count += 1
            raise

    def get_runtime_stats(self) -> dict[str, float | int]:
        with self._stats_lock:
            avg = (
                self._total_latency_ms / self._prediction_count
                if self._prediction_count > 0
                else 0.0
            )
            return {
                "prediction_count": self._prediction_count,
                "timeout_count": self._timeout_count,
                "avg_latency_ms": round(avg, 2),
                "max_latency_ms": round(self._max_latency_ms, 2),
            }

    def assess_rules_fallback(
        self,
        features: dict[str, Any],
        *,
        reason: str = "ml_prediction_timeout_fallback",
    ) -> RiskAssessmentOutput:
        """Compute deterministic rule-based assessment when ML inference times out or fails."""
        started = time.perf_counter()
        prediction = ModelPrediction(
            available=False,
            model_version="rules-fallback-timeout-v1",
            feature_schema_version=self.config.feature_schema_version,
        )
        output = compute_hybrid_assessment(
            features,
            prediction,
            config=self.config,
            ml_threshold=55.0,
            started_at=started,
        )
        updated_codes = list(output.reason_codes)
        if reason not in updated_codes:
            updated_codes.append(reason)
        return output.model_copy(update={"reason_codes": updated_codes})

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False)
