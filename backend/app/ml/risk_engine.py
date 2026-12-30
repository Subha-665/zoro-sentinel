"""Hybrid risk scoring engine combining Isolation Forest anomaly index with explicit rules.

Initial default formula:
    final_risk_score = 0.60 * normalized_ml_score + 0.40 * rule_based_score

Risk categories (clamped 0-100):
    LOW:    0-34
    MEDIUM: 35-69
    HIGH:   70-100

Safety rules:
- Uses one max bucket across 5m/15m/60m failure tiers to avoid double-counting.
- New device or new IP alone never classifies a login as HIGH risk or confirmed attack.
- Cold-start users without prior history are scored conservatively.
- Missing geolocation is never penalized.
"""

from __future__ import annotations

import time
from typing import Any

from app.ml.config import DEFAULT_ML_CONFIG, FEATURE_SCHEMA_VERSION, MLConfig
from app.ml.explanations import build_explanations
from app.ml.schemas import (
    DetectionSource,
    ModelPrediction,
    RiskAssessmentOutput,
    RiskLevel,
    RuleEvaluationResult,
)


def clamp_score(value: float) -> float:
    return round(max(0.0, min(100.0, float(value))), 2)


def classify_risk_level(score: float, config: MLConfig = DEFAULT_ML_CONFIG) -> RiskLevel:
    if score <= config.low_max:
        return "LOW"
    if score <= config.medium_max:
        return "MEDIUM"
    return "HIGH"


def evaluate_rule_score(features: dict[str, Any]) -> float:
    """Compute a deterministic 0-100 rule-based risk score without double-counting."""
    has_history = bool(features.get("has_history", True))
    f5 = max(0, int(features.get("failed_attempts_last_5_minutes", 0) or 0))
    f15 = max(0, int(features.get("failed_attempts_last_15_minutes", 0) or 0))
    f60 = max(0, int(features.get("failed_attempts_last_60_minutes", 0) or 0))
    hour = int(features.get("login_hour_utc", 12) or 12) % 24
    is_new_device = int(features.get("is_new_device", 0) or 0) == 1
    is_new_ip = int(features.get("is_new_ip", 0) or 0) == 1
    distinct_ips = max(0, int(features.get("distinct_ips_last_24h", 0) or 0))
    distinct_devs = max(0, int(features.get("distinct_devices_last_24h", 0) or 0))
    rec_ok = max(0, int(features.get("recent_success_count_24h", 0) or 0))
    rec_fail = max(0, int(features.get("recent_failed_count_24h", 0) or 0))

    # 1. Single max bucket for correlated failed-attempt windows (0-45 pts).
    fail_score = 0.0
    if f5 >= 5:
        fail_score = 45.0
    elif f5 >= 3:
        fail_score = 35.0
    elif f15 >= 5:
        fail_score = 30.0
    elif f15 >= 3:
        fail_score = 22.0
    elif f60 >= 6:
        fail_score = 24.0
    elif f60 >= 3:
        fail_score = 12.0
    elif f5 >= 1:
        fail_score = 8.0

    # 2. Device & IP novelty (conservative; capped so novelty alone never triggers HIGH).
    novelty_score = 0.0
    if has_history:
        if is_new_device and is_new_ip:
            novelty_score = 20.0
        elif is_new_device or is_new_ip:
            novelty_score = 10.0
    else:
        # Cold-start: every first login has unseen device/IP; apply minimal advisory score only.
        novelty_score = 4.0

    # 3. Off-peak UTC login hour (0-10 pts, ignored on cold start).
    hour_score = 10.0 if (has_history and hour in (0, 1, 2, 3, 4, 5)) else 0.0

    # 4. Environment hopping across distinct IPs / devices (0-15 pts).
    hop_score = 0.0
    if distinct_ips >= 5 or distinct_devs >= 4:
        hop_score = 15.0
    elif distinct_ips >= 3 or distinct_devs >= 3:
        hop_score = 8.0

    # 5. Abnormal 24h velocity (0-10 pts).
    velocity_score = 0.0
    if rec_ok >= 10 or rec_fail >= 12:
        velocity_score = 10.0
    elif rec_ok >= 7 or rec_fail >= 6:
        velocity_score = 5.0

    total = fail_score + novelty_score + hour_score + hop_score + velocity_score
    # Cold-start dampening when no failure burst is occurring.
    if not has_history and f5 < 3:
        total = min(total, 28.0)

    return clamp_score(total)


def evaluate_rules_only(
    features: dict[str, Any],
    *,
    threshold: float = 40.0,
) -> RuleEvaluationResult:
    """Standalone deterministic rule-based baseline evaluation."""
    score = evaluate_rule_score(features)
    explanations = build_explanations(
        features,
        detection_source="rules_fallback",
        normalized_ml_score=None,
        ml_threshold=threshold,
    )
    return RuleEvaluationResult(
        rule_score=score,
        is_rule_anomaly=score >= threshold,
        explanations=explanations,
    )


def compute_hybrid_assessment(
    features: dict[str, Any],
    prediction: ModelPrediction | None,
    *,
    config: MLConfig = DEFAULT_ML_CONFIG,
    ml_threshold: float = 55.0,
    started_at: float | None = None,
) -> RiskAssessmentOutput:
    """Combine ML anomaly index and rule-based score into an advisory RiskAssessmentOutput."""
    t0 = started_at if started_at is not None else time.perf_counter()
    rule_score = evaluate_rule_score(features)
    has_history = bool(features.get("has_history", True))
    f5 = max(0, int(features.get("failed_attempts_last_5_minutes", 0) or 0))

    if (
        prediction is not None
        and prediction.available
        and prediction.normalized_ml_score is not None
    ):
        detection_source: DetectionSource = "ml_hybrid"
        norm_ml = clamp_score(prediction.normalized_ml_score)
        raw_ml = prediction.raw_anomaly_score
        final_score = clamp_score(
            config.ml_weight * norm_ml + config.rule_weight * rule_score
        )
        model_version = prediction.model_version
        schema_version = prediction.feature_schema_version
    else:
        detection_source = "rules_fallback"
        norm_ml = None
        raw_ml = None
        final_score = rule_score
        model_version = "rules-fallback-v1"
        schema_version = FEATURE_SCHEMA_VERSION

    # Cold-start safeguard: avoid flagging brand-new legitimate users HIGH without a failure burst.
    if not has_history and f5 < 3:
        final_score = min(final_score, config.low_max)

    # Single novelty signal safeguard: new device or new IP alone with zero failures stays LOW.
    is_new_dev = int(features.get("is_new_device", 0) or 0) == 1
    is_new_ip = int(features.get("is_new_ip", 0) or 0) == 1
    if (is_new_dev ^ is_new_ip) and f5 == 0 and rule_score <= 15.0:
        final_score = min(final_score, config.medium_max)

    risk_level = classify_risk_level(final_score, config)
    is_anomaly = final_score > config.low_max and (
        risk_level == "HIGH"
        or (
            detection_source == "ml_hybrid"
            and norm_ml is not None
            and norm_ml >= ml_threshold
            and final_score > config.low_max
        )
        or (detection_source == "rules_fallback" and rule_score >= 40.0)
    )

    explanations = build_explanations(
        features,
        detection_source=detection_source,
        normalized_ml_score=norm_ml,
        ml_threshold=ml_threshold,
    )
    reason_codes = [item.reason_code for item in explanations]
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    return RiskAssessmentOutput(
        model_version=model_version,
        feature_schema_version=schema_version,
        raw_anomaly_score=None if raw_ml is None else round(float(raw_ml), 6),
        normalized_ml_score=norm_ml,
        rule_based_score=rule_score,
        final_risk_score=final_score,
        risk_level=risk_level,
        is_anomaly=is_anomaly,
        detection_source=detection_source,
        reason_codes=reason_codes,
        explanations=explanations,
        feature_snapshot=dict(features),
        assessment_status="completed",
        processing_time_ms=elapsed_ms,
    )
