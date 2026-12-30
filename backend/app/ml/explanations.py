"""Deterministic rule-based explanations for login risk assessments.

These explanations describe observed security signals using explicit rules.
They are NOT exact Isolation Forest feature attributions (e.g., SHAP values)
and do not use external LLM APIs.
"""

from __future__ import annotations

from typing import Any

from app.ml.schemas import ExplanationItem


def build_explanations(
    features: dict[str, Any],
    *,
    detection_source: str,
    normalized_ml_score: float | None,
    ml_threshold: float,
) -> list[ExplanationItem]:
    """Generate structured, human-readable explanations from observed evidence."""
    items: list[ExplanationItem] = []

    has_history = bool(features.get("has_history", True))
    f5 = int(features.get("failed_attempts_last_5_minutes", 0) or 0)
    f15 = int(features.get("failed_attempts_last_15_minutes", 0) or 0)
    f60 = int(features.get("failed_attempts_last_60_minutes", 0) or 0)
    hour = int(features.get("login_hour_utc", 12) or 12)
    is_new_device = int(features.get("is_new_device", 0) or 0) == 1
    is_new_ip = int(features.get("is_new_ip", 0) or 0) == 1
    distinct_ips = int(features.get("distinct_ips_last_24h", 0) or 0)
    distinct_devs = int(features.get("distinct_devices_last_24h", 0) or 0)
    rec_ok = int(features.get("recent_success_count_24h", 0) or 0)
    rec_fail = int(features.get("recent_failed_count_24h", 0) or 0)

    if not has_history:
        items.append(
            ExplanationItem(
                reason_code="cold_start_limited_history",
                explanation="Insufficient account history is available for personalized behavioral analysis.",
                evidence={"has_history": False},
                severity="info",
            )
        )

    if f5 >= 3:
        items.append(
            ExplanationItem(
                reason_code="rapid_failed_attempts_5m",
                explanation="Multiple failed login attempts were recorded within the last five minutes.",
                evidence={"failed_attempts_last_5_minutes": f5},
                severity="high",
            )
        )
    elif f15 >= 4:
        items.append(
            ExplanationItem(
                reason_code="elevated_failed_attempts_15m",
                explanation="Repeated failed login attempts occurred within the last 15 minutes.",
                evidence={"failed_attempts_last_15_minutes": f15},
                severity="medium",
            )
        )
    elif f60 >= 6:
        items.append(
            ExplanationItem(
                reason_code="sustained_failed_attempts_60m",
                explanation="An elevated number of failed attempts occurred over the past hour.",
                evidence={"failed_attempts_last_60_minutes": f60},
                severity="medium",
            )
        )

    if has_history and is_new_device:
        items.append(
            ExplanationItem(
                reason_code="new_device_detected",
                explanation="This device has not been previously recognized for this account.",
                evidence={"is_new_device": True},
                severity="low",
            )
        )

    if has_history and is_new_ip:
        items.append(
            ExplanationItem(
                reason_code="new_ip_detected",
                explanation="The login originated from an IP address not previously seen on a successful login.",
                evidence={"is_new_ip": True},
                severity="low",
            )
        )

    if has_history and hour in (0, 1, 2, 3, 4, 5):
        items.append(
            ExplanationItem(
                reason_code="unusual_login_hour_utc",
                explanation="The login occurred during off-peak UTC hours outside the standard baseline window.",
                evidence={"login_hour_utc": hour},
                severity="low",
            )
        )

    if distinct_ips >= 4 or distinct_devs >= 3:
        items.append(
            ExplanationItem(
                reason_code="rapid_environment_change",
                explanation="Multiple distinct IP addresses or devices were observed within the last 24 hours.",
                evidence={
                    "distinct_ips_last_24h": distinct_ips,
                    "distinct_devices_last_24h": distinct_devs,
                },
                severity="medium",
            )
        )

    if rec_ok >= 10 or rec_fail >= 12:
        items.append(
            ExplanationItem(
                reason_code="abnormal_auth_frequency",
                explanation="Authentication activity volume over the past 24 hours is unusually high.",
                evidence={
                    "recent_success_count_24h": rec_ok,
                    "recent_failed_count_24h": rec_fail,
                },
                severity="medium",
            )
        )

    if detection_source == "ml_hybrid" and normalized_ml_score is not None:
        if normalized_ml_score >= ml_threshold:
            items.append(
                ExplanationItem(
                    reason_code="ml_behavior_deviation",
                    explanation="The combined behavioral pattern differs significantly from the Isolation Forest baseline.",
                    evidence={
                        "normalized_ml_score": round(normalized_ml_score, 2),
                        "validation_threshold": round(ml_threshold, 2),
                    },
                    severity="high" if normalized_ml_score >= 70.0 else "medium",
                )
            )
    elif detection_source == "rules_fallback":
        items.append(
            ExplanationItem(
                reason_code="ml_model_unavailable_fallback",
                explanation="ML model artifact was unavailable or incompatible; assessment used deterministic rules only.",
                evidence={"detection_source": "rules_fallback"},
                severity="info",
            )
        )

    if not items:
        items.append(
            ExplanationItem(
                reason_code="consistent_with_baseline",
                explanation="Login activity appears consistent with established behavioral patterns.",
                evidence={"failed_attempts_last_5_minutes": f5, "is_new_device": is_new_device},
                severity="info",
            )
        )

    return items
