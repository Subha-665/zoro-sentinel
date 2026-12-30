"""Isolated defensive security simulation laboratory (never touches production telemetry)."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.database.base import utc_now
from app.ml.config import FEATURE_NAMES
from app.ml.predictor import AnomalyPredictor
from app.models.phase7 import SimulationRun
from app.schemas.phase7 import SimulatorRunResponse, SimulatorScenarioInfo
from app.services.geo_service import haversine_km
from app.services.policy_engine import SecurityPolicyEngine

SCENARIOS: dict[str, SimulatorScenarioInfo] = {
    "normal_baseline": SimulatorScenarioInfo(
        scenario_id="normal_baseline",
        label="Normal Login Behaviour",
        category="Baseline",
        description="Known device, familiar IP, regular daytime hour, zero recent failures.",
        features={
            "failed_attempts_last_5_minutes": 0,
            "failed_attempts_last_15_minutes": 0,
            "failed_attempts_last_60_minutes": 0,
            "login_hour_utc": 14,
            "day_of_week_utc": 2,
            "is_new_device": 0,
            "is_new_ip": 0,
            "seconds_since_last_success": 43200,
            "distinct_ips_last_24h": 1,
            "distinct_devices_last_24h": 1,
            "recent_success_count_24h": 2,
            "recent_failed_count_24h": 0,
            "has_history": 1,
        },
    ),
    "forgotten_password": SimulatorScenarioInfo(
        scenario_id="forgotten_password",
        label="Forgotten Password Scenario",
        category="Benign Friction",
        description="User mistypes password twice on a known device and familiar IP.",
        features={
            "failed_attempts_last_5_minutes": 2,
            "failed_attempts_last_15_minutes": 2,
            "failed_attempts_last_60_minutes": 2,
            "login_hour_utc": 10,
            "day_of_week_utc": 1,
            "is_new_device": 0,
            "is_new_ip": 0,
            "seconds_since_last_success": 86400,
            "distinct_ips_last_24h": 1,
            "distinct_devices_last_24h": 1,
            "recent_success_count_24h": 1,
            "recent_failed_count_24h": 2,
            "has_history": 1,
        },
    ),
    "repeated_failures": SimulatorScenarioInfo(
        scenario_id="repeated_failures",
        label="Repeated Authentication Failures",
        category="High Risk Pattern",
        description="Synthetic burst of 8 failed login attempts in 5 minutes from a new IP & device.",
        features={
            "failed_attempts_last_5_minutes": 8,
            "failed_attempts_last_15_minutes": 10,
            "failed_attempts_last_60_minutes": 12,
            "login_hour_utc": 3,
            "day_of_week_utc": 6,
            "is_new_device": 1,
            "is_new_ip": 1,
            "seconds_since_last_success": 259200,
            "distinct_ips_last_24h": 4,
            "distinct_devices_last_24h": 3,
            "recent_success_count_24h": 0,
            "recent_failed_count_24h": 12,
            "has_history": 1,
        },
    ),
    "unrecognized_device": SimulatorScenarioInfo(
        scenario_id="unrecognized_device",
        label="Unrecognized Device",
        category="Context Change",
        description="Single successful login on a brand-new browser cookie with zero failures.",
        features={
            "failed_attempts_last_5_minutes": 0,
            "failed_attempts_last_15_minutes": 0,
            "failed_attempts_last_60_minutes": 0,
            "login_hour_utc": 15,
            "day_of_week_utc": 3,
            "is_new_device": 1,
            "is_new_ip": 0,
            "seconds_since_last_success": 36000,
            "distinct_ips_last_24h": 1,
            "distinct_devices_last_24h": 2,
            "recent_success_count_24h": 2,
            "recent_failed_count_24h": 0,
            "has_history": 1,
        },
    ),
    "unusual_hour": SimulatorScenarioInfo(
        scenario_id="unusual_hour",
        label="Unusual Login Hour",
        category="Context Change",
        description="Late-night 03:00 UTC login from known device without failures.",
        features={
            "failed_attempts_last_5_minutes": 0,
            "failed_attempts_last_15_minutes": 0,
            "failed_attempts_last_60_minutes": 0,
            "login_hour_utc": 3,
            "day_of_week_utc": 6,
            "is_new_device": 0,
            "is_new_ip": 0,
            "seconds_since_last_success": 50000,
            "distinct_ips_last_24h": 1,
            "distinct_devices_last_24h": 1,
            "recent_success_count_24h": 1,
            "recent_failed_count_24h": 0,
            "has_history": 1,
        },
    ),
    "multiple_recent_devices": SimulatorScenarioInfo(
        scenario_id="multiple_recent_devices",
        label="Multiple Recent Devices",
        category="Elevated Pattern",
        description="5 distinct devices and 4 distinct IPs seen within 24 hours.",
        features={
            "failed_attempts_last_5_minutes": 2,
            "failed_attempts_last_15_minutes": 3,
            "failed_attempts_last_60_minutes": 4,
            "login_hour_utc": 2,
            "day_of_week_utc": 4,
            "is_new_device": 1,
            "is_new_ip": 1,
            "seconds_since_last_success": 600,
            "distinct_ips_last_24h": 4,
            "distinct_devices_last_24h": 5,
            "recent_success_count_24h": 5,
            "recent_failed_count_24h": 4,
            "has_history": 1,
        },
    ),
    "abnormal_frequency": SimulatorScenarioInfo(
        scenario_id="abnormal_frequency",
        label="Abnormal Authentication Frequency",
        category="Elevated Pattern",
        description="High 24-hour login volume (25 successes, 7 failures).",
        features={
            "failed_attempts_last_5_minutes": 3,
            "failed_attempts_last_15_minutes": 5,
            "failed_attempts_last_60_minutes": 7,
            "login_hour_utc": 1,
            "day_of_week_utc": 5,
            "is_new_device": 1,
            "is_new_ip": 1,
            "seconds_since_last_success": 120,
            "distinct_ips_last_24h": 6,
            "distinct_devices_last_24h": 4,
            "recent_success_count_24h": 25,
            "recent_failed_count_24h": 7,
            "has_history": 1,
        },
    ),
    "geo_inconsistency": SimulatorScenarioInfo(
        scenario_id="geo_inconsistency",
        label="Hypothetical Geographical Inconsistency",
        category="Advisory Geo Signal",
        description="New IP & device paired with hypothetical London -> Tokyo jump within 1 hour (separate advisory calculation).",
        features={
            "failed_attempts_last_5_minutes": 1,
            "failed_attempts_last_15_minutes": 1,
            "failed_attempts_last_60_minutes": 1,
            "login_hour_utc": 4,
            "day_of_week_utc": 2,
            "is_new_device": 1,
            "is_new_ip": 1,
            "seconds_since_last_success": 3600,
            "distinct_ips_last_24h": 2,
            "distinct_devices_last_24h": 2,
            "recent_success_count_24h": 2,
            "recent_failed_count_24h": 1,
            "has_history": 1,
        },
        geo_note="Hypothetical example: London (51.51, -0.13) -> Tokyo (35.68, 139.65) in 1.0 hour.",
    ),
    "cold_start": SimulatorScenarioInfo(
        scenario_id="cold_start",
        label="Cold-Start Account",
        category="Low History",
        description="Brand-new account with has_history=0; model scores conservatively.",
        features={
            "failed_attempts_last_5_minutes": 0,
            "failed_attempts_last_15_minutes": 0,
            "failed_attempts_last_60_minutes": 0,
            "login_hour_utc": 13,
            "day_of_week_utc": 0,
            "is_new_device": 1,
            "is_new_ip": 1,
            "seconds_since_last_success": -1,
            "distinct_ips_last_24h": 1,
            "distinct_devices_last_24h": 1,
            "recent_success_count_24h": 0,
            "recent_failed_count_24h": 0,
            "has_history": 0,
        },
    ),
    "legitimate_unusual": SimulatorScenarioInfo(
        scenario_id="legitimate_unusual",
        label="Legitimate Unusual Behaviour",
        category="False-Positive Stress Test",
        description="Traveling employee on a new laptop at an odd hour with zero failed passwords.",
        features={
            "failed_attempts_last_5_minutes": 0,
            "failed_attempts_last_15_minutes": 0,
            "failed_attempts_last_60_minutes": 0,
            "login_hour_utc": 23,
            "day_of_week_utc": 6,
            "is_new_device": 1,
            "is_new_ip": 1,
            "seconds_since_last_success": 172800,
            "distinct_ips_last_24h": 2,
            "distinct_devices_last_24h": 2,
            "recent_success_count_24h": 1,
            "recent_failed_count_24h": 0,
            "has_history": 1,
        },
    ),
}


def list_scenarios() -> list[SimulatorScenarioInfo]:
    return list(SCENARIOS.values())


def _sanitize_feature_overrides(
    base: dict[str, float | int],
    overrides: dict[str, float | int] | None,
) -> dict[str, float | int]:
    merged = dict(base)
    if not overrides:
        return merged
    allowed = set(FEATURE_NAMES) | {"has_history"}
    for key, val in overrides.items():
        if key not in allowed:
            continue
        if isinstance(val, (int, float)) and -1 <= val <= 10_000_000:
            merged[key] = val
    return merged


def run_isolated_simulation(
    db: Session,
    *,
    admin_user_id: uuid.UUID,
    scenario_id: str,
    custom_overrides: dict[str, float | int] | None,
    predictor: AnomalyPredictor | None,
    settings: Settings,
) -> SimulatorRunResponse:
    """Execute synthetic feature vector through the existing ML pipeline WITHOUT touching real telemetry."""
    scenario = SCENARIOS.get(scenario_id)
    if scenario is None:
        raise ValueError("Unknown simulation scenario.")

    features = _sanitize_feature_overrides(scenario.features, custom_overrides)
    active_predictor = predictor or AnomalyPredictor()
    output = active_predictor.assess(features)

    policy_engine = SecurityPolicyEngine(mode=settings.security_policy_mode)
    decision = policy_engine.evaluate_login_risk(
        risk_level=output.risk_level,
        failed_attempts_5m=int(features.get("failed_attempts_last_5_minutes", 0)),
        is_new_device=bool(features.get("is_new_device", 0)),
        is_new_ip=bool(features.get("is_new_ip", 0)),
        has_mfa_enrolled=True,
    )

    geo_advisory: str | None = None
    if scenario_id == "geo_inconsistency":
        dist = haversine_km(51.51, -0.13, 35.68, 139.65)
        geo_advisory = (
            f"SIMULATION ONLY — London to Tokyo (~{dist:.0f} km in 1.00h = ~{dist:.0f} km/h). "
            "Separate advisory signal; never mixed with real ML features or blocking."
        )

    now = utc_now()
    explanations = [item.model_dump() for item in output.explanations]
    limitations = [
        "SIMULATION ONLY: Synthetic feature vector; no real user, login event, or alert was created.",
        "The Phase 4 hybrid model carries an 18.89% false-positive rate on legitimate unusual synthetic behavior.",
        "ML scores are advisory signals and never automatically block accounts.",
    ]

    record = SimulationRun(
        id=uuid.uuid4(),
        admin_user_id=admin_user_id,
        scenario_id=scenario.scenario_id,
        scenario_label=scenario.label,
        synthetic_features=features,
        result_payload={
            "badge": "SIMULATION",
            "risk_level": output.risk_level,
            "hybrid_risk_score": output.final_risk_score,
            "ml_anomaly_index": output.normalized_ml_score,
            "rule_based_score": output.rule_based_score,
            "detection_source": output.detection_source,
            "policy_recommendation": decision.reason,
        },
        created_at=now,
    )
    db.add(record)
    db.commit()

    return SimulatorRunResponse(
        badge="SIMULATION",
        run_id=record.id,
        scenario_id=scenario.scenario_id,
        scenario_label=scenario.label,
        synthetic_features=features,
        ml_anomaly_index=output.normalized_ml_score,
        rule_based_score=output.rule_based_score,
        hybrid_risk_score=output.final_risk_score,
        risk_level=output.risk_level,
        detection_source=output.detection_source,
        reason_codes=output.reason_codes,
        explanations=explanations,
        policy_recommendation=decision.reason,
        policy_mode=decision.mode,
        limitations=limitations,
        geo_advisory=geo_advisory,
        created_at=now,
    )
