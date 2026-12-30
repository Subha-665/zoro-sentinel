"""Pydantic v2 schemas for Phase 7: AI Analyst, Threat Map, Reports, Simulator & Analytics."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


# --- Generative AI Threat Analyst ---
class StructuredThreatExplanation(BaseModel):
    """Strict schema validated on both Gemini output and deterministic local fallback."""

    model_config = ConfigDict(extra="ignore")

    incident_summary: str = Field(max_length=1200)
    observed_signals: list[str] = Field(default_factory=list, max_length=12)
    benign_explanations: list[str] = Field(default_factory=list, max_length=10)
    security_concerns: list[str] = Field(default_factory=list, max_length=10)
    limitations: list[str] = Field(default_factory=list, max_length=10)
    recommended_actions: list[str] = Field(default_factory=list, max_length=10)
    investigation_steps: list[str] = Field(default_factory=list, max_length=10)


class AiStatusResponse(BaseModel):
    enabled: bool
    external_ai_configured: bool
    active_mode: Literal["gemini", "local_fallback"]
    model_name: str | None = None
    timeout_seconds: float
    privacy_disclosure: str
    cost_notice: str


class AiExplainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    use_external_ai: bool = False
    consent_acknowledged: bool = False


class AiExplainResponse(BaseModel):
    analysis_id: uuid.UUID
    target_type: Literal["assessment", "alert"]
    target_id: uuid.UUID
    provider: Literal["gemini", "local_fallback"]
    model_name: str
    external_data_sent: bool
    sanitized_fields_sent: list[str]
    explanation: StructuredThreatExplanation
    created_at: datetime


class EvidenceReference(BaseModel):
    kind: Literal["login_event", "assessment", "alert", "device"]
    id: str
    label: str
    link: str


class AiChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str = Field(min_length=2, max_length=1000)
    use_external_ai: bool = False
    consent_acknowledged: bool = False


class AiChatMessagePublic(BaseModel):
    id: uuid.UUID
    role: Literal["user", "assistant"]
    content: str
    provider: str
    evidence_refs: list[EvidenceReference] = Field(default_factory=list)
    created_at: datetime


class AiChatResponse(BaseModel):
    user_message: AiChatMessagePublic
    assistant_message: AiChatMessagePublic
    verified_facts: dict[str, Any]
    external_data_sent: bool


class AiHistoryResponse(BaseModel):
    messages: list[AiChatMessagePublic]
    total: int


# --- Threat Map & Impossible-Travel Advisory ---
class GeoActivityPoint(BaseModel):
    event_id: str
    login_status: str
    risk_level: str | None = None
    risk_score: float | None = None
    country: str
    city: str
    latitude: float
    longitude: float
    masked_ip: str
    browser: str
    operating_system: str
    device_type: str
    created_at: datetime
    approximate: bool = True


class GeoCountrySummary(BaseModel):
    country: str
    total: int
    successful: int
    failed: int
    high_risk: int


class ImpossibleTravelAdvisory(BaseModel):
    advisory_only: bool = True
    from_event_id: str
    to_event_id: str
    from_location: str
    to_location: str
    distance_km: float
    time_diff_hours: float
    estimated_speed_kmh: float
    message: str
    disclaimer: str = (
        "Advisory only: approximate IP geolocation, VPNs, proxies, and mobile networks "
        "frequently cause apparent rapid movement. This is not proof of compromise."
    )


class GeoActivityResponse(BaseModel):
    scope: Literal["personal", "platform"]
    geoip_configured: bool
    total_events_inspected: int
    located_events_count: int
    unlocated_events_count: int
    points: list[GeoActivityPoint]
    country_summary: list[GeoCountrySummary]
    impossible_travel_advisories: list[ImpossibleTravelAdvisory]
    disclaimer: str = (
        "Locations are derived solely from optional offline GeoIP lookups and are approximate. "
        "Localhost/private IPs and missing GeoIP records are never fabricated."
    )


# --- PDF Security Reports ---
ReportType = Literal[
    "personal_security",
    "login_activity",
    "anomaly_detection",
    "security_alerts",
    "admin_overview",
    "ml_evaluation",
]


class ReportTypeInfo(BaseModel):
    report_type: ReportType
    title: str
    description: str
    admin_only: bool


class ReportTypesResponse(BaseModel):
    reports: list[ReportTypeInfo]


class ReportGenerateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    report_type: ReportType
    start_date: datetime | None = None
    end_date: datetime | None = None
    preview_only: bool = False


class ReportPreviewResponse(BaseModel):
    report_type: ReportType
    title: str
    start_date: datetime
    end_date: datetime
    metrics: dict[str, Any]
    row_count: int
    truncated: bool


# --- Isolated Security Simulation Laboratory ---
class SimulatorScenarioInfo(BaseModel):
    scenario_id: str
    label: str
    category: str
    description: str
    features: dict[str, float | int]
    geo_note: str | None = None
    badge: Literal["SIMULATION"] = "SIMULATION"


class SimulatorRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scenario_id: str = Field(min_length=2, max_length=64)
    custom_overrides: dict[str, float | int] | None = None


class SimulatorRunResponse(BaseModel):
    badge: Literal["SIMULATION"] = "SIMULATION"
    run_id: uuid.UUID
    scenario_id: str
    scenario_label: str
    synthetic_features: dict[str, float | int]
    ml_anomaly_index: float | None
    rule_based_score: float
    hybrid_risk_score: float
    risk_level: str
    detection_source: str
    reason_codes: list[str]
    explanations: list[dict[str, Any]]
    policy_recommendation: str
    policy_mode: str
    limitations: list[str]
    geo_advisory: str | None = None
    created_at: datetime


# --- Advanced Admin Analytics ---
class NamedCount(BaseModel):
    name: str
    count: int


class DateTrendPoint(BaseModel):
    date: str
    success: int = 0
    failed: int = 0
    low: int = 0
    medium: int = 0
    high: int = 0


class AdvancedAnalyticsResponse(BaseModel):
    start_date: datetime
    end_date: datetime
    total_login_attempts: int
    successful_logins: int
    failed_logins: int
    auth_success_rate_pct: float | None
    new_device_events: int
    new_device_rate_pct: float | None
    ml_available: bool
    model_version: str | None
    total_users: int
    mfa_enabled_users: int
    mfa_enrollment_rate_pct: float | None
    detection_source_distribution: list[NamedCount]
    alert_severity_distribution: list[NamedCount]
    incident_resolution_stats: list[NamedCount]
    hour_distribution: list[NamedCount]
    day_of_week_distribution: list[NamedCount]
    daily_trends: list[DateTrendPoint]
    disclaimer: str = (
        "Operational aggregates only. Production detection accuracy is intentionally omitted "
        "because verified real-world ground-truth labels are unavailable."
    )
