"""Anomaly assessment persistence, querying, summaries, and model status service."""

from __future__ import annotations

import logging
import math
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.database.base import utc_now
from app.ml.config import DEFAULT_ML_CONFIG, FEATURE_SCHEMA_VERSION
from app.ml.predictor import AnomalyPredictor
from app.models.activity import LoginEvent
from app.models.anomaly import AnomalyAssessment, ModelRegistryEntry
from app.models.user import User
from app.schemas.anomaly import (
    AnomalyAssessmentAdmin,
    AnomalyAssessmentPublic,
    AnomalySummaryResponse,
    MlMetricsResponse,
    MlStatusResponse,
    RiskDistributionItem,
    RiskTrendPoint,
)
from app.services.feature_extraction import extract_login_features
from app.services.ip_service import mask_ip_address

logger = logging.getLogger("zoro_sentinel.anomaly")


def _normalize_dt(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def sync_model_registry_entry(
    session_factory: sessionmaker[Session],
    predictor: AnomalyPredictor,
) -> None:
    """Persist metadata of the currently loaded trusted local model artifact."""
    metadata = predictor.metadata
    if metadata is None:
        return

    db = session_factory()
    try:
        existing = (
            db.query(ModelRegistryEntry)
            .filter(ModelRegistryEntry.model_version == metadata.model_version)
            .first()
        )
        trained_dt = datetime.fromisoformat(metadata.trained_at)
        if trained_dt.tzinfo is None:
            trained_dt = trained_dt.replace(tzinfo=timezone.utc)

        if existing is None:
            db.query(ModelRegistryEntry).update({ModelRegistryEntry.is_active: False})
            entry = ModelRegistryEntry(
                id=uuid.uuid4(),
                model_version=metadata.model_version,
                algorithm=metadata.algorithm,
                feature_schema_version=metadata.feature_schema_version,
                dataset_provenance=metadata.dataset_provenance,
                training_samples=metadata.training_samples,
                configuration=metadata.configuration,
                metrics=metadata.evaluation_summary,
                artifact_sha256=metadata.artifact_sha256,
                is_active=True,
                trained_at=trained_dt,
            )
            db.add(entry)
            db.commit()
        else:
            existing.metrics = metadata.evaluation_summary
            existing.is_active = True
            db.commit()
    except Exception as exc:
        db.rollback()
        logger.warning("Could not sync model registry entry: %s", exc.__class__.__name__)
    finally:
        db.close()


def assess_and_persist_login_event(
    session_factory: sessionmaker[Session],
    *,
    login_event_id: uuid.UUID,
    user_id: uuid.UUID | None,
    features_dict: dict[str, Any],
    predictor: AnomalyPredictor | None,
    created_at: datetime | None = None,
    timeout_seconds: float = 5.0,
) -> AnomalyAssessment | None:
    """Score a login event and persist one AnomalyAssessment without breaking auth."""
    db = session_factory()
    try:
        existing = (
            db.query(AnomalyAssessment)
            .filter(AnomalyAssessment.login_event_id == login_event_id)
            .first()
        )
        if existing is not None:
            return existing

        active_predictor = predictor or AnomalyPredictor()
        now = _normalize_dt(created_at) or utc_now()

        try:
            output = active_predictor.assess_bounded(features_dict, timeout=timeout_seconds)
            row = AnomalyAssessment(
                id=uuid.uuid4(),
                login_event_id=login_event_id,
                user_id=user_id,
                model_version=output.model_version,
                feature_schema_version=output.feature_schema_version,
                raw_anomaly_score=output.raw_anomaly_score,
                normalized_ml_score=output.normalized_ml_score,
                rule_based_score=output.rule_based_score,
                final_risk_score=output.final_risk_score,
                risk_level=output.risk_level,
                is_anomaly=output.is_anomaly,
                detection_source=output.detection_source,
                reason_codes=output.reason_codes,
                explanations=[item.model_dump() for item in output.explanations],
                feature_snapshot=output.feature_snapshot,
                assessment_status="completed",
                processing_time_ms=output.processing_time_ms,
                created_at=now,
            )
        except TimeoutError:
            logger.warning(
                "Anomaly ML inference timed out for event %s after %.2fs; using deterministic rules fallback.",
                login_event_id,
                timeout_seconds,
                extra={
                    "extra_fields": {
                        "event": "ml_prediction_timeout",
                        "login_event_id": str(login_event_id),
                        "timeout_seconds": timeout_seconds,
                    }
                },
            )
            fallback = active_predictor.assess_rules_fallback(
                features_dict, reason="ml_prediction_timeout_fallback"
            )
            explanations = [item.model_dump() for item in fallback.explanations]
            explanations.append(
                {
                    "reason_code": "ml_prediction_timeout_fallback",
                    "explanation": (
                        f"ML inference exceeded {timeout_seconds:.1f}s under load; "
                        "deterministic rule-based fallback scoring was applied."
                    ),
                    "evidence": {"timeout_seconds": timeout_seconds},
                    "severity": "info",
                    "limitation": "ML score unavailable for this event; authentication was unaffected.",
                }
            )
            row = AnomalyAssessment(
                id=uuid.uuid4(),
                login_event_id=login_event_id,
                user_id=user_id,
                model_version=fallback.model_version,
                feature_schema_version=fallback.feature_schema_version,
                raw_anomaly_score=None,
                normalized_ml_score=None,
                rule_based_score=fallback.rule_based_score,
                final_risk_score=fallback.final_risk_score,
                risk_level=fallback.risk_level,
                is_anomaly=fallback.is_anomaly,
                detection_source="rules_fallback",
                reason_codes=fallback.reason_codes,
                explanations=explanations,
                feature_snapshot=fallback.feature_snapshot,
                assessment_status="fallback_timeout",
                processing_time_ms=fallback.processing_time_ms,
                created_at=now,
            )
        except Exception as exc:
            logger.error(
                "Anomaly prediction failed for event %s: %s",
                login_event_id,
                exc.__class__.__name__,
            )
            # Record failed assessment transparently instead of silently dropping.
            row = AnomalyAssessment(
                id=uuid.uuid4(),
                login_event_id=login_event_id,
                user_id=user_id,
                model_version="unavailable",
                feature_schema_version=FEATURE_SCHEMA_VERSION,
                raw_anomaly_score=None,
                normalized_ml_score=None,
                rule_based_score=0.0,
                final_risk_score=0.0,
                risk_level="LOW",
                is_anomaly=False,
                detection_source="rules_fallback",
                reason_codes=["assessment_execution_failed"],
                explanations=[
                    {
                        "reason_code": "assessment_execution_failed",
                        "explanation": "Risk assessment encountered an internal error; retry via batch scoring CLI.",
                        "evidence": {"error_type": exc.__class__.__name__},
                        "severity": "info",
                        "limitation": "Authentication decision was unaffected.",
                    }
                ],
                feature_snapshot=dict(features_dict),
                assessment_status="failed",
                processing_time_ms=0.0,
                created_at=now,
            )

        db.add(row)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            return (
                db.query(AnomalyAssessment)
                .filter(AnomalyAssessment.login_event_id == login_event_id)
                .first()
            )
        db.refresh(row)
        return row
    except Exception as exc:
        db.rollback()
        logger.error("Failed persisting anomaly assessment: %s", exc.__class__.__name__)
        return None
    finally:
        db.close()


def score_unscored_historical_events(
    session_factory: sessionmaker[Session],
    predictor: AnomalyPredictor,
    *,
    batch_size: int = 100,
) -> int:
    """Backfill anomaly assessments for login events that lack one (bounded batch)."""
    db = session_factory()
    try:
        subq = db.query(AnomalyAssessment.login_event_id)
        events = (
            db.query(LoginEvent)
            .filter(
                LoginEvent.event_type == "login",
                ~LoginEvent.id.in_(subq),
            )
            .order_by(LoginEvent.created_at.asc())
            .limit(batch_size)
            .all()
        )
    finally:
        db.close()

    scored = 0
    for ev in events:
        db_feat = session_factory()
        try:
            feats = extract_login_features(
                db_feat,
                user_id=ev.user_id,
                ip_address=ev.ip_address,
                device_identifier_hash=ev.device_identifier_hash,
                reference_time=ev.created_at,
                is_new_device=ev.is_new_device,
                is_new_ip=ev.is_new_ip,
            )
            feat_dict = feats.model_dump()
        finally:
            db_feat.close()

        res = assess_and_persist_login_event(
            session_factory,
            login_event_id=ev.id,
            user_id=ev.user_id,
            features_dict=feat_dict,
            predictor=predictor,
            created_at=ev.created_at,
        )
        if res is not None:
            scored += 1
    return scored


def _to_public_assessment(
    row: AnomalyAssessment,
    event: LoginEvent | None,
) -> AnomalyAssessmentPublic:
    return AnomalyAssessmentPublic(
        id=row.id,
        login_event_id=row.login_event_id,
        model_version=row.model_version,
        feature_schema_version=row.feature_schema_version,
        normalized_ml_score=row.normalized_ml_score,
        rule_based_score=row.rule_based_score,
        final_risk_score=row.final_risk_score,
        risk_level=row.risk_level,
        is_anomaly=row.is_anomaly,
        detection_source=row.detection_source,
        reason_codes=row.reason_codes or [],
        explanations=row.explanations or [],
        assessment_status=row.assessment_status,
        processing_time_ms=row.processing_time_ms,
        created_at=row.created_at,
        login_status=event.login_status if event else None,
        browser=event.browser if event else None,
        operating_system=event.operating_system if event else None,
        device_type=event.device_type if event else None,
        ip_address=mask_ip_address(event.ip_address) if event else None,
        country=(event.country or "Unknown") if event else None,
        city=(event.city or "Unknown") if event else None,
    )


def _to_admin_assessment(
    row: AnomalyAssessment,
    event: LoginEvent | None,
    user: User | None,
) -> AnomalyAssessmentAdmin:
    pub = _to_public_assessment(row, event)
    return AnomalyAssessmentAdmin(
        **pub.model_dump(exclude={"ip_address"}),
        ip_address=event.ip_address if event else None,
        user_id=row.user_id,
        user_email=user.email if user else None,
        raw_anomaly_score=row.raw_anomaly_score,
        feature_snapshot=row.feature_snapshot or {},
    )


def query_assessments(
    db: Session,
    *,
    user_id: uuid.UUID | None = None,
    admin_view: bool = False,
    page: int = 1,
    page_size: int = 20,
    risk_level: str | None = None,
    detection_source: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    search: str | None = None,
    sort_by: str = "created_at",
    sort_order: str = "desc",
) -> tuple[list[AnomalyAssessmentPublic] | list[AnomalyAssessmentAdmin], int, int]:
    query = db.query(AnomalyAssessment).outerjoin(
        LoginEvent, AnomalyAssessment.login_event_id == LoginEvent.id
    )
    if admin_view:
        query = query.outerjoin(User, AnomalyAssessment.user_id == User.id)
    if user_id is not None:
        query = query.filter(AnomalyAssessment.user_id == user_id)

    if risk_level:
        query = query.filter(AnomalyAssessment.risk_level == risk_level.upper())
    if detection_source:
        query = query.filter(AnomalyAssessment.detection_source == detection_source)

    norm_start = _normalize_dt(start_date)
    norm_end = _normalize_dt(end_date)
    if norm_start:
        query = query.filter(AnomalyAssessment.created_at >= norm_start)
    if norm_end:
        query = query.filter(AnomalyAssessment.created_at <= norm_end)

    if search and search.strip():
        pat = f"%{search.strip().lower()[:100]}%"
        if admin_view:
            query = query.filter(
                or_(
                    func.lower(func.coalesce(User.email, "")).like(pat),
                    func.lower(func.coalesce(LoginEvent.ip_address, "")).like(pat),
                    func.lower(func.coalesce(LoginEvent.browser, "")).like(pat),
                    func.lower(AnomalyAssessment.model_version).like(pat),
                )
            )
        else:
            query = query.filter(
                or_(
                    func.lower(func.coalesce(LoginEvent.browser, "")).like(pat),
                    func.lower(func.coalesce(LoginEvent.operating_system, "")).like(pat),
                    func.lower(func.coalesce(LoginEvent.country, "")).like(pat),
                )
            )

    total = int(query.count())
    sort_col = (
        AnomalyAssessment.final_risk_score
        if sort_by == "final_risk_score"
        else AnomalyAssessment.created_at
    )
    order_clause = sort_col.asc() if sort_order == "asc" else sort_col.desc()
    offset = (page - 1) * page_size
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1

    if admin_view:
        rows = (
            query.add_entity(LoginEvent)
            .add_entity(User)
            .order_by(order_clause)
            .offset(offset)
            .limit(page_size)
            .all()
        )
        return [_to_admin_assessment(a, e, u) for a, e, u in rows], total, total_pages

    rows_pub = (
        query.add_entity(LoginEvent)
        .order_by(order_clause)
        .offset(offset)
        .limit(page_size)
        .all()
    )
    return [_to_public_assessment(a, e) for a, e in rows_pub], total, total_pages


def get_assessment_by_id(
    db: Session,
    *,
    assessment_id: uuid.UUID,
    user_id: uuid.UUID | None = None,
    admin_view: bool = False,
) -> AnomalyAssessmentPublic | AnomalyAssessmentAdmin | None:
    query = (
        db.query(AnomalyAssessment, LoginEvent)
        .outerjoin(LoginEvent, AnomalyAssessment.login_event_id == LoginEvent.id)
        .filter(AnomalyAssessment.id == assessment_id)
    )
    if user_id is not None:
        query = query.filter(AnomalyAssessment.user_id == user_id)

    if admin_view:
        row = (
            query.outerjoin(User, AnomalyAssessment.user_id == User.id)
            .add_entity(User)
            .first()
        )
        if row is None:
            return None
        return _to_admin_assessment(row[0], row[1], row[2])

    row_pub = query.first()
    if row_pub is None:
        return None
    return _to_public_assessment(row_pub[0], row_pub[1])


def build_anomaly_summary(
    db: Session,
    *,
    user_id: uuid.UUID | None = None,
    days: int = 30,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
) -> AnomalySummaryResponse:
    norm_start = _normalize_dt(start_date) or (utc_now() - timedelta(days=days))
    norm_end = _normalize_dt(end_date)
    query = db.query(AnomalyAssessment).filter(AnomalyAssessment.created_at >= norm_start)
    if norm_end is not None:
        query = query.filter(AnomalyAssessment.created_at <= norm_end)
    if user_id is not None:
        query = query.filter(AnomalyAssessment.user_id == user_id)

    rows = query.order_by(AnomalyAssessment.created_at.desc()).limit(5000).all()

    low_cnt = sum(1 for r in rows if r.risk_level == "LOW")
    med_cnt = sum(1 for r in rows if r.risk_level == "MEDIUM")
    high_cnt = sum(1 for r in rows if r.risk_level == "HIGH")
    anom_cnt = sum(1 for r in rows if r.is_anomaly)
    avg_score = round(sum(r.final_risk_score for r in rows) / len(rows), 2) if rows else 0.0

    latest_pub: AnomalyAssessmentPublic | None = None
    if rows:
        ev = db.query(LoginEvent).filter(LoginEvent.id == rows[0].login_event_id).first()
        latest_pub = _to_public_assessment(rows[0], ev)

    src_counts = Counter(r.detection_source for r in rows)
    daily: dict[str, list[float]] = defaultdict(list)
    daily_high: Counter[str] = Counter()
    for r in rows:
        dk = r.created_at.astimezone(timezone.utc).strftime("%Y-%m-%d")
        daily[dk].append(r.final_risk_score)
        if r.risk_level == "HIGH":
            daily_high[dk] += 1

    trend = [
        RiskTrendPoint(
            date=dk,
            avg_risk_score=round(sum(scores) / len(scores), 2),
            high_risk_count=daily_high[dk],
            total_count=len(scores),
        )
        for dk, scores in sorted(daily.items())
    ]

    return AnomalySummaryResponse(
        total_assessed=len(rows),
        low_risk_count=low_cnt,
        medium_risk_count=med_cnt,
        high_risk_count=high_cnt,
        anomaly_count=anom_cnt,
        average_risk_score=avg_score,
        latest_assessment=latest_pub,
        risk_distribution=[
            RiskDistributionItem(name="LOW", count=low_cnt),
            RiskDistributionItem(name="MEDIUM", count=med_cnt),
            RiskDistributionItem(name="HIGH", count=high_cnt),
        ],
        detection_source_distribution=[
            RiskDistributionItem(name="ml_hybrid", count=src_counts.get("ml_hybrid", 0)),
            RiskDistributionItem(name="rules_fallback", count=src_counts.get("rules_fallback", 0)),
        ],
        risk_trend=trend,
    )


def build_ml_status(db: Session, predictor: AnomalyPredictor | None) -> MlStatusResponse:
    src_rows = (
        db.query(AnomalyAssessment.detection_source, func.count(AnomalyAssessment.id))
        .group_by(AnomalyAssessment.detection_source)
        .all()
    )
    dist = [
        RiskDistributionItem(name=str(name), count=int(cnt))
        for name, cnt in src_rows
    ]

    if predictor is None or not predictor.is_available or predictor.metadata is None:
        return MlStatusResponse(
            available=False,
            detection_mode="rules_fallback",
            feature_schema_version=FEATURE_SCHEMA_VERSION,
            load_error=predictor.load_error if predictor else "predictor_not_initialized",
            detection_source_distribution=dist,
        )

    meta = predictor.metadata
    return MlStatusResponse(
        available=True,
        detection_mode="ml_hybrid",
        model_version=meta.model_version,
        algorithm=meta.algorithm,
        feature_schema_version=meta.feature_schema_version,
        trained_at=meta.trained_at,
        dataset_provenance=meta.dataset_provenance,
        training_samples=meta.training_samples,
        validation_samples=meta.validation_samples,
        test_samples=meta.test_samples,
        configuration={
            **meta.configuration,
            "ml_weight": DEFAULT_ML_CONFIG.ml_weight,
            "rule_weight": DEFAULT_ML_CONFIG.rule_weight,
        },
        score_calibration=meta.score_calibration,
        detection_source_distribution=dist,
    )


def build_ml_metrics(predictor: AnomalyPredictor | None) -> MlMetricsResponse:
    if predictor is None or not predictor.is_available or predictor.metadata is None:
        return MlMetricsResponse(available=False)
    meta = predictor.metadata
    return MlMetricsResponse(
        available=True,
        model_version=meta.model_version,
        dataset_provenance=meta.dataset_provenance,
        evaluation=meta.evaluation_summary,
    )
