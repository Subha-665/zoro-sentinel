"""Comprehensive automated tests for Phase 4 AI/ML Anomaly Detection."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from app.database.base import utc_now
from app.ml.config import DEFAULT_ML_CONFIG, FEATURE_NAMES, MLConfig
from app.ml.dataset import generate_synthetic_dataset, save_dataset_bundle
from app.ml.explanations import build_explanations
from app.ml.model_registry import METADATA_FILENAME, load_trusted_artifact
from app.ml.predictor import AnomalyPredictor
from app.ml.preprocessing import FeaturePreprocessor
from app.ml.risk_engine import classify_risk_level, compute_hybrid_assessment
from app.ml.schemas import ModelPrediction
from app.ml.trainer import normalize_raw_score, train_isolation_forest
from app.models.activity import LoginEvent
from app.models.anomaly import AnomalyAssessment
from app.models.user import User
from app.security.cookies import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from app.security.passwords import hash_password
from app.services.activity_service import purge_expired_telemetry, record_login_event
from app.services.anomaly_service import assess_and_persist_login_event

STRONG_PASSWORD = "Titanium!Anomaly#2026-Test"


def _normal_features() -> dict:
    return {
        "failed_attempts_last_5_minutes": 0,
        "failed_attempts_last_15_minutes": 0,
        "failed_attempts_last_60_minutes": 0,
        "login_hour_utc": 11,
        "day_of_week_utc": 2,
        "is_new_device": 0,
        "is_new_ip": 0,
        "seconds_since_last_success": 43200.0,
        "distinct_ips_last_24h": 1,
        "distinct_devices_last_24h": 1,
        "recent_success_count_24h": 2,
        "recent_failed_count_24h": 0,
        "has_history": True,
    }


def _suspicious_features() -> dict:
    return {
        "failed_attempts_last_5_minutes": 8,
        "failed_attempts_last_15_minutes": 14,
        "failed_attempts_last_60_minutes": 20,
        "login_hour_utc": 3,
        "day_of_week_utc": 6,
        "is_new_device": 1,
        "is_new_ip": 1,
        "seconds_since_last_success": 250000.0,
        "distinct_ips_last_24h": 7,
        "distinct_devices_last_24h": 5,
        "recent_success_count_24h": 1,
        "recent_failed_count_24h": 24,
        "has_history": True,
    }


def test_reproducible_dataset_generation_and_no_split_leakage() -> None:
    b1 = generate_synthetic_dataset(total_samples=800, seed=123)
    b2 = generate_synthetic_dataset(total_samples=800, seed=123)
    pd.testing.assert_frame_equal(b1.train, b2.train)
    pd.testing.assert_frame_equal(b1.test, b2.test)
    assert set(FEATURE_NAMES).issubset(b1.train.columns)
    assert int(b1.train["is_anomaly"].sum()) == 0  # unsupervised normal-only train split
    assert int(b1.test["is_anomaly"].sum()) > 0
    assert "legitimate_unusual" in set(b1.test["scenario"])
    assert "cold_start" in set(b1.test["scenario"])


def test_preprocessing_missing_values_and_schema_validation() -> None:
    bundle = generate_synthetic_dataset(total_samples=600, seed=7)
    prep = FeaturePreprocessor()
    transformed = prep.fit_transform(bundle.train.loc[:, list(FEATURE_NAMES)])
    assert transformed.shape == (len(bundle.train), 15)
    assert np.isfinite(transformed).all()

    # Missing / None / inf values handled safely.
    bad_df = pd.DataFrame(
        [
            {
                **{k: np.nan for k in FEATURE_NAMES},
                "seconds_since_last_success": -1.0,
            }
        ]
    )
    out = prep.transform(bad_df)
    assert np.isfinite(out).all()

    with pytest.raises(ValueError):
        prep.transform(pd.DataFrame({"only_one": [1.0]}))


def test_lightweight_training_save_load_and_tamper_rejection(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    art_dir = tmp_path / "artifacts"
    bundle = generate_synthetic_dataset(total_samples=600, seed=42)
    save_dataset_bundle(bundle, data_dir)

    cfg = MLConfig(n_estimators=25, contamination=0.05, random_state=42)
    _pipe, meta = train_isolation_forest(
        config=cfg,
        data_dir=data_dir,
        artifacts_dir=art_dir,
    )
    assert meta.model_version.startswith("isoforest-")

    loaded_pipe, loaded_meta, err = load_trusted_artifact(art_dir)
    assert loaded_pipe is not None and loaded_meta is not None and err is None

    # Schema mismatch rejected cleanly.
    _, _, mismatch_err = load_trusted_artifact(art_dir, expected_schema_version="v99.0")
    assert mismatch_err == "schema_version_mismatch"

    # Untrusted origin rejected cleanly.
    meta_file = art_dir / METADATA_FILENAME
    raw_meta = json.loads(meta_file.read_text(encoding="utf-8"))
    raw_meta["trusted_origin"] = "untrusted_upload"
    meta_file.write_text(json.dumps(raw_meta), encoding="utf-8")
    _, _, origin_err = load_trusted_artifact(art_dir)
    assert origin_err == "untrusted_origin"

    # Missing directory handled cleanly.
    _, _, miss_err = load_trusted_artifact(tmp_path / "does-not-exist")
    assert miss_err == "artifact_missing"

    # Prediction differentiates normal vs suspicious login.
    raw_meta["trusted_origin"] = "zoro_sentinel_local_cli"
    meta_file.write_text(json.dumps(raw_meta), encoding="utf-8")
    predictor = AnomalyPredictor(artifacts_dir=art_dir, config=cfg)
    try:
        assert predictor.is_available is True
        norm_out = predictor.assess(_normal_features())
        susp_out = predictor.assess(_suspicious_features())
        assert norm_out.detection_source == "ml_hybrid"
        assert susp_out.final_risk_score > norm_out.final_risk_score
        assert susp_out.risk_level in ("MEDIUM", "HIGH")
        assert 0.0 <= norm_out.final_risk_score <= 100.0
        assert 0.0 <= susp_out.final_risk_score <= 100.0
    finally:
        predictor.shutdown()


def test_score_normalization_risk_boundaries_and_fallback() -> None:
    assert normalize_raw_score(0.2, score_low=-0.1, score_high=0.2) == 0.0
    assert normalize_raw_score(-0.1, score_low=-0.1, score_high=0.2) == 100.0
    assert normalize_raw_score(-0.02, score_low=-0.1, score_high=0.2, score_anchor=-0.02) == 50.0

    assert classify_risk_level(0.0) == "LOW"
    assert classify_risk_level(34.0) == "LOW"
    assert classify_risk_level(35.0) == "MEDIUM"
    assert classify_risk_level(69.0) == "MEDIUM"
    assert classify_risk_level(70.0) == "HIGH"
    assert classify_risk_level(100.0) == "HIGH"

    # Rules fallback when model unavailable.
    fallback = compute_hybrid_assessment(_suspicious_features(), None, config=DEFAULT_ML_CONFIG)
    assert fallback.detection_source == "rules_fallback"
    assert fallback.normalized_ml_score is None
    assert "ml_model_unavailable_fallback" in fallback.reason_codes

    # Cold-start dampening keeps new user without burst at LOW.
    cold = {
        **_normal_features(),
        "has_history": False,
        "is_new_device": 1,
        "is_new_ip": 1,
        "seconds_since_last_success": -1.0,
    }
    high_ml = ModelPrediction(
        raw_anomaly_score=-0.2,
        normalized_ml_score=95.0,
        is_ml_anomaly=True,
        model_version="test",
        feature_schema_version="v1.0",
        available=True,
    )
    cold_out = compute_hybrid_assessment(cold, high_ml)
    assert cold_out.final_risk_score <= DEFAULT_ML_CONFIG.low_max
    assert cold_out.risk_level == "LOW"
    assert "cold_start_limited_history" in cold_out.reason_codes

    # Explanations include non-SHAP limitation notice.
    expl = build_explanations(
        _suspicious_features(),
        detection_source="ml_hybrid",
        normalized_ml_score=90.0,
        ml_threshold=50.0,
    )
    assert any(e.reason_code == "rapid_failed_attempts_5m" for e in expl)
    assert all("not an exact Isolation Forest" in e.limitation for e in expl)


def test_assessment_persistence_dedupe_and_auth_resilience(app_instance, test_settings) -> None:
    event = record_login_event(
        app_instance.state.session_factory,
        settings=test_settings,
        event_type="login",
        login_status="failed",
        failure_reason="invalid_password",
        ip_address="127.0.0.1",
        raw_user_agent="Mozilla/5.0 Chrome/131.0",
        request_id=f"req-{uuid.uuid4()}",
        predictor=app_instance.state.anomaly_predictor,
    )
    assert event is not None

    db = app_instance.state.session_factory()
    try:
        rows = db.query(AnomalyAssessment).filter(AnomalyAssessment.login_event_id == event.id).all()
        assert len(rows) == 1
        assert rows[0].assessment_status == "completed"
    finally:
        db.close()

    # Duplicate scoring attempt returns existing record without creating a second row.
    again = assess_and_persist_login_event(
        app_instance.state.session_factory,
        login_event_id=event.id,
        user_id=None,
        features_dict=_normal_features(),
        predictor=app_instance.state.anomaly_predictor,
    )
    assert again is not None
    db = app_instance.state.session_factory()
    try:
        assert (
            db.query(AnomalyAssessment)
            .filter(AnomalyAssessment.login_event_id == event.id)
            .count()
            == 1
        )
    finally:
        db.close()

    # Prediction crash recorded as status="failed" without raising.
    ev2 = record_login_event(
        app_instance.state.session_factory,
        settings=test_settings,
        event_type="login",
        login_status="failed",
        failure_reason="invalid_password",
        ip_address="127.0.0.1",
        raw_user_agent="Mozilla/5.0 Chrome/131.0",
        request_id=f"req-{uuid.uuid4()}",
    )
    assert ev2 is not None
    with patch.object(
        AnomalyPredictor, "assess_bounded", side_effect=RuntimeError("boom")
    ):
        # Force re-check by deleting existing assessment first.
        db = app_instance.state.session_factory()
        try:
            db.query(AnomalyAssessment).filter(AnomalyAssessment.login_event_id == ev2.id).delete()
            db.commit()
        finally:
            db.close()
        failed_row = assess_and_persist_login_event(
            app_instance.state.session_factory,
            login_event_id=ev2.id,
            user_id=None,
            features_dict=_normal_features(),
            predictor=app_instance.state.anomaly_predictor,
        )
        assert failed_row is not None
        assert failed_row.assessment_status == "failed"


def test_anomaly_api_ownership_admin_rbac_and_logout_excluded(app_instance) -> None:
    db = app_instance.state.session_factory()
    try:
        now = utc_now()
        db.add(
            User(
                full_name="ML Admin",
                email="mladmin@example.com",
                password_hash=hash_password(STRONG_PASSWORD),
                role="admin",
                is_active=True,
                created_at=now,
                updated_at=now,
            )
        )
        db.commit()
    finally:
        db.close()

    with TestClient(app_instance) as alice, TestClient(app_instance) as bob, TestClient(app_instance) as admin:
        for c, em in ((alice, "alice4@example.com"), (bob, "bob4@example.com")):
            assert c.post(
                "/api/v1/auth/register",
                json={"full_name": "User", "email": em, "password": STRONG_PASSWORD, "confirm_password": STRONG_PASSWORD},
            ).status_code == 201
            assert c.post("/api/v1/auth/login", json={"email": em, "password": STRONG_PASSWORD}).status_code == 200

        # Logout must NOT create an anomaly assessment.
        bob_count_before = bob.get("/api/v1/anomalies/me").json()["total"]
        assert bob.post(
            "/api/v1/auth/logout",
            headers={CSRF_HEADER_NAME: bob.cookies.get(CSRF_COOKIE_NAME, ""), "Origin": "http://localhost:5173"},
        ).status_code == 200
        assert bob.post("/api/v1/auth/login", json={"email": "bob4@example.com", "password": STRONG_PASSWORD}).status_code == 200
        bob_list = bob.get("/api/v1/anomalies/me").json()
        assert bob_list["total"] == bob_count_before + 1
        bob_aid = bob_list["assessments"][0]["id"]

        # Alice cannot read Bob's assessment (404 IDOR protection) or admin ML endpoints (403).
        assert alice.get(f"/api/v1/anomalies/me/{bob_aid}").status_code == 404
        assert alice.get("/api/v1/admin/anomalies").status_code == 403
        assert alice.get("/api/v1/admin/ml/status").status_code == 403
        assert alice.get("/api/v1/admin/ml/metrics").status_code == 403

        # Admin can inspect all assessments & ML endpoints.
        assert admin.post("/api/v1/auth/login", json={"email": "mladmin@example.com", "password": STRONG_PASSWORD}).status_code == 200
        assert admin.get("/api/v1/admin/anomalies").json()["total"] >= 4
        assert admin.get("/api/v1/admin/ml/status").status_code == 200
        assert admin.get("/api/v1/admin/ml/metrics").status_code == 200
        assert admin.get(f"/api/v1/admin/anomalies/{bob_aid}").status_code == 200


def test_retention_purge_cascades_anomaly_assessments(app_instance) -> None:
    db = app_instance.state.session_factory()
    try:
        old_time = utc_now() - timedelta(days=120)
        ev = LoginEvent(
            event_type="login",
            login_status="failed",
            ip_address="127.0.0.1",
            user_agent="",
            browser="Unknown",
            browser_version="",
            operating_system="Unknown",
            device_type="unknown",
            login_hour_utc=old_time.hour,
            created_at=old_time,
        )
        db.add(ev)
        db.flush()
        db.add(
            AnomalyAssessment(
                login_event_id=ev.id,
                user_id=None,
                model_version="test-v1",
                feature_schema_version="v1.0",
                rule_based_score=10.0,
                final_risk_score=10.0,
                risk_level="LOW",
                is_anomaly=False,
                detection_source="rules_fallback",
                reason_codes=[],
                explanations=[],
                feature_snapshot={},
                assessment_status="completed",
                processing_time_ms=0.1,
                created_at=old_time,
            )
        )
        db.commit()
        assert db.query(AnomalyAssessment).count() == 1

        deleted = purge_expired_telemetry(db, retention_days=90, dry_run=False)
        assert deleted == 1
        assert db.query(AnomalyAssessment).count() == 0
    finally:
        db.close()
