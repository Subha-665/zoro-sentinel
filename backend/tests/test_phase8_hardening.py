"""Phase 8 regression tests: security headers, trusted hosts, prod docs restriction, pinned ML hash, backpressure & Redis fallback."""

from __future__ import annotations

import time
from pathlib import Path

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.ml.model_registry import load_trusted_artifact
from app.ml.predictor import AnomalyPredictor
from app.realtime.redis_bus import RedisEventBus


def test_security_headers_present(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "camera=()" in resp.headers["Permissions-Policy"]
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]


def test_production_hsts_docs_disabled_and_trusted_host() -> None:
    prod = Settings(
        environment="production",
        debug=False,
        cookie_secure=True,
        jwt_secret_key="p" * 48,
        mfa_encryption_key=Fernet.generate_key().decode("ascii"),
        database_url="sqlite:///:memory:",
        allowed_hosts="app.example.com",
        cors_origins="https://app.example.com",
    )
    app = create_app(custom_settings=prod)
    with TestClient(app) as c:
        # Disallowed host rejected by TrustedHostMiddleware.
        bad = c.get("/health", headers={"Host": "evil.example"})
        assert bad.status_code == 400

        # Valid host returns HSTS and disables /docs & /openapi.json.
        ok = c.get("/health", headers={"Host": "app.example.com"})
        assert ok.status_code == 200
        assert "max-age=31536000" in ok.headers.get("Strict-Transport-Security", "")
        assert c.get("/docs", headers={"Host": "app.example.com"}).status_code == 404
        assert c.get("/openapi.json", headers={"Host": "app.example.com"}).status_code == 404


def test_model_artifact_pinned_hash_verification() -> None:
    # Wrong pinned hash must refuse deserialization even if co-located model.sha256 matches.
    pipeline, meta, err = load_trusted_artifact(
        expected_artifact_sha256="0" * 64,
    )
    assert pipeline is None
    assert meta is None
    assert err in ("pinned_hash_mismatch", "artifact_missing")

    # Non-existent artifact path handled cleanly.
    p2, m2, e2 = load_trusted_artifact(Path("nonexistent_dir_phase8"))
    assert p2 is None and m2 is None and e2 == "artifact_missing"


def test_predictor_runtime_stats_and_cpu_contention_latency() -> None:
    predictor = AnomalyPredictor(max_in_flight=4)
    sample = {
        "failed_attempts_last_5_minutes": 1,
        "failed_attempts_last_15_minutes": 1,
        "failed_attempts_last_60_minutes": 1,
        "login_hour_utc": 14,
        "day_of_week_utc": 2,
        "is_new_device": 0,
        "is_new_ip": 0,
        "seconds_since_last_success": 3600,
        "distinct_ips_last_24h": 1,
        "distinct_devices_last_24h": 1,
        "recent_success_count_24h": 2,
        "recent_failed_count_24h": 1,
        "has_history": 1,
    }
    started = time.perf_counter()
    for _ in range(10):
        out = predictor.assess_bounded(sample, timeout=5.0)
        assert 0.0 <= out.final_risk_score <= 100.0
    total_ms = (time.perf_counter() - started) * 1000.0
    stats = predictor.get_runtime_stats()
    assert stats["prediction_count"] == 10
    assert stats["timeout_count"] == 0
    assert stats["avg_latency_ms"] >= 0.0
    assert total_ms < 15000.0
    predictor.shutdown()


def test_redis_event_bus_graceful_fallback_when_unreachable() -> None:
    bus = RedisEventBus(redis_url="redis://127.0.0.1:6399/0")
    assert bus.connect() is False
    assert bus.available is False
    assert bus.publish(envelope={"event_id": "1", "event_type": "test"}, notify_admins=True) is False
    assert bus.should_process("ev-1") is True
    assert bus.should_process("ev-1") is False  # Deduplicated!


def test_single_origin_spa_serving_and_api_404(tmp_path: Path) -> None:
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<!doctype html><html><body>ZORO SPA</body></html>", encoding="utf-8")
    (tmp_path / "assets" / "app.js").write_text("console.log('ok');", encoding="utf-8")

    spa_settings = Settings(
        environment="test",
        database_url="sqlite:///:memory:",
        serve_frontend=True,
        frontend_dist_dir=str(tmp_path),
    )
    app = create_app(custom_settings=spa_settings)
    with TestClient(app) as c:
        root = c.get("/")
        assert root.status_code == 200
        assert "ZORO SPA" in root.text
        assert "tile.openstreetmap.org" in root.headers["Content-Security-Policy"]

        route = c.get("/dashboard")
        assert route.status_code == 200
        assert "ZORO SPA" in route.text

        asset = c.get("/assets/app.js")
        assert asset.status_code == 200

        api_404 = c.get("/api/v1/does-not-exist")
        assert api_404.status_code == 404
        assert "application/json" in api_404.headers["content-type"]

