"""Comprehensive automated tests for Phase 6 Real-Time Security System."""

from __future__ import annotations

import time
import uuid
from datetime import timedelta

import pyotp
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.database.base import utc_now
from app.models.activity import LoginEvent
from app.models.realtime import MfaChallenge, MfaRecoveryCode, Notification, SecurityAlert, SecurityAuditLog
from app.models.user import User
from app.security.cookies import (
    ACCESS_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    MFA_CHALLENGE_COOKIE_NAME,
    REFRESH_COOKIE_NAME,
)
from app.security.passwords import hash_password
from app.security.rate_limit import LoginRateLimiter
from app.services.activity_service import purge_expired_telemetry
from app.services.alert_service import create_security_alert, evaluate_and_emit_login_alerts
from app.services.audit_service import record_audit_log
from app.services.policy_engine import SecurityPolicyEngine

STRONG_PASSWORD = "Titanium!Shield#2026-Enterprise"


def _csrf(client: TestClient, origin: str = "http://localhost:5173") -> dict[str, str]:
    return {
        CSRF_HEADER_NAME: client.cookies.get(CSRF_COOKIE_NAME, ""),
        "Origin": origin,
    }


def _register(client: TestClient, email: str, name: str = "Operator User") -> None:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": name,
            "email": email,
            "password": STRONG_PASSWORD,
            "confirm_password": STRONG_PASSWORD,
        },
    )
    assert resp.status_code == 201


def _login(client: TestClient, email: str, password: str = STRONG_PASSWORD):
    return client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )


def _create_admin(app_instance, email: str = "admin6@example.com") -> User:
    db = app_instance.state.session_factory()
    try:
        now = utc_now()
        admin = User(
            full_name="SOC Admin",
            email=email,
            password_hash=hash_password(STRONG_PASSWORD),
            role="admin",
            is_active=True,
            created_at=now,
            updated_at=now,
        )
        db.add(admin)
        db.commit()
        db.refresh(admin)
        return admin
    finally:
        db.close()


def test_security_alert_creation_deduplication_and_no_critical_new_device(app_instance) -> None:
    _create_admin(app_instance, "admin-dedup@example.com")
    settings = app_instance.state.settings
    sf = app_instance.state.session_factory

    db = sf()
    try:
        user = User(
            full_name="Target",
            email="target@example.com",
            password_hash=hash_password(STRONG_PASSWORD),
            role="user",
            is_active=True,
            created_at=utc_now(),
            updated_at=utc_now(),
        )
        db.add(user)
        db.commit()
        user_id = user.id
    finally:
        db.close()

    first = create_security_alert(
        sf,
        settings=settings,
        alert_type="repeated_failed_logins",
        severity="medium",
        title="Repeated Failures",
        description="3 failures in 5m",
        user_id=user_id,
        dedup_scope="failed_burst",
    )
    second = create_security_alert(
        sf,
        settings=settings,
        alert_type="repeated_failed_logins",
        severity="medium",
        title="Repeated Failures",
        description="4 failures in 5m",
        user_id=user_id,
        dedup_scope="failed_burst",
    )
    assert first is not None
    assert second is None  # Deduplicated inside cooldown bucket.

    # Unfamiliar device/IP alone at LOW risk must never emit a critical alert.
    emitted = evaluate_and_emit_login_alerts(
        sf,
        settings=settings,
        user_id=user_id,
        login_event_id=uuid.uuid4(),
        assessment_id=None,
        login_status="success",
        risk_level="LOW",
        final_risk_score=18.0,
        failed_attempts_5m=0,
        is_new_device=True,
        is_new_ip=True,
        reason_codes=["new_device", "new_ip"],
    )
    assert all(a.severity != "critical" for a in emitted)
    assert len(emitted) == 0


def test_notification_ownership_and_alert_rbac(app_instance) -> None:
    _create_admin(app_instance, "admin-rbac6@example.com")
    with TestClient(app_instance) as alice, TestClient(app_instance) as bob, TestClient(app_instance) as admin:
        _register(alice, "alice6@example.com", "Alice")
        _register(bob, "bob6@example.com", "Bob")
        assert _login(alice, "alice6@example.com").status_code == 200
        assert _login(bob, "bob6@example.com").status_code == 200
        assert _login(admin, "admin-rbac6@example.com").status_code == 200

        alice_id = uuid.UUID(alice.get("/api/v1/auth/me").json()["id"])

        alert = create_security_alert(
            app_instance.state.session_factory,
            settings=app_instance.state.settings,
            alert_type="high_risk_login_assessment",
            severity="high",
            title="High-Risk Advisory",
            description="Advisory signal for Alice.",
            user_id=alice_id,
            dedup_scope="alice_high",
        )
        assert alert is not None

        # Alice sees her own alert & unread notification.
        assert alice.get("/api/v1/alerts/me").json()["total"] == 1
        assert alice.get(f"/api/v1/alerts/me/{alert.id}").status_code == 200
        alice_unread = alice.get("/api/v1/notifications/unread-count").json()["unread_count"]
        assert alice_unread >= 1

        # Bob cannot read Alice's alert or notifications or hit admin endpoints.
        assert bob.get("/api/v1/alerts/me").json()["total"] == 0
        assert bob.get(f"/api/v1/alerts/me/{alert.id}").status_code == 404
        assert bob.get("/api/v1/admin/alerts").status_code == 403
        assert (
            bob.patch(
                f"/api/v1/admin/alerts/{alert.id}/acknowledge",
                headers=_csrf(bob),
            ).status_code
            == 403
        )

        alice_notifs = alice.get("/api/v1/notifications").json()["notifications"]
        assert len(alice_notifs) >= 1
        notif_id = alice_notifs[0]["id"]
        assert (
            bob.patch(f"/api/v1/notifications/{notif_id}/read", headers=_csrf(bob)).status_code
            == 404
        )

        # CSRF required on state-changing notification & alert endpoints.
        assert alice.patch(f"/api/v1/notifications/{notif_id}/read").status_code == 403
        assert alice.post("/api/v1/notifications/read-all").status_code == 403
        assert (
            alice.patch(f"/api/v1/notifications/{notif_id}/read", headers=_csrf(alice)).status_code
            == 200
        )
        assert alice.get("/api/v1/notifications/unread-count").json()["unread_count"] == 0

        # Admin acknowledges and resolves alert -> creates audit trail entries.
        assert admin.patch(f"/api/v1/admin/alerts/{alert.id}/acknowledge").status_code == 403
        ack = admin.patch(f"/api/v1/admin/alerts/{alert.id}/acknowledge", headers=_csrf(admin))
        assert ack.status_code == 200
        assert ack.json()["status"] == "acknowledged"

        res = admin.patch(f"/api/v1/admin/alerts/{alert.id}/resolve", headers=_csrf(admin))
        assert res.status_code == 200
        assert res.json()["status"] == "resolved"

        # Resolved alert cannot be reverted to acknowledged.
        assert (
            admin.patch(f"/api/v1/admin/alerts/{alert.id}/acknowledge", headers=_csrf(admin)).status_code
            == 400
        )

        logs = admin.get("/api/v1/admin/audit-logs").json()["logs"]
        actions = {log["action_type"] for log in logs}
        assert "alert_acknowledged" in actions
        assert "alert_resolved" in actions
        assert bob.get("/api/v1/admin/audit-logs").status_code == 403


def test_websocket_auth_origin_query_token_and_ping(app_instance) -> None:
    with TestClient(app_instance) as anon, TestClient(app_instance) as client:
        # Unauthenticated rejected.
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with anon.websocket_connect("/api/v1/ws/security"):
                pass
        assert exc_info.value.code == 4401

        # Query-string token explicitly rejected even if supplied.
        with pytest.raises(WebSocketDisconnect) as exc_qs:
            with anon.websocket_connect("/api/v1/ws/security?token=abc123"):
                pass
        assert exc_qs.value.code == 4401

        _register(client, "wsuser@example.com")
        assert _login(client, "wsuser@example.com").status_code == 200

        # Invalid Origin rejected.
        with pytest.raises(WebSocketDisconnect) as exc_origin:
            with client.websocket_connect(
                "/api/v1/ws/security",
                headers={"origin": "https://evil.example"},
            ):
                pass
        assert exc_origin.value.code == 4403

        # Valid Origin + HttpOnly cookie succeeds and responds to ping.
        with client.websocket_connect(
            "/api/v1/ws/security",
            headers={"origin": "http://localhost:5173"},
        ) as ws:
            welcome = ws.receive_json()
            assert welcome["event_type"] == "connection_established"
            assert welcome["payload"]["role"] == "user"
            ws.send_text("ping")
            pong = ws.receive_json()
            assert pong["event_type"] == "pong"
            assert pong["payload"]["ok"] is True


def test_policy_engine_defaults_and_no_ml_only_blocking() -> None:
    default_engine = SecurityPolicyEngine()
    assert default_engine.mode == "MONITOR_ONLY"

    decision = default_engine.evaluate_login_risk(
        risk_level="HIGH",
        failed_attempts_5m=0,
        is_new_device=True,
        is_new_ip=True,
        has_mfa_enrolled=True,
    )
    assert decision.block_account is False
    assert decision.require_step_up is False
    assert decision.action == "allow_monitor"

    # Even in STEP_UP_VERIFICATION mode, high ML score WITHOUT corroboration never locks out.
    step_up = SecurityPolicyEngine(mode="STEP_UP_VERIFICATION")
    no_corrob = step_up.evaluate_login_risk(
        risk_level="HIGH",
        failed_attempts_5m=0,
        is_new_device=True,
        is_new_ip=False,
        has_mfa_enrolled=True,
    )
    assert no_corrob.block_account is False
    assert no_corrob.require_step_up is False

    # High risk + corroborating failures + enrolled MFA recommends step-up (never blocks).
    with_corrob = step_up.evaluate_login_risk(
        risk_level="HIGH",
        failed_attempts_5m=4,
        is_new_device=True,
        is_new_ip=True,
        has_mfa_enrolled=True,
    )
    assert with_corrob.block_account is False
    assert with_corrob.require_step_up is True
    assert with_corrob.action == "step_up_recommended"

    # Deterministic rate limit decision works independently of ML.
    rl = default_engine.evaluate_login_risk(
        risk_level="LOW",
        failed_attempts_5m=5,
        is_new_device=False,
        is_new_ip=False,
        has_mfa_enrolled=False,
        rate_limited=True,
    )
    assert rl.action == "rate_limit"
    assert rl.block_account is False


def test_rate_limiter_bounded_capacity() -> None:
    limiter = LoginRateLimiter(max_attempts=3, window_seconds=60, max_buckets=6)
    for idx in range(12):
        limiter.record_failure(f"198.51.100.{idx}", f"user{idx}@example.com")
    assert len(limiter._attempts) <= 6


def test_failed_login_burst_creates_rate_limit_alert_and_retry_header(app_instance) -> None:
    with TestClient(app_instance) as client:
        _register(client, "burst@example.com")
        for _ in range(5):
            r = _login(client, "burst@example.com", "WrongPassword123!")
            assert r.status_code == 401
        limited = _login(client, "burst@example.com", "WrongPassword123!")
        assert limited.status_code == 429
        assert int(limited.headers.get("Retry-After", "0")) >= 1

        db = app_instance.state.session_factory()
        try:
            types = {a.alert_type for a in db.query(SecurityAlert).all()}
            assert "login_rate_limited" in types
        finally:
            db.close()


def test_mfa_full_lifecycle_replay_prevention_and_recovery_codes(app_instance) -> None:
    with TestClient(app_instance) as client:
        _register(client, "mfa@example.com")
        assert _login(client, "mfa@example.com").status_code == 200

        # Initially disabled.
        st = client.get("/api/v1/auth/mfa/status")
        assert st.status_code == 200
        assert st.json()["enabled"] is False

        # CSRF enforced.
        assert client.post("/api/v1/auth/mfa/enroll").status_code == 403

        # Start enrollment -> local SVG QR data URI.
        enroll = client.post("/api/v1/auth/mfa/enroll", headers=_csrf(client))
        assert enroll.status_code == 200
        secret = enroll.json()["secret"]
        assert enroll.json()["qr_code_svg"].startswith("data:image/svg+xml;base64,")

        totp = pyotp.TOTP(secret)
        bad_confirm = client.post(
            "/api/v1/auth/mfa/confirm",
            json={"code": "000000"},
            headers=_csrf(client),
        )
        assert bad_confirm.status_code == 400

        # Confirm with valid TOTP -> returns 10 recovery codes once.
        confirm_code = totp.now()
        confirm = client.post(
            "/api/v1/auth/mfa/confirm",
            json={"code": confirm_code},
            headers=_csrf(client),
        )
        assert confirm.status_code == 200
        recovery_codes = confirm.json()["recovery_codes"]
        assert len(recovery_codes) == 10

        # Recovery codes stored hashed only in DB.
        db = app_instance.state.session_factory()
        try:
            stored_hashes = {r.code_hash for r in db.query(MfaRecoveryCode).all()}
            assert len(stored_hashes) == 10
            assert recovery_codes[0] not in stored_hashes
        finally:
            db.close()

        # Logout -> login must return mfa_required=True with NO access/refresh cookie!
        assert client.post("/api/v1/auth/logout", headers=_csrf(client)).status_code == 200
        step1 = _login(client, "mfa@example.com")
        assert step1.status_code == 200
        assert step1.json()["mfa_required"] is True
        assert step1.json()["user"] is None
        assert ACCESS_COOKIE_NAME not in client.cookies
        assert REFRESH_COOKIE_NAME not in client.cookies
        assert MFA_CHALLENGE_COOKIE_NAME in client.cookies

        # Bypass protected route before MFA completion -> 401.
        assert client.get("/api/v1/auth/me").status_code == 401

        # Replay of the exact same TOTP code used during confirm must be rejected.
        replay = client.post("/api/v1/auth/mfa/verify", json={"code": confirm_code})
        assert replay.status_code == 401

        # Complete MFA login using a single-use recovery code.
        step2 = client.post("/api/v1/auth/mfa/verify", json={"code": recovery_codes[0]})
        assert step2.status_code == 200
        assert step2.json()["mfa_required"] is False
        assert step2.json()["user"]["email"] == "mfa@example.com"
        assert client.get("/api/v1/auth/me").status_code == 200
        assert client.get("/api/v1/auth/mfa/status").json()["recovery_codes_remaining"] == 9

        # Same recovery code cannot be reused to regenerate or disable.
        assert (
            client.post(
                "/api/v1/auth/mfa/disable",
                json={"code": recovery_codes[0]},
                headers=_csrf(client),
            ).status_code
            == 400
        )

        # Regenerate recovery codes with a valid unused recovery code.
        regen = client.post(
            "/api/v1/auth/mfa/recovery-codes",
            json={"code": recovery_codes[1]},
            headers=_csrf(client),
        )
        assert regen.status_code == 200
        new_codes = regen.json()["recovery_codes"]
        assert len(new_codes) == 10
        assert new_codes[0] not in recovery_codes

        # Disable MFA using a new recovery code.
        disable = client.post(
            "/api/v1/auth/mfa/disable",
            json={"code": new_codes[0]},
            headers=_csrf(client),
        )
        assert disable.status_code == 200
        assert client.get("/api/v1/auth/mfa/status").json()["enabled"] is False


def test_mfa_challenge_expiration_and_attempt_cap(app_instance) -> None:
    with TestClient(app_instance) as client:
        _register(client, "mfalim@example.com")
        assert _login(client, "mfalim@example.com").status_code == 200
        enroll = client.post("/api/v1/auth/mfa/enroll", headers=_csrf(client))
        secret = enroll.json()["secret"]
        client.post(
            "/api/v1/auth/mfa/confirm",
            json={"code": pyotp.TOTP(secret).now()},
            headers=_csrf(client),
        )
        client.post("/api/v1/auth/logout", headers=_csrf(client))

        # Test expiration.
        assert _login(client, "mfalim@example.com").json()["mfa_required"] is True
        db = app_instance.state.session_factory()
        try:
            row = db.query(MfaChallenge).first()
            row.expires_at = utc_now() - timedelta(seconds=10)
            db.commit()
        finally:
            db.close()
        assert client.post("/api/v1/auth/mfa/verify", json={"code": "123456"}).status_code == 401

        # Test 5-attempt cap.
        assert _login(client, "mfalim@example.com").json()["mfa_required"] is True
        for _ in range(5):
            r = client.post("/api/v1/auth/mfa/verify", json={"code": "000000"})
            assert r.status_code == 401
        assert MFA_CHALLENGE_COOKIE_NAME not in client.cookies


def test_bulk_session_revocation_and_refresh_reuse_alert(app_instance) -> None:
    with (
        TestClient(app_instance) as c1,
        TestClient(app_instance) as c2,
        TestClient(app_instance) as c3,
        TestClient(app_instance) as c4,
    ):
        _register(c1, "multi@example.com")
        assert _login(c1, "multi@example.com").status_code == 200
        old_refresh = c1.cookies.get(REFRESH_COOKIE_NAME)
        assert _login(c2, "multi@example.com").status_code == 200
        assert _login(c3, "multi@example.com").status_code == 200

        # CSRF enforced on bulk endpoints.
        assert c1.delete("/api/v1/auth/sessions/other").status_code == 403
        assert c1.delete("/api/v1/auth/sessions/all").status_code == 403

        # Revoke other sessions keeps c1 active, kills c2 & c3.
        other = c1.delete("/api/v1/auth/sessions/other", headers=_csrf(c1))
        assert other.status_code == 200
        assert c1.get("/api/v1/auth/me").status_code == 200
        assert c2.get("/api/v1/auth/me").status_code == 401
        assert c3.get("/api/v1/auth/me").status_code == 401

        # Rotate c1 refresh token, then replay old refresh -> emits refresh_token_reuse_detected alert.
        assert c1.post("/api/v1/auth/refresh", headers=_csrf(c1)).status_code == 200
        c1.cookies.delete(REFRESH_COOKIE_NAME)
        c1.cookies.set(REFRESH_COOKIE_NAME, old_refresh, domain="testserver.local", path="/api/v1/auth")
        assert c1.post("/api/v1/auth/refresh", headers=_csrf(c1)).status_code == 401

        db = app_instance.state.session_factory()
        try:
            alert_types = {a.alert_type for a in db.query(SecurityAlert).all()}
            assert "refresh_token_reuse_detected" in alert_types
        finally:
            db.close()

        # Revoke all sessions clears current session too.
        assert _login(c4, "multi@example.com").status_code == 200
        all_resp = c4.delete("/api/v1/auth/sessions/all", headers=_csrf(c4))
        assert all_resp.status_code == 200
        assert c4.get("/api/v1/auth/me").status_code == 401


def test_audit_log_sanitization_and_telemetry_retention_compat(app_instance) -> None:
    sf = app_instance.state.session_factory
    db = sf()
    try:
        log = record_audit_log(
            db,
            actor_user_id=None,
            action_type="test_action",
            target_resource="system:test",
            metadata={
                "safe_key": "ok",
                "password": "SHOULD_BE_REMOVED",
                "access_token": "SECRET_JWT",
                "recovery_code": "XXXX-XXXX",
            },
        )
        assert log is not None
        assert "safe_key" in log.metadata_json
        assert "password" not in log.metadata_json
        assert "access_token" not in log.metadata_json
        assert "recovery_code" not in log.metadata_json

        # Insert an old login event linked to an alert, then purge expired telemetry.
        old_time = utc_now() - timedelta(days=120)
        ev = LoginEvent(
            id=uuid.uuid4(),
            event_type="login",
            login_status="failed",
            ip_address="127.0.0.1",
            user_agent="pytest",
            browser="Pytest",
            operating_system="Windows",
            device_type="desktop",
            is_new_device=False,
            is_new_ip=False,
            failed_attempts_last_5_minutes=1,
            failed_attempts_last_15_minutes=1,
            login_hour_utc=old_time.hour,
            created_at=old_time,
        )
        db.add(ev)
        db.commit()

        alert = create_security_alert(
            sf,
            settings=app_instance.state.settings,
            alert_type="repeated_failed_logins",
            severity="medium",
            title="Old Event Alert",
            description="Linked to expired login event",
            login_event_id=ev.id,
            dedup_scope="retention_test",
        )
        assert alert is not None

        deleted = purge_expired_telemetry(db, retention_days=90, dry_run=False)
        assert deleted >= 1
    finally:
        db.close()
