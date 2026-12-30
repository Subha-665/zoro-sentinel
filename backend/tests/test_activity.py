"""Comprehensive automated tests for Phase 3 Login Activity Monitoring."""

from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from fastapi.testclient import TestClient

import app.models  # noqa: F401
from app.core.config import Settings
from app.database.base import Base, utc_now
from app.main import create_app
from app.models.activity import KnownDevice, LoginEvent
from app.models.user import User
from app.security.cookies import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, DEVICE_COOKIE_NAME
from app.security.passwords import hash_password
from app.services.activity_service import purge_expired_telemetry, record_login_event
from app.services.device_service import parse_device_info, sanitize_user_agent
from app.services.feature_extraction import extract_login_features
from app.services.geolocation_service import resolve_geolocation
from app.services.ip_service import (
    classify_ip_scope,
    mask_ip_address,
    parse_ip,
    resolve_client_ip,
)

STRONG_PASSWORD = "Titanium!Activity#2026-Test"
DESKTOP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
MOBILE_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
)


def _register_and_login(
    client: TestClient,
    *,
    email: str = "monitor@example.com",
    full_name: str = "Monitor User",
    password: str = STRONG_PASSWORD,
    ua: str = DESKTOP_UA,
):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": full_name,
            "email": email,
            "password": password,
            "confirm_password": password,
        },
    )
    assert reg.status_code == 201
    login = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
        headers={"User-Agent": ua},
    )
    assert login.status_code == 200
    return reg.json()["user"], login


def _csrf_headers(client: TestClient) -> dict[str, str]:
    return {
        CSRF_HEADER_NAME: client.cookies.get(CSRF_COOKIE_NAME, ""),
        "Origin": "http://localhost:5173",
    }


def _create_admin(app_instance, email: str = "secadmin@example.com") -> User:
    db = app_instance.state.session_factory()
    try:
        now = utc_now()
        admin = User(
            full_name="Sec Admin",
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


def test_successful_failed_unknown_and_rate_limited_events_recorded(
    client: TestClient, app_instance
) -> None:
    user, _ = _register_and_login(client, email="events@example.com")
    # Logout records logout event.
    assert client.post("/api/v1/auth/logout", headers=_csrf_headers(client)).status_code == 200

    # Unknown account attempt.
    r_unknown = client.post(
        "/api/v1/auth/login",
        json={"email": "ghost@example.com", "password": "WrongPassword!123"},
        headers={"User-Agent": DESKTOP_UA},
    )
    assert r_unknown.status_code == 401

    # Wrong password attempts up to rate limit.
    for _ in range(5):
        r_fail = client.post(
            "/api/v1/auth/login",
            json={"email": "events@example.com", "password": "WrongPassword!123"},
            headers={"User-Agent": MOBILE_UA},
        )
        assert r_fail.status_code == 401

    r_limited = client.post(
        "/api/v1/auth/login",
        json={"email": "events@example.com", "password": STRONG_PASSWORD},
        headers={"User-Agent": MOBILE_UA},
    )
    assert r_limited.status_code == 429

    db = app_instance.state.session_factory()
    try:
        events = db.query(LoginEvent).all()
        statuses = {e.login_status for e in events}
        reasons = {e.failure_reason for e in events if e.failure_reason}
        assert "success" in statuses
        assert "logout" in statuses
        assert "failed" in statuses
        assert "rate_limited" in statuses
        assert "unknown_account" in reasons
        assert "invalid_password" in reasons
        assert "rate_limited" in reasons

        # Sensitive data never stored in login events.
        for ev in events:
            assert STRONG_PASSWORD not in (ev.user_agent or "")
            assert ev.device_identifier_hash is None or len(ev.device_identifier_hash) == 64
        assert any(str(e.user_id) == user["id"] for e in events)
    finally:
        db.close()


def test_duplicate_event_prevention(app_instance, test_settings: Settings) -> None:
    req_id = f"req-{uuid.uuid4()}"
    e1 = record_login_event(
        app_instance.state.session_factory,
        settings=test_settings,
        event_type="login",
        login_status="failed",
        failure_reason="invalid_password",
        ip_address="127.0.0.1",
        raw_user_agent=DESKTOP_UA,
        request_id=req_id,
    )
    e2 = record_login_event(
        app_instance.state.session_factory,
        settings=test_settings,
        event_type="login",
        login_status="failed",
        failure_reason="invalid_password",
        ip_address="127.0.0.1",
        raw_user_agent=DESKTOP_UA,
        request_id=req_id,
    )
    assert e1 is not None
    assert e2 is None


def test_ip_validation_masking_and_spoofed_forwarded_header_rejection() -> None:
    assert classify_ip_scope(parse_ip("127.0.0.1")) == "loopback"
    assert classify_ip_scope(parse_ip("::1")) == "loopback"
    assert classify_ip_scope(parse_ip("192.168.1.10")) == "private"
    assert classify_ip_scope(parse_ip("8.8.8.8")) == "public"
    assert parse_ip("not-an-ip") is None

    assert mask_ip_address("127.0.0.1") == "127.0.0.1"
    assert mask_ip_address("8.8.8.8") == "8.8.8.***"
    assert "****" in mask_ip_address("2606:4700:4700::1111")

    # Untrusted peer sending spoofed X-Forwarded-For -> ignored!
    untrusted_cfg = Settings(
        environment="test",
        jwt_secret_key=secrets.token_urlsafe(48),
        trusted_proxies="",
    )
    fake_req = SimpleNamespace(
        client=SimpleNamespace(host="1.1.1.1"),
        headers={"X-Forwarded-For": "8.8.8.8"},
    )
    resolved = resolve_client_ip(fake_req, untrusted_cfg)  # type: ignore[arg-type]
    assert resolved.ip_address == "1.1.1.1"
    assert resolved.from_trusted_proxy is False

    # Trusted proxy walking right-to-left rejects spoofed leftmost entry.
    trusted_cfg = Settings(
        environment="test",
        jwt_secret_key=secrets.token_urlsafe(48),
        trusted_proxies="10.0.0.0/8",
    )
    proxied_req = SimpleNamespace(
        client=SimpleNamespace(host="10.1.2.3"),
        headers={"X-Forwarded-For": "9.9.9.9, 8.8.4.4, 10.0.0.2"},
    )
    resolved_proxy = resolve_client_ip(proxied_req, trusted_cfg)  # type: ignore[arg-type]
    assert resolved_proxy.ip_address == "8.8.4.4"
    assert resolved_proxy.from_trusted_proxy is True


def test_user_agent_parsing_and_sanitization() -> None:
    desk = parse_device_info(DESKTOP_UA)
    assert "Chrome" in desk.browser
    assert desk.device_type == "desktop"
    assert "Windows" in desk.operating_system

    mob = parse_device_info(MOBILE_UA)
    assert mob.device_type == "mobile"

    bot = parse_device_info("Googlebot/2.1 (+http://www.google.com/bot.html)")
    assert bot.device_type == "bot"

    dirty = sanitize_user_agent("Mozilla/5.0\r\n\x00" + "A" * 700)
    assert "\r" not in dirty and "\n" not in dirty and "\x00" not in dirty
    assert len(dirty) == 512


def test_offline_geolocation_never_fabricates_coordinates() -> None:
    local = resolve_geolocation("127.0.0.1")
    assert local.country == "Localhost"
    assert local.latitude is None and local.longitude is None

    priv = resolve_geolocation("10.0.0.5")
    assert priv.country == "Private Network"
    assert priv.latitude is None

    pub = resolve_geolocation("8.8.8.8", geoip_db_path="")
    assert pub.country == "Unknown"
    assert pub.latitude is None and pub.longitude is None


def test_new_and_known_device_and_new_ip_detection(
    client: TestClient, app_instance
) -> None:
    user, login1 = _register_and_login(client, email="device@example.com")
    device_cookie = client.cookies.get(DEVICE_COOKIE_NAME)
    assert device_cookie is not None
    assert login1.status_code == 200

    # Second login with the same device cookie -> recognized device, known IP.
    assert client.post("/api/v1/auth/logout", headers=_csrf_headers(client)).status_code == 200
    login2 = client.post(
        "/api/v1/auth/login",
        json={"email": "device@example.com", "password": STRONG_PASSWORD},
        headers={"User-Agent": DESKTOP_UA},
    )
    assert login2.status_code == 200

    db = app_instance.state.session_factory()
    try:
        ev_list = (
            db.query(LoginEvent)
            .filter(LoginEvent.user_id == uuid.UUID(user["id"]), LoginEvent.event_type == "login")
            .order_by(LoginEvent.created_at.asc())
            .all()
        )
        assert len(ev_list) == 2
        assert ev_list[0].is_new_device is True
        assert ev_list[0].is_new_ip is True
        assert ev_list[1].is_new_device is False
        assert ev_list[1].is_new_ip is False

        known = db.query(KnownDevice).filter(KnownDevice.user_id == uuid.UUID(user["id"])).all()
        assert len(known) == 1
        assert known[0].device_identifier_hash != device_cookie
    finally:
        db.close()

    devices_resp = client.get("/api/v1/activity/me/devices")
    assert devices_resp.status_code == 200
    assert devices_resp.json()["total"] == 1


def test_feature_extraction_cold_start_and_leak_free_windows(app_instance, test_settings: Settings) -> None:
    db = app_instance.state.session_factory()
    try:
        now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
        user = User(
            full_name="Feature User",
            email="features@example.com",
            password_hash=hash_password(STRONG_PASSWORD),
            role="user",
            is_active=True,
            created_at=now,
            updated_at=now,
        )
        db.add(user)
        db.commit()
        db.refresh(user)

        # Cold-start: zero prior events.
        cold = extract_login_features(
            db,
            user_id=user.id,
            ip_address="203.0.113.1",
            device_identifier_hash="abc" * 21 + "a",
            reference_time=now,
            is_new_device=True,
            is_new_ip=True,
        )
        assert cold.has_history is False
        assert cold.seconds_since_last_success is None
        assert cold.failed_attempts_last_5_minutes == 0
        assert len(cold.to_feature_vector()) == 12
        assert cold.to_feature_vector()[7] == -1.0

        # Insert historical events + one FUTURE event (must NOT leak!).
        events = [
            (now - timedelta(minutes=3), "failed", "203.0.113.1", "dev1"),
            (now - timedelta(minutes=12), "failed", "203.0.113.1", "dev1"),
            (now - timedelta(minutes=40), "failed", "203.0.113.2", "dev2"),
            (now - timedelta(hours=2), "success", "203.0.113.1", "dev1"),
            (now + timedelta(minutes=1), "failed", "203.0.113.9", "dev9"),  # future!
        ]
        for ts, status_val, ip, dev in events:
            db.add(
                LoginEvent(
                    user_id=user.id,
                    event_type="login",
                    login_status=status_val,
                    ip_address=ip,
                    device_identifier_hash=dev,
                    user_agent="",
                    browser="Chrome",
                    browser_version="",
                    operating_system="Windows",
                    device_type="desktop",
                    login_hour_utc=ts.hour,
                    created_at=ts,
                )
            )
        db.commit()

        feat = extract_login_features(
            db,
            user_id=user.id,
            ip_address="203.0.113.1",
            device_identifier_hash="dev1",
            reference_time=now,
            is_new_device=False,
            is_new_ip=False,
        )
        assert feat.has_history is True
        assert feat.failed_attempts_last_5_minutes == 1
        assert feat.failed_attempts_last_15_minutes == 2
        assert feat.failed_attempts_last_60_minutes == 3  # future event excluded!
        assert feat.distinct_ips_last_24h == 2  # future IP excluded!
        assert feat.distinct_devices_last_24h == 2
        assert feat.recent_success_count_24h == 1
        assert feat.recent_failed_count_24h == 3
        assert feat.seconds_since_last_success == 7200.0
    finally:
        db.close()


def test_ownership_filtering_pagination_and_admin_authorization(app_instance) -> None:
    _create_admin(app_instance, email="admin3@example.com")

    with TestClient(app_instance) as alice, TestClient(app_instance) as bob, TestClient(app_instance) as admin:
        _register_and_login(alice, email="alice3@example.com", ua=DESKTOP_UA)
        _register_and_login(bob, email="bob3@example.com", ua=MOBILE_UA)
        assert admin.post(
            "/api/v1/auth/login",
            json={"email": "admin3@example.com", "password": STRONG_PASSWORD},
        ).status_code == 200

        # Alice sees only her own desktop activity (never Bob's mobile event).
        alice_ev = alice.get("/api/v1/activity/me?page=1&page_size=10&login_status=success")
        assert alice_ev.status_code == 200
        assert alice_ev.json()["total"] == 1
        assert alice_ev.json()["events"][0]["device_type"] == "desktop"
        assert "failure_reason" not in alice_ev.json()["events"][0]

        # Normal user denied from admin activity routes.
        assert alice.get("/api/v1/admin/activity").status_code == 403
        assert alice.get("/api/v1/admin/activity/summary").status_code == 403

        # Admin sees all accounts with filtering and pagination.
        all_ev = admin.get("/api/v1/admin/activity?page=1&page_size=2")
        assert all_ev.status_code == 200
        assert all_ev.json()["total"] == 3
        assert len(all_ev.json()["events"]) == 2

        filtered_mobile = admin.get("/api/v1/admin/activity?device_type=mobile")
        assert filtered_mobile.status_code == 200
        assert filtered_mobile.json()["total"] == 1
        event_id = filtered_mobile.json()["events"][0]["id"]

        # Normal user cannot fetch event detail via admin IDOR endpoint.
        assert alice.get(f"/api/v1/admin/activity/{event_id}").status_code == 403

        # Admin detail includes Phase 4 feature snapshot.
        detail = admin.get(f"/api/v1/admin/activity/{event_id}")
        assert detail.status_code == 200
        assert "features" in detail.json()
        assert detail.json()["features"]["login_hour_utc"] >= 0

        # Summary endpoints return real counts.
        summary = admin.get("/api/v1/admin/activity/summary")
        assert summary.status_code == 200
        assert summary.json()["successful_logins"] == 3


def test_telemetry_retention_purge(app_instance) -> None:
    db = app_instance.state.session_factory()
    try:
        old_time = utc_now() - timedelta(days=120)
        recent_time = utc_now() - timedelta(days=5)
        db.add(
            LoginEvent(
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
        )
        db.add(
            LoginEvent(
                event_type="login",
                login_status="success",
                ip_address="127.0.0.1",
                user_agent="",
                browser="Chrome",
                browser_version="",
                operating_system="Windows",
                device_type="desktop",
                login_hour_utc=recent_time.hour,
                created_at=recent_time,
            )
        )
        db.commit()

        assert purge_expired_telemetry(db, retention_days=90, dry_run=True) == 1
        assert db.query(LoginEvent).count() == 2
        assert purge_expired_telemetry(db, retention_days=90, dry_run=False) == 1
        assert db.query(LoginEvent).count() == 1
    finally:
        db.close()
