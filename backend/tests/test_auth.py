"""Comprehensive automated tests for Phase 2 Authentication, Sessions, CSRF & RBAC."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.database.base import utc_now
from app.models.session import AuthSession
from app.models.user import User
from app.security.cookies import (
    ACCESS_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    REFRESH_COOKIE_NAME,
)
from app.security.passwords import hash_password, verify_password
from app.security.tokens import JWT_ALGORITHM

STRONG_PASSWORD = "Titanium!Shield#2026-Enterprise"


def _register(
    client: TestClient,
    *,
    full_name: str = "Alex Rivera",
    email: str = "alex@example.com",
    password: str = STRONG_PASSWORD,
    confirm_password: str | None = None,
    extra: dict | None = None,
):
    payload: dict = {
        "full_name": full_name,
        "email": email,
        "password": password,
        "confirm_password": password if confirm_password is None else confirm_password,
    }
    if extra:
        payload.update(extra)
    return client.post("/api/v1/auth/register", json=payload)


def _login(client: TestClient, *, email: str = "alex@example.com", password: str = STRONG_PASSWORD):
    return client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )


def _csrf_headers(client: TestClient, origin: str = "http://localhost:5173") -> dict[str, str]:
    token = client.cookies.get(CSRF_COOKIE_NAME, "")
    return {
        CSRF_HEADER_NAME: token,
        "Origin": origin,
    }


def _create_admin_in_db(app_instance, *, email: str = "admin@example.com", password: str = STRONG_PASSWORD) -> User:
    db = app_instance.state.session_factory()
    try:
        now = utc_now()
        admin = User(
            full_name="Security Admin",
            email=email,
            password_hash=hash_password(password),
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


def test_successful_registration_and_password_hashing(client: TestClient, app_instance) -> None:
    resp = _register(client, email="  ALEX@Example.COM  ")
    assert resp.status_code == 201
    data = resp.json()
    assert data["user"]["email"] == "alex@example.com"
    assert data["user"]["role"] == "user"
    assert data["user"]["is_active"] is True
    assert "password_hash" not in data["user"]
    assert "password" not in data["user"]

    db = app_instance.state.session_factory()
    try:
        user = db.query(User).filter(User.email == "alex@example.com").first()
        assert user is not None
        assert user.password_hash.startswith("$argon2id$")
        assert user.password_hash != STRONG_PASSWORD
        assert verify_password(STRONG_PASSWORD, user.password_hash) is True
        assert user.created_at.tzinfo is not None
    finally:
        db.close()


def test_duplicate_registration_safe_rejection(client: TestClient) -> None:
    assert _register(client, email="dup@example.com").status_code == 201
    dup = _register(client, email="DUP@example.com")
    assert dup.status_code == 409
    assert "already exists" not in dup.json()["error"]["message"].lower()


def test_invalid_email_rejected(client: TestClient) -> None:
    resp = _register(client, email="not-an-email")
    assert resp.status_code == 422


def test_weak_password_rejected_without_echoing_password(client: TestClient) -> None:
    weak = "short123"
    resp = _register(client, password=weak, confirm_password=weak)
    assert resp.status_code == 422
    assert weak not in resp.text


def test_password_mismatch_rejected(client: TestClient) -> None:
    resp = _register(
        client,
        password="LongPasswordOne123!",
        confirm_password="LongPasswordTwo456!",
    )
    assert resp.status_code == 422


def test_registration_prevents_admin_privilege_escalation(client: TestClient) -> None:
    resp = _register(client, extra={"role": "admin", "is_active": False})
    assert resp.status_code == 422


def test_login_sets_httponly_cookies_and_updates_last_login(client: TestClient, app_instance) -> None:
    _register(client)
    resp = _login(client)
    assert resp.status_code == 200
    body = resp.json()
    assert body["expires_in"] == 900
    assert body["user"]["last_login_at"] is not None
    assert "access_token" not in body
    assert "refresh_token" not in body
    assert "password_hash" not in body["user"]

    # Confirm HttpOnly attribute on access and refresh cookies.
    set_cookies = resp.headers.get_list("set-cookie")
    access_cookie = next(c for c in set_cookies if c.startswith(f"{ACCESS_COOKIE_NAME}="))
    refresh_cookie = next(c for c in set_cookies if c.startswith(f"{REFRESH_COOKIE_NAME}="))
    csrf_cookie = next(c for c in set_cookies if c.startswith(f"{CSRF_COOKIE_NAME}="))
    assert "httponly" in access_cookie.lower()
    assert "httponly" in refresh_cookie.lower()
    assert "path=/api/v1/auth" in refresh_cookie.lower()
    assert "httponly" not in csrf_cookie.lower()

    # Confirm refresh token stored hashed only in database.
    raw_refresh = client.cookies.get(REFRESH_COOKIE_NAME)
    db = app_instance.state.session_factory()
    try:
        sess = db.query(AuthSession).first()
        assert sess is not None
        assert sess.refresh_token_hash != raw_refresh
        assert len(sess.refresh_token_hash) == 64
    finally:
        db.close()


def test_invalid_credentials_return_generic_error(client: TestClient) -> None:
    _register(client)
    wrong_pw = _login(client, password="WrongPassword!999")
    missing_user = _login(client, email="nobody@example.com")
    assert wrong_pw.status_code == 401
    assert missing_user.status_code == 401
    assert wrong_pw.json()["error"]["message"] == missing_user.json()["error"]["message"]


def test_inactive_account_rejected_on_login(client: TestClient, app_instance) -> None:
    _register(client, email="inactive@example.com")
    db = app_instance.state.session_factory()
    try:
        user = db.query(User).filter(User.email == "inactive@example.com").first()
        assert user is not None
        user.is_active = False
        db.commit()
    finally:
        db.close()

    resp = _login(client, email="inactive@example.com")
    assert resp.status_code == 401
    assert resp.json()["error"]["message"] == "Invalid email or password."


def test_login_rate_limiting(client: TestClient) -> None:
    _register(client, email="target@example.com")
    for _ in range(5):
        resp = _login(client, email="target@example.com", password="WrongPassword123!")
        assert resp.status_code == 401

    limited = _login(client, email="target@example.com", password=STRONG_PASSWORD)
    assert limited.status_code == 429
    assert "Retry-After" in limited.headers


def test_missing_invalid_and_expired_access_tokens(client: TestClient, test_settings: Settings) -> None:
    # Missing cookie
    assert client.get("/api/v1/auth/me").status_code == 401

    # Garbage token
    client.cookies.set(ACCESS_COOKIE_NAME, "not-a-jwt")
    assert client.get("/api/v1/auth/me").status_code == 401

    # Expired token signed with valid secret
    past = datetime.now(timezone.utc) - timedelta(minutes=30)
    expired = jwt.encode(
        {
            "sub": str(uuid.uuid4()),
            "sid": str(uuid.uuid4()),
            "jti": str(uuid.uuid4()),
            "typ": "access",
            "role": "user",
            "iss": test_settings.jwt_issuer,
            "aud": test_settings.jwt_audience,
            "iat": int(past.timestamp()),
            "nbf": int(past.timestamp()),
            "exp": int((past + timedelta(minutes=15)).timestamp()),
        },
        test_settings.jwt_secret_key,
        algorithm=JWT_ALGORITHM,
    )
    client.cookies.set(ACCESS_COOKIE_NAME, expired)
    assert client.get("/api/v1/auth/me").status_code == 401


def test_refresh_token_rotation_and_reuse_detection(client: TestClient) -> None:
    _register(client)
    assert _login(client).status_code == 200
    old_refresh = client.cookies.get(REFRESH_COOKIE_NAME)
    assert old_refresh is not None

    # First refresh rotates cleanly.
    r1 = client.post("/api/v1/auth/refresh", headers=_csrf_headers(client))
    assert r1.status_code == 200
    new_refresh = client.cookies.get(REFRESH_COOKIE_NAME)
    assert new_refresh is not None and new_refresh != old_refresh

    # Active session works with rotated cookie.
    assert client.get("/api/v1/auth/me").status_code == 200

    # Replay stolen old refresh token -> reuse detected -> entire family revoked!
    csrf_hdr = _csrf_headers(client)
    client.cookies.delete(REFRESH_COOKIE_NAME)
    client.cookies.set(REFRESH_COOKIE_NAME, old_refresh, domain="testserver.local", path="/api/v1/auth")
    replay = client.post("/api/v1/auth/refresh", headers=csrf_hdr)
    assert replay.status_code == 401

    # Even the legitimately rotated new refresh token is now revoked!
    client.cookies.delete(REFRESH_COOKIE_NAME)
    client.cookies.set(REFRESH_COOKIE_NAME, new_refresh, domain="testserver.local", path="/api/v1/auth")
    # Need a CSRF cookie matching header (since replay cleared cookies).
    client.cookies.delete(CSRF_COOKIE_NAME)
    client.cookies.set(CSRF_COOKIE_NAME, "replay-check-csrf", domain="testserver.local", path="/")
    after = client.post(
        "/api/v1/auth/refresh",
        headers={CSRF_HEADER_NAME: "replay-check-csrf", "Origin": "http://localhost:5173"},
    )
    assert after.status_code == 401


def test_csrf_rejection_on_state_changing_endpoints(client: TestClient) -> None:
    _register(client)
    assert _login(client).status_code == 200

    # Missing header
    assert client.post("/api/v1/auth/refresh").status_code == 403
    assert client.post("/api/v1/auth/logout").status_code == 403

    # Mismatched header
    assert (
        client.post(
            "/api/v1/auth/logout",
            headers={CSRF_HEADER_NAME: "wrong-token", "Origin": "http://localhost:5173"},
        ).status_code
        == 403
    )

    # Disallowed Origin even with valid CSRF token
    assert (
        client.post(
            "/api/v1/auth/logout",
            headers=_csrf_headers(client, origin="https://evil.example"),
        ).status_code
        == 403
    )


def test_logout_revokes_session_and_blocks_protected_access(client: TestClient) -> None:
    _register(client)
    assert _login(client).status_code == 200
    saved_access = client.cookies.get(ACCESS_COOKIE_NAME)
    assert client.get("/api/v1/auth/me").status_code == 200

    logout_resp = client.post("/api/v1/auth/logout", headers=_csrf_headers(client))
    assert logout_resp.status_code == 200

    # Replaying the captured pre-logout access JWT must fail immediately!
    client.cookies.set(ACCESS_COOKIE_NAME, saved_access or "", path="/")
    assert client.get("/api/v1/auth/me").status_code == 401


def test_session_listing_revocation_and_cross_user_isolation(app_instance) -> None:
    with TestClient(app_instance) as alice, TestClient(app_instance) as bob:
        _register(alice, email="alice@example.com")
        _register(bob, email="bob@example.com")
        assert _login(alice, email="alice@example.com").status_code == 200
        assert _login(bob, email="bob@example.com").status_code == 200

        bob_sessions = bob.get("/api/v1/auth/sessions").json()["sessions"]
        assert len(bob_sessions) == 1
        assert bob_sessions[0]["is_current"] is True
        bob_session_id = bob_sessions[0]["id"]
        assert "refresh_token_hash" not in bob_sessions[0]

        # Alice attempts to revoke Bob's session -> must be rejected with 404!
        cross = alice.delete(
            f"/api/v1/auth/sessions/{bob_session_id}",
            headers=_csrf_headers(alice),
        )
        assert cross.status_code == 404

        # Bob's session remains active.
        assert bob.get("/api/v1/auth/me").status_code == 200

        # Bob revokes his own session -> succeeds and signs him out.
        own = bob.delete(
            f"/api/v1/auth/sessions/{bob_session_id}",
            headers=_csrf_headers(bob),
        )
        assert own.status_code == 200
        assert bob.get("/api/v1/auth/me").status_code == 401


def test_rbac_user_and_admin_enforcement(app_instance) -> None:
    _create_admin_in_db(app_instance, email="admin@example.com")

    with TestClient(app_instance) as user_client, TestClient(app_instance) as admin_client:
        _register(user_client, email="operator@example.com")
        assert _login(user_client, email="operator@example.com").status_code == 200
        operator_id = user_client.get("/api/v1/auth/me").json()["id"]

        # Standard user denied from admin endpoints.
        assert user_client.get("/api/v1/admin/users").status_code == 403
        assert (
            user_client.patch(
                f"/api/v1/admin/users/{operator_id}/status",
                json={"is_active": False},
                headers=_csrf_headers(user_client),
            ).status_code
            == 403
        )

        # Admin succeeds.
        assert _login(admin_client, email="admin@example.com").status_code == 200
        users_resp = admin_client.get("/api/v1/admin/users")
        assert users_resp.status_code == 200
        assert users_resp.json()["total"] == 2
        assert all("password_hash" not in u for u in users_resp.json()["users"])

        # Admin cannot deactivate self.
        admin_id = admin_client.get("/api/v1/auth/me").json()["id"]
        self_disable = admin_client.patch(
            f"/api/v1/admin/users/{admin_id}/status",
            json={"is_active": False},
            headers=_csrf_headers(admin_client),
        )
        assert self_disable.status_code == 400

        # Admin deactivates operator -> revokes operator's active session immediately.
        disable = admin_client.patch(
            f"/api/v1/admin/users/{operator_id}/status",
            json={"is_active": False},
            headers=_csrf_headers(admin_client),
        )
        assert disable.status_code == 200
        assert disable.json()["is_active"] is False
        assert user_client.get("/api/v1/auth/me").status_code == 401


def test_production_settings_reject_weak_secrets_and_insecure_cookies() -> None:
    from cryptography.fernet import Fernet

    valid_fernet = Fernet.generate_key().decode("ascii")
    with pytest.raises(ValueError):
        Settings(
            environment="production",
            jwt_secret_key="",
            mfa_encryption_key=valid_fernet,
            cookie_secure=True,
        )
    with pytest.raises(ValueError):
        Settings(
            environment="production",
            jwt_secret_key="change-me-super-long-placeholder-value-1234567890",
            mfa_encryption_key=valid_fernet,
            cookie_secure=True,
        )
    with pytest.raises(ValueError):
        Settings(
            environment="production",
            jwt_secret_key="x" * 48,
            mfa_encryption_key=valid_fernet,
            cookie_secure=False,
        )
    with pytest.raises(ValueError):
        Settings(
            environment="production",
            jwt_secret_key="x" * 48,
            mfa_encryption_key="",
            cookie_secure=True,
        )
