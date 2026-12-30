"""Automated tests for Phase 5 read-only dashboard analytics and system health endpoints."""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient

from app.database.base import utc_now
from app.models.activity import LoginEvent
from app.models.user import User
from app.security.passwords import hash_password

STRONG_PASSWORD = "Titanium!Dash5#2026-Test"


def _seed_admin(app_instance, email: str = "dashadmin@example.com") -> User:
    db = app_instance.state.session_factory()
    try:
        now = utc_now()
        admin = User(
            full_name="Dash Admin",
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


def test_admin_overview_and_system_health_authorization(app_instance) -> None:
    _seed_admin(app_instance)

    with TestClient(app_instance) as user_c, TestClient(app_instance) as admin_c:
        assert user_c.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Standard Operator",
                "email": "std5@example.com",
                "password": STRONG_PASSWORD,
                "confirm_password": STRONG_PASSWORD,
            },
        ).status_code == 201
        assert user_c.post(
            "/api/v1/auth/login",
            json={"email": "std5@example.com", "password": STRONG_PASSWORD},
        ).status_code == 200

        # Normal user denied from admin overview and system health.
        assert user_c.get("/api/v1/admin/overview").status_code == 403
        assert user_c.get("/api/v1/admin/system/health").status_code == 403

        # Admin succeeds and receives safe non-secret payloads.
        assert admin_c.post(
            "/api/v1/auth/login",
            json={"email": "dashadmin@example.com", "password": STRONG_PASSWORD},
        ).status_code == 200

        ov = admin_c.get("/api/v1/admin/overview")
        assert ov.status_code == 200
        assert ov.json() == {
            "total_users": 2,
            "active_users": 2,
            "inactive_users": 0,
            "admin_count": 1,
        }

        sh = admin_c.get("/api/v1/admin/system/health")
        assert sh.status_code == 200
        body = sh.json()
        assert body["api_status"] == "operational"
        assert body["database"]["connected"] is True
        assert body["telemetry"]["total_login_events"] >= 2
        assert "jwt_secret_key" not in str(body).lower()
        assert "password" not in str(body).lower()


def test_activity_summary_histograms_and_custom_date_range(app_instance) -> None:
    with TestClient(app_instance) as c:
        assert c.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Range Tester",
                "email": "range5@example.com",
                "password": STRONG_PASSWORD,
                "confirm_password": STRONG_PASSWORD,
            },
        ).status_code == 201
        assert c.post(
            "/api/v1/auth/login",
            json={"email": "range5@example.com", "password": STRONG_PASSWORD},
        ).status_code == 200

        # Insert one old event 20 days ago belonging to this user.
        me_id = c.get("/api/v1/auth/me").json()["id"]
        db = app_instance.state.session_factory()
        try:
            import uuid
            old_ts = utc_now() - timedelta(days=20)
            db.add(
                LoginEvent(
                    user_id=uuid.UUID(me_id),
                    event_type="login",
                    login_status="failed",
                    ip_address="127.0.0.1",
                    user_agent="Test",
                    browser="Firefox",
                    browser_version="130",
                    operating_system="Linux",
                    device_type="desktop",
                    login_hour_utc=old_ts.hour,
                    created_at=old_ts,
                )
            )
            db.commit()
        finally:
            db.close()

        # 30-day summary sees both events and populates 24 hour buckets + 7 day buckets.
        s30 = c.get("/api/v1/activity/me/summary?days=30")
        assert s30.status_code == 200
        d30 = s30.json()
        assert d30["total_attempts"] == 2
        assert len(d30["hour_distribution"]) == 24
        assert len(d30["day_of_week_distribution"]) == 7
        assert sum(b["count"] for b in d30["hour_distribution"]) == 2
        assert sum(b["count"] for b in d30["day_of_week_distribution"]) == 2

        # 7-day summary excludes the 20-day-old event.
        s7 = c.get("/api/v1/activity/me/summary?days=7")
        assert s7.status_code == 200
        assert s7.json()["total_attempts"] == 1

        # Custom start_date/end_date targeting only the older window returns 1 failed event.
        start_old = (utc_now() - timedelta(days=25)).isoformat()
        end_old = (utc_now() - timedelta(days=15)).isoformat()
        sc = c.get(
            "/api/v1/activity/me/summary",
            params={"start_date": start_old, "end_date": end_old},
        )
        assert sc.status_code == 200
        assert sc.json()["total_attempts"] == 1
        assert sc.json()["failed_logins"] == 1
