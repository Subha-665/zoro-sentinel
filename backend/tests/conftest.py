"""Pytest fixtures for Phase 1 & Phase 2 backend tests."""

import secrets

from cryptography.fernet import Fernet
import pytest
from fastapi.testclient import TestClient

import app.models  # noqa: F401
from app.core.config import Settings
from app.database.base import Base
from app.main import create_app


@pytest.fixture()
def test_settings() -> Settings:
    return Settings(
        environment="test",
        debug=False,
        log_level="WARNING",
        log_format="text",
        database_url="sqlite:///:memory:",
        cors_origins="http://localhost:5173,http://127.0.0.1:5173",
        jwt_secret_key=secrets.token_urlsafe(48),
        mfa_encryption_key=Fernet.generate_key().decode("ascii"),
        cookie_secure=False,
        login_rate_limit_max_attempts=5,
        login_rate_limit_window_seconds=60,
    )


@pytest.fixture()
def app_instance(test_settings: Settings):
    app = create_app(custom_settings=test_settings)
    Base.metadata.create_all(bind=app.state.db_engine)
    yield app
    Base.metadata.drop_all(bind=app.state.db_engine)


@pytest.fixture()
def client(app_instance) -> TestClient:
    """Provide a FastAPI TestClient configured for isolated testing."""
    with TestClient(app_instance) as test_client:
        yield test_client
