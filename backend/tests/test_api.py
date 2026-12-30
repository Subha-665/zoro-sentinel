"""Unit and integration tests for Phase 1 FastAPI foundation endpoints."""

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.database.session import build_engine, check_database_connection


def test_root_endpoint(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["service"] == "ZORO SENTINEL"
    assert data["tagline"] == "Detect. Defend. Protect."
    assert data["docs_url"] == "/docs"
    assert data["health_url"] == "/health"
    assert data["api_status_url"] == "/api/v1/status"
    assert "X-Request-ID" in response.headers
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"


def test_health_endpoint(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["service"] == "ZORO SENTINEL"
    assert data["database"]["connected"] is True
    assert data["database"]["backend"] == "sqlite"
    assert data["database"]["error"] is None


def test_api_v1_status_endpoint(client: TestClient) -> None:
    response = client.get("/api/v1/status")
    assert response.status_code == 200
    data = response.json()
    assert data["api_version"] == "v1"
    assert data["status"] == "operational"
    assert data["database"]["connected"] is True
    assert data["cors_origins_configured"] == 2
    assert isinstance(data["modules"], list)
    assert len(data["modules"]) == 8
    assert data["modules"][0]["phase"] == "Phase 1"
    assert data["modules"][0]["status"] == "ready"
    assert data["modules"][1]["phase"] == "Phase 2"
    assert data["modules"][1]["status"] == "ready"
    assert data["modules"][2]["phase"] == "Phase 3"
    assert data["modules"][2]["status"] == "ready"
    assert data["modules"][3]["phase"] == "Phase 4"
    assert data["modules"][3]["status"] == "ready"
    assert data["modules"][4]["phase"] == "Phase 5"
    assert data["modules"][4]["status"] == "ready"
    assert data["modules"][5]["phase"] == "Phase 6"
    assert data["modules"][5]["status"] == "ready"
    assert data["modules"][6]["phase"] == "Phase 7"
    assert data["modules"][6]["status"] == "ready"
    assert data["modules"][7]["phase"] == "Phase 8"
    assert data["modules"][7]["status"] == "ready"


def test_cors_allowed_origin(client: TestClient) -> None:
    response = client.get(
        "/api/v1/status", headers={"Origin": "http://localhost:5173"}
    )
    assert response.status_code == 200
    assert (
        response.headers.get("access-control-allow-origin")
        == "http://localhost:5173"
    )


def test_cors_disallowed_origin(client: TestClient) -> None:
    response = client.get(
        "/api/v1/status", headers={"Origin": "https://malicious.example"}
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") is None


def test_not_found_returns_structured_json(client: TestClient) -> None:
    response = client.get("/api/v1/does-not-exist")
    assert response.status_code == 404
    data = response.json()
    assert data["error"]["code"] == "http_error"
    assert data["error"]["status_code"] == 404
    assert "request_id" in data["error"]


def test_openapi_docs_available(client: TestClient) -> None:
    assert client.get("/docs").status_code == 200
    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    paths = openapi.json()["paths"]
    assert "/" in paths
    assert "/health" in paths
    assert "/api/v1/status" in paths


def test_database_backend_detection_without_exposing_credentials() -> None:
    pg_settings = Settings(
        database_url="postgresql+psycopg://demo_user:demo_pass@localhost:5432/zoro"
    )
    assert pg_settings.database_backend == "postgresql"
    assert "demo_pass" not in pg_settings.database_backend

    mem_settings = Settings(database_url="sqlite:///:memory:")
    mem_engine = build_engine(mem_settings)
    connected, error = check_database_connection(mem_engine)
    assert connected is True
    assert error is None
    mem_engine.dispose()


def test_production_cors_strips_wildcard() -> None:
    from cryptography.fernet import Fernet

    prod = Settings(
        environment="production",
        debug=False,
        cookie_secure=True,
        jwt_secret_key="a" * 48,
        mfa_encryption_key=Fernet.generate_key().decode("ascii"),
        cors_origins="*,https://app.example.com",
    )
    assert "*" not in prod.cors_origin_list
    assert prod.cors_origin_list == ["https://app.example.com"]
