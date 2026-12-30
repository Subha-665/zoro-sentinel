"""Shared Pydantic schemas for Phase 1 foundation endpoints."""

from pydantic import BaseModel, Field


class RootResponse(BaseModel):
    """Response schema for GET /."""

    service: str
    tagline: str
    version: str
    phase: str
    environment: str
    docs_url: str
    health_url: str
    api_status_url: str


class DatabaseHealth(BaseModel):
    """Safe database status metadata without sensitive connection details."""

    backend: str = Field(description="Active SQLAlchemy dialect (sqlite or postgresql).")
    connected: bool
    error: str | None = None


class HealthResponse(BaseModel):
    """Response schema for GET /health."""

    status: str = Field(description="Overall health state: ok or degraded.")
    service: str
    version: str
    environment: str
    timestamp: str
    database: DatabaseHealth


class ModuleStatus(BaseModel):
    """Phase readiness entry for planned ZORO SENTINEL subsystems."""

    name: str
    phase: str
    status: str


class ApiStatusResponse(BaseModel):
    """Response schema for GET /api/v1/status."""

    service: str
    tagline: str
    api_version: str
    app_version: str
    phase: str
    environment: str
    status: str
    uptime_seconds: float
    timestamp: str
    database: DatabaseHealth
    cors_origins_configured: int
    modules: list[ModuleStatus]
