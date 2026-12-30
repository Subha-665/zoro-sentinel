"""Environment-driven application configuration using Pydantic Settings."""

from __future__ import annotations

import secrets
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_WEAK_SECRET_MARKERS = (
    "change-me",
    "changeme",
    "replace-me",
    "your_secret",
    "your-secret",
    "placeholder",
    "dev-secret",
    "default-secret",
    "insecure",
    "secret123",
    "password",
)


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = Field(default="ZORO SENTINEL")
    app_tagline: str = Field(default="Detect. Defend. Protect.")
    app_version: str = Field(default="0.8.0")
    app_phase: str = Field(default="Phase 8 - Final Hardening & Deployment Readiness")
    environment: Literal["development", "staging", "production", "test"] = Field(
        default="development"
    )
    debug: bool = Field(default=False)

    host: str = Field(default="127.0.0.1")
    port: int = Field(default=8000, ge=1, le=65535)

    api_v1_prefix: str = Field(default="/api/v1")

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO"
    )
    log_format: Literal["json", "text"] = Field(default="json")

    cors_origins: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173"
    )

    database_url: str = Field(default="sqlite:///./zoro_sentinel.db")
    sql_echo: bool = Field(default=False)

    # JWT & Session Security (Phase 2)
    jwt_secret_key: str = Field(default="")
    jwt_issuer: str = Field(default="zoro-sentinel")
    jwt_audience: str = Field(default="zoro-sentinel-api")
    access_token_expire_minutes: int = Field(default=15, ge=1, le=60)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=30)

    # Cookies (Secure must be True in production; False allowed only for localhost HTTP dev/test)
    cookie_secure: bool = Field(default=False)
    cookie_samesite: Literal["lax", "strict", "none"] = Field(default="lax")
    cookie_domain: str | None = Field(default=None)

    # Development in-memory login rate limiting
    login_rate_limit_max_attempts: int = Field(default=5, ge=1, le=100)
    login_rate_limit_window_seconds: int = Field(default=60, ge=10, le=3600)

    # Phase 3: Login Activity Monitoring & Telemetry
    trusted_proxies: str = Field(default="")
    device_hash_secret: str = Field(default="")
    geoip_db_path: str = Field(default="")
    telemetry_retention_days: int = Field(default=90, ge=1, le=3650)

    # Phase 6: Real-Time Security, Policy, Rate Limiting, Redis & MFA
    security_policy_mode: Literal[
        "MONITOR_ONLY",
        "NOTIFY",
        "STEP_UP_VERIFICATION",
        "ENFORCE_RATE_LIMITS",
    ] = Field(default="MONITOR_ONLY")
    alert_cooldown_minutes: int = Field(default=10, ge=1, le=1440)
    redis_url: str = Field(default="")
    ws_max_connections_per_user: int = Field(default=5, ge=1, le=50)
    ws_heartbeat_seconds: int = Field(default=25, ge=5, le=120)
    mfa_encryption_key: str = Field(default="")
    mfa_issuer: str = Field(default="ZORO SENTINEL")
    mfa_challenge_expire_minutes: int = Field(default=5, ge=1, le=15)
    rate_limit_max_buckets: int = Field(default=10000, ge=100, le=500000)

    # Phase 7: Optional Generative AI Analyst, Reports & ML Timeout Hardening
    gemini_api_key: str = Field(default="")
    gemini_model: str = Field(default="gemini-2.5-flash")
    ai_analyst_enabled: bool = Field(default=False)
    ai_request_timeout: float = Field(default=15.0, ge=2.0, le=60.0)
    ai_max_concurrency: int = Field(default=3, ge=1, le=20)
    ai_rate_limit_max_requests: int = Field(default=20, ge=1, le=200)
    ai_rate_limit_window_seconds: int = Field(default=60, ge=10, le=3600)
    ai_history_retention_days: int = Field(default=30, ge=1, le=365)
    report_rate_limit_max_requests: int = Field(default=10, ge=1, le=100)
    report_max_rows: int = Field(default=500, ge=10, le=5000)
    ml_prediction_timeout_seconds: float = Field(default=5.0, ge=0.5, le=30.0)

    # Phase 8: Production Hardening, Host Validation & Artifact Pinning
    allowed_hosts: str = Field(default="")
    enable_api_docs: bool = Field(default=True)
    expected_model_sha256: str = Field(default="")
    ml_max_in_flight: int = Field(default=4, ge=1, le=32)
    require_redis_in_production: bool = Field(default=False)

    # Single-Origin SPA Static Serving (used on Render single-service deployment)
    serve_frontend: bool = Field(default=False)
    frontend_dist_dir: str = Field(default="")

    @field_validator("api_v1_prefix")
    @classmethod
    def normalize_prefix(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith("/"):
            cleaned = f"/{cleaned}"
        return cleaned or "/api/v1"

    @field_validator("cookie_domain")
    @classmethod
    def normalize_cookie_domain(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @model_validator(mode="after")
    def validate_security_settings(self) -> Settings:
        secret = (self.jwt_secret_key or "").strip()
        lowered = secret.lower()

        if self.environment == "production":
            if not secret or len(secret) < 32:
                raise ValueError(
                    "JWT_SECRET_KEY must be set to a cryptographically strong value "
                    "of at least 32 characters in production."
                )
            if any(marker in lowered for marker in _WEAK_SECRET_MARKERS):
                raise ValueError(
                    "JWT_SECRET_KEY appears to be a default or weak placeholder. "
                    "Generate a strong random secret before running in production."
                )
            if not self.cookie_secure:
                raise ValueError(
                    "COOKIE_SECURE must be True in production environments."
                )
            if self.debug:
                raise ValueError("DEBUG must be False in production environments.")
            if not (self.mfa_encryption_key or "").strip():
                raise ValueError(
                    "MFA_ENCRYPTION_KEY must be set to a valid Fernet key in production."
                )
        else:
            if not secret:
                # Safe ephemeral CSPRNG fallback for local/test runs without a configured .env.
                self.jwt_secret_key = secrets.token_urlsafe(48)
            elif len(secret) < 32:
                raise ValueError(
                    "JWT_SECRET_KEY must be at least 32 characters long."
                )

        if self.cookie_samesite == "none" and not self.cookie_secure:
            raise ValueError("COOKIE_SAMESITE='none' requires COOKIE_SECURE=True.")

        return self

    @property
    def cors_origin_list(self) -> list[str]:
        """Parse comma-separated CORS origins safely, rejecting wildcards."""
        origins = [
            origin.strip().rstrip("/")
            for origin in self.cors_origins.split(",")
            if origin.strip() and origin.strip() != "*"
        ]
        if not origins:
            return ["http://localhost:5173", "http://127.0.0.1:5173"]
        return origins

    @property
    def trusted_proxy_list(self) -> list[str]:
        """Parse comma-separated trusted proxy IPs or CIDR ranges."""
        return [
            entry.strip()
            for entry in self.trusted_proxies.split(",")
            if entry.strip()
        ]

    @property
    def allowed_host_list(self) -> list[str]:
        """Parse comma-separated TrustedHostMiddleware allowlist."""
        return [
            entry.strip()
            for entry in self.allowed_hosts.split(",")
            if entry.strip()
        ]

    @property
    def docs_enabled(self) -> bool:
        """Restrict OpenAPI docs in production unless explicitly enabled."""
        if self.environment == "production":
            return bool(self.enable_api_docs and self.debug)
        return self.enable_api_docs

    @property
    def database_backend(self) -> str:
        """Return safe database dialect identifier without exposing credentials."""
        url_lower = self.database_url.lower()
        if url_lower.startswith("postgresql"):
            return "postgresql"
        if url_lower.startswith("sqlite"):
            return "sqlite"
        return url_lower.split(":", 1)[0] or "unknown"


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
