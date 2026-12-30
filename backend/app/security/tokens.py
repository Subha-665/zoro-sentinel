"""JWT access-token creation/verification and opaque refresh-token utilities."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from jwt import InvalidTokenError

from app.core.config import Settings

ACCESS_TOKEN_TYPE = "access"
JWT_ALGORITHM = "HS256"


@dataclass(frozen=True)
class AccessTokenClaims:
    """Validated claims extracted from an access JWT."""

    user_id: uuid.UUID
    session_id: uuid.UUID
    jti: str
    role: str
    issued_at: datetime
    expires_at: datetime


def create_access_token(
    *,
    user_id: uuid.UUID,
    session_id: uuid.UUID,
    role: str,
    settings: Settings,
    now: datetime | None = None,
) -> tuple[str, int]:
    """Mint a short-lived signed JWT access token and return (token, expires_in_seconds)."""
    issued = now or datetime.now(timezone.utc)
    expires_in = settings.access_token_expire_minutes * 60
    expires = issued + timedelta(seconds=expires_in)

    payload = {
        "sub": str(user_id),
        "sid": str(session_id),
        "jti": str(uuid.uuid4()),
        "typ": ACCESS_TOKEN_TYPE,
        "role": role,
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": int(issued.timestamp()),
        "nbf": int(issued.timestamp()),
        "exp": int(expires.timestamp()),
    }

    encoded = jwt.encode(payload, settings.jwt_secret_key, algorithm=JWT_ALGORITHM)
    return encoded, expires_in


def decode_access_token(token: str, settings: Settings) -> AccessTokenClaims | None:
    """Strictly validate signature, exp, nbf, iat, iss, aud, typ, sub, sid, and jti."""
    if not token:
        return None
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[JWT_ALGORITHM],
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
            options={
                "require": ["sub", "sid", "jti", "typ", "iss", "aud", "iat", "nbf", "exp"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_nbf": True,
                "verify_iat": True,
                "verify_iss": True,
                "verify_aud": True,
            },
        )
        if payload.get("typ") != ACCESS_TOKEN_TYPE:
            return None
        user_id = uuid.UUID(str(payload["sub"]))
        session_id = uuid.UUID(str(payload["sid"]))
        jti = str(payload["jti"])
        role = str(payload.get("role", ""))
        if role not in ("user", "admin") or not jti:
            return None
        return AccessTokenClaims(
            user_id=user_id,
            session_id=session_id,
            jti=jti,
            role=role,
            issued_at=datetime.fromtimestamp(int(payload["iat"]), tz=timezone.utc),
            expires_at=datetime.fromtimestamp(int(payload["exp"]), tz=timezone.utc),
        )
    except (InvalidTokenError, ValueError, TypeError, KeyError):
        return None


def generate_refresh_token() -> str:
    """Generate a high-entropy 384-bit CSPRNG opaque refresh token."""
    return secrets.token_urlsafe(48)


def hash_refresh_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of a high-entropy opaque refresh token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_csrf_token() -> str:
    """Generate a cryptographically random CSRF double-submit token."""
    return secrets.token_urlsafe(32)
