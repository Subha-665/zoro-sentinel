"""CSRF double-submit cookie and Origin header verification."""

from __future__ import annotations

import hmac
from urllib.parse import urlparse

from fastapi import HTTPException, Request, status

from app.core.config import Settings, get_settings
from app.security.cookies import CSRF_COOKIE_NAME, CSRF_HEADER_NAME


def _extract_origin(url: str) -> str:
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}".rstrip("/")


def verify_csrf(request: Request) -> None:
    """Enforce CSRF double-submit token and Origin allowlist on state-changing requests."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()

    # Validate Origin / Referer against trusted origins when browser provides them.
    origin_header = request.headers.get("Origin")
    referer_header = request.headers.get("Referer")
    allowed = set(settings.cors_origin_list)

    if origin_header:
        normalized_origin = origin_header.rstrip("/")
        if normalized_origin not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-site request origin is not permitted.",
            )
    elif referer_header:
        referer_origin = _extract_origin(referer_header)
        if referer_origin and referer_origin not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-site request referer is not permitted.",
            )

    cookie_token = request.cookies.get(CSRF_COOKIE_NAME, "")
    header_token = request.headers.get(CSRF_HEADER_NAME, "")

    if (
        not cookie_token
        or not header_token
        or not hmac.compare_digest(cookie_token, header_token)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing or invalid CSRF protection token.",
        )
