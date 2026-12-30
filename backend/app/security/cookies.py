"""HttpOnly authentication cookie and CSRF cookie helpers."""

from __future__ import annotations

from fastapi import Response

from app.core.config import Settings

ACCESS_COOKIE_NAME = "zs_access_token"
REFRESH_COOKIE_NAME = "zs_refresh_token"
CSRF_COOKIE_NAME = "zs_csrf_token"
DEVICE_COOKIE_NAME = "zs_device_id"
MFA_CHALLENGE_COOKIE_NAME = "zs_mfa_challenge"
CSRF_HEADER_NAME = "X-CSRF-Token"

REFRESH_COOKIE_PATH = "/api/v1/auth"
DEVICE_COOKIE_MAX_AGE = 180 * 86400  # 180 days


def set_auth_cookies(
    response: Response,
    *,
    access_token: str,
    refresh_token: str,
    csrf_token: str,
    settings: Settings,
) -> None:
    """Attach HttpOnly access/refresh cookies and readable CSRF double-submit cookie."""
    access_max_age = settings.access_token_expire_minutes * 60
    refresh_max_age = settings.refresh_token_expire_days * 86400
    common = {
        "secure": settings.cookie_secure,
        "samesite": settings.cookie_samesite,
        "domain": settings.cookie_domain,
    }

    response.set_cookie(
        key=ACCESS_COOKIE_NAME,
        value=access_token,
        httponly=True,
        max_age=access_max_age,
        path="/",
        **common,
    )
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=refresh_token,
        httponly=True,
        max_age=refresh_max_age,
        path=REFRESH_COOKIE_PATH,
        **common,
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        max_age=refresh_max_age,
        path="/",
        **common,
    )
    # Non-secret CSRF token echoed in header for cross-origin SPA memory sync.
    response.headers[CSRF_HEADER_NAME] = csrf_token


def clear_auth_cookies(response: Response, settings: Settings) -> None:
    """Clear all authentication and CSRF cookies with matching attributes."""
    common = {
        "secure": settings.cookie_secure,
        "samesite": settings.cookie_samesite,
        "domain": settings.cookie_domain,
    }
    response.delete_cookie(key=ACCESS_COOKIE_NAME, path="/", httponly=True, **common)
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME, path=REFRESH_COOKIE_PATH, httponly=True, **common
    )
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/", httponly=False, **common)


def set_device_cookie(
    response: Response,
    *,
    device_token: str,
    settings: Settings,
) -> None:
    """Set a random first-party HttpOnly advisory device cookie (never raw-stored in DB)."""
    response.set_cookie(
        key=DEVICE_COOKIE_NAME,
        value=device_token,
        httponly=True,
        max_age=DEVICE_COOKIE_MAX_AGE,
        path="/",
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        domain=settings.cookie_domain,
    )


def set_mfa_challenge_cookie(
    response: Response,
    *,
    challenge_token: str,
    settings: Settings,
) -> None:
    """Set a short-lived HttpOnly pending MFA challenge cookie scoped to /api/v1/auth."""
    response.set_cookie(
        key=MFA_CHALLENGE_COOKIE_NAME,
        value=challenge_token,
        httponly=True,
        max_age=settings.mfa_challenge_expire_minutes * 60,
        path=REFRESH_COOKIE_PATH,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        domain=settings.cookie_domain,
    )


def clear_mfa_challenge_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=MFA_CHALLENGE_COOKIE_NAME,
        path=REFRESH_COOKIE_PATH,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        domain=settings.cookie_domain,
    )
