"""FastAPI authentication and role-based authorization dependencies."""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.database.base import utc_now
from app.database.session import get_db
from app.models.session import AuthSession
from app.models.user import User
from app.security.cookies import ACCESS_COOKIE_NAME
from app.security.csrf import verify_csrf
from app.security.tokens import decode_access_token


@dataclass(frozen=True)
class AuthenticatedContext:
    """Validated user and active session context attached to a request."""

    user: User
    session: AuthSession


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required.",
    )


def get_auth_context(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthenticatedContext:
    """Authenticate request via HttpOnly access JWT and verify active session & user."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    raw_token = request.cookies.get(ACCESS_COOKIE_NAME)
    if not raw_token:
        raise _unauthorized()

    claims = decode_access_token(raw_token, settings)
    if claims is None:
        raise _unauthorized()

    auth_session = (
        db.query(AuthSession)
        .filter(
            AuthSession.id == claims.session_id,
            AuthSession.user_id == claims.user_id,
        )
        .first()
    )
    now = utc_now()
    if (
        auth_session is None
        or auth_session.revoked_at is not None
        or auth_session.expires_at <= now
    ):
        raise _unauthorized()

    user = db.query(User).filter(User.id == claims.user_id).first()
    if user is None or not user.is_active:
        raise _unauthorized()

    # Keep role check authoritative from database rather than stale token claims.
    if user.role != claims.role:
        raise _unauthorized()

    return AuthenticatedContext(user=user, session=auth_session)


def get_current_user(
    ctx: AuthenticatedContext = Depends(get_auth_context),
) -> User:
    """Return the authenticated active User."""
    return ctx.user


def require_admin(
    current_user: User = Depends(get_current_user),
) -> User:
    """Enforce administrator RBAC on protected admin routes."""
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return current_user


def require_csrf(request: Request) -> None:
    """Dependency wrapper enforcing CSRF double-submit verification."""
    verify_csrf(request)
