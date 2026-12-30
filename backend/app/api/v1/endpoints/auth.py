"""Authentication and session management API endpoints (Phase 2 + Phase 3 telemetry)."""

from __future__ import annotations

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.logging import request_id_ctx
from app.database.session import SessionLocal, get_db
from app.realtime.manager import SecurityWebSocketManager
from app.schemas.auth import (
    AuthSessionResponse,
    LoginRequest,
    MessageResponse,
    RegisterRequest,
    RegisterResponse,
    SessionItem,
    SessionListResponse,
    UserPublic,
)
from app.security.cookies import (
    ACCESS_COOKIE_NAME,
    DEVICE_COOKIE_NAME,
    REFRESH_COOKIE_NAME,
    clear_auth_cookies,
    set_auth_cookies,
    set_device_cookie,
    set_mfa_challenge_cookie,
)
from app.security.dependencies import (
    AuthenticatedContext,
    get_auth_context,
    get_current_user,
    require_csrf,
)
from app.security.rate_limit import LoginRateLimiter
from app.security.tokens import decode_access_token
from app.services.activity_service import record_login_event
from app.services.audit_service import record_audit_log
from app.services.auth_service import (
    DuplicateAccountError,
    InvalidCredentialsError,
    InvalidRefreshTokenError,
    issue_login_session,
    list_active_sessions,
    logout_by_cookies,
    register_user,
    revoke_all_user_sessions,
    revoke_other_user_sessions,
    revoke_user_session,
    rotate_refresh_token,
    verify_credentials_for_login,
)
from app.services.device_service import generate_device_token
from app.services.ip_service import resolve_client_ip
from app.services.mfa_service import create_mfa_challenge, is_mfa_enabled

logger = logging.getLogger("zoro_sentinel.api.auth")

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _get_settings(request: Request) -> Settings:
    return getattr(request.app.state, "settings", None) or get_settings()


def _get_session_factory(request: Request) -> sessionmaker[Session]:
    return getattr(request.app.state, "session_factory", SessionLocal)


def _get_rate_limiter(request: Request) -> LoginRateLimiter:
    limiter: LoginRateLimiter | None = getattr(request.app.state, "login_rate_limiter", None)
    if limiter is None:
        settings = _get_settings(request)
        limiter = LoginRateLimiter(
            max_attempts=settings.login_rate_limit_max_attempts,
            window_seconds=settings.login_rate_limit_window_seconds,
        )
        request.app.state.login_rate_limiter = limiter
    return limiter


@router.post(
    "/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new standard user account",
)
async def register(
    payload: RegisterRequest,
    db: Session = Depends(get_db),
) -> RegisterResponse:
    """Create a new 'user' account. Public admin registration is forbidden."""
    try:
        user = register_user(
            db,
            full_name=payload.full_name,
            email=payload.email,
            password=payload.password,
        )
    except DuplicateAccountError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Unable to complete registration with the provided details. "
                "If you already have an account, please sign in."
            ),
        ) from exc

    return RegisterResponse(
        message="Account created successfully. You may now sign in.",
        user=UserPublic.model_validate(user),
    )


@router.post(
    "/login",
    response_model=AuthSessionResponse,
    summary="Authenticate and start an HttpOnly cookie session",
)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    """Authenticate with Argon2id, record telemetry, and issue HttpOnly cookies."""
    settings = _get_settings(request)
    session_factory = _get_session_factory(request)
    limiter = _get_rate_limiter(request)
    ip_info = resolve_client_ip(request, settings)
    user_agent = request.headers.get("User-Agent")
    existing_device_cookie = request.cookies.get(DEVICE_COOKIE_NAME)
    req_id = request_id_ctx.get()
    predictor = getattr(request.app.state, "anomaly_predictor", None)
    ws_manager: SecurityWebSocketManager | None = getattr(
        request.app.state, "ws_manager", None
    )

    allowed, retry_after = limiter.check(ip_info.ip_address, payload.email)
    if not allowed:
        record_login_event(
            session_factory,
            settings=settings,
            event_type="login",
            login_status="rate_limited",
            failure_reason="rate_limited",
            ip_address=ip_info.ip_address,
            raw_user_agent=user_agent,
            raw_device_token=existing_device_cookie,
            request_id=req_id,
            predictor=predictor,
            ws_manager=ws_manager,
        )
        logger.warning(
            "Login rate limit exceeded",
            extra={
                "extra_fields": {
                    "event": "login_rate_limited",
                    "client_ip": ip_info.ip_address,
                }
            },
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many authentication attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        user = verify_credentials_for_login(
            db,
            email=payload.email,
            password=payload.password,
        )
    except InvalidCredentialsError as exc:
        limiter.record_failure(ip_info.ip_address, payload.email)
        record_login_event(
            session_factory,
            settings=settings,
            event_type="login",
            login_status="failed",
            failure_reason=exc.reason,
            user_id=exc.user_id,
            ip_address=ip_info.ip_address,
            raw_user_agent=user_agent,
            raw_device_token=existing_device_cookie,
            request_id=req_id,
            predictor=predictor,
            ws_manager=ws_manager,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        ) from exc

    limiter.clear_pair(ip_info.ip_address, payload.email)

    # Phase 6: If MFA is enabled, issue ONLY a short-lived pending challenge cookie.
    # Never create an authenticated session or access/refresh cookies before MFA passes.
    if is_mfa_enabled(db, user_id=user.id):
        raw_challenge = create_mfa_challenge(db, user_id=user.id, settings=settings)
        set_mfa_challenge_cookie(
            response, challenge_token=raw_challenge, settings=settings
        )
        return AuthSessionResponse(
            message="MFA verification required.",
            user=None,
            expires_in=0,
            mfa_required=True,
        )

    bundle = issue_login_session(db, user=user, settings=settings)

    device_token = existing_device_cookie or generate_device_token()
    record_login_event(
        session_factory,
        settings=settings,
        event_type="login",
        login_status="success",
        user_id=bundle.user.id,
        ip_address=ip_info.ip_address,
        raw_user_agent=user_agent,
        raw_device_token=device_token,
        session_id=bundle.session.id,
        request_id=req_id,
        predictor=predictor,
        ws_manager=ws_manager,
    )

    set_auth_cookies(
        response,
        access_token=bundle.access_token,
        refresh_token=bundle.refresh_token,
        csrf_token=bundle.csrf_token,
        settings=settings,
    )
    if not existing_device_cookie:
        set_device_cookie(response, device_token=device_token, settings=settings)

    return AuthSessionResponse(
        message="Authentication successful.",
        user=UserPublic.model_validate(bundle.user),
        expires_in=bundle.expires_in,
    )


@router.post(
    "/refresh",
    response_model=AuthSessionResponse,
    dependencies=[Depends(require_csrf)],
    summary="Rotate refresh token and issue a fresh access cookie",
)
async def refresh_session(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    """Validate CSRF + refresh cookie, detect token reuse, and rotate tokens."""
    settings = _get_settings(request)
    raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME)
    session_factory = _get_session_factory(request)
    ws_manager: SecurityWebSocketManager | None = getattr(
        request.app.state, "ws_manager", None
    )

    try:
        bundle = rotate_refresh_token(
            db,
            raw_refresh_token=raw_refresh,
            settings=settings,
            session_factory=session_factory,
            ws_manager=ws_manager,
        )
    except InvalidRefreshTokenError as exc:
        clear_auth_cookies(response, settings)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired or invalid. Please sign in again.",
        ) from exc

    set_auth_cookies(
        response,
        access_token=bundle.access_token,
        refresh_token=bundle.refresh_token,
        csrf_token=bundle.csrf_token,
        settings=settings,
    )
    return AuthSessionResponse(
        message="Session refreshed.",
        user=UserPublic.model_validate(bundle.user),
        expires_in=bundle.expires_in,
    )


@router.post(
    "/logout",
    response_model=MessageResponse,
    dependencies=[Depends(require_csrf)],
    summary="Revoke the current session and clear authentication cookies",
)
async def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Revoke the active session family, log logout telemetry, and clear auth/CSRF cookies."""
    settings = _get_settings(request)
    session_factory = _get_session_factory(request)
    raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME)
    session_id: uuid.UUID | None = None
    user_id: uuid.UUID | None = None

    raw_access = request.cookies.get(ACCESS_COOKIE_NAME)
    if raw_access:
        claims = decode_access_token(raw_access, settings)
        if claims is not None:
            session_id = claims.session_id
            user_id = claims.user_id

    logout_by_cookies(db, raw_refresh_token=raw_refresh, session_id=session_id)

    ws_manager: SecurityWebSocketManager | None = getattr(
        request.app.state, "ws_manager", None
    )
    if ws_manager is not None and session_id is not None:
        await ws_manager.disconnect_session(session_id, reason="logout")

    ip_info = resolve_client_ip(request, settings)
    record_login_event(
        session_factory,
        settings=settings,
        event_type="logout",
        login_status="logout",
        user_id=user_id,
        ip_address=ip_info.ip_address,
        raw_user_agent=request.headers.get("User-Agent"),
        raw_device_token=request.cookies.get(DEVICE_COOKIE_NAME),
        session_id=session_id,
        request_id=request_id_ctx.get(),
        ws_manager=ws_manager,
    )

    clear_auth_cookies(response, settings)
    return MessageResponse(message="Logged out successfully.")


@router.get(
    "/me",
    response_model=UserPublic,
    summary="Get the authenticated user's profile",
)
async def get_me(current_user=Depends(get_current_user)) -> UserPublic:
    """Return safe profile details for the currently authenticated user."""
    return UserPublic.model_validate(current_user)


@router.get(
    "/sessions",
    response_model=SessionListResponse,
    summary="List active sessions for the authenticated user",
)
async def get_my_sessions(
    ctx: AuthenticatedContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> SessionListResponse:
    """List non-revoked, non-expired sessions owned by the current user."""
    rows = list_active_sessions(db, user_id=ctx.user.id)
    items = [
        SessionItem(
            id=row.id,
            created_at=row.created_at,
            expires_at=row.expires_at,
            is_current=row.id == ctx.session.id,
        )
        for row in rows
    ]
    return SessionListResponse(sessions=items, total=len(items))


@router.delete(
    "/sessions/other",
    response_model=MessageResponse,
    dependencies=[Depends(require_csrf)],
    summary="Revoke all other active sessions except the current one",
)
async def delete_other_sessions(
    request: Request,
    ctx: AuthenticatedContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Revoke every active session owned by the caller except the current family."""
    revoked_ids = revoke_other_user_sessions(
        db,
        user_id=ctx.user.id,
        keep_family_id=ctx.session.family_id,
    )
    settings = _get_settings(request)
    ws_manager: SecurityWebSocketManager | None = getattr(
        request.app.state, "ws_manager", None
    )
    if ws_manager is not None:
        for sid in revoked_ids:
            await ws_manager.disconnect_session(sid, reason="revoked_other_sessions")

    if revoked_ids:
        ip_info = resolve_client_ip(request, settings)
        record_login_event(
            _get_session_factory(request),
            settings=settings,
            event_type="session_revoked",
            login_status="revoked",
            user_id=ctx.user.id,
            ip_address=ip_info.ip_address,
            raw_user_agent=request.headers.get("User-Agent"),
            raw_device_token=request.cookies.get(DEVICE_COOKIE_NAME),
            session_id=ctx.session.id,
            request_id=request_id_ctx.get(),
            ws_manager=ws_manager,
        )

    record_audit_log(
        db,
        actor_user_id=ctx.user.id,
        action_type="sessions_revoked_other",
        target_resource=f"user:{ctx.user.id}",
        metadata={"revoked_count": len(revoked_ids)},
    )
    return MessageResponse(
        message=f"Revoked {len(revoked_ids)} other active session(s)."
    )


@router.delete(
    "/sessions/all",
    response_model=MessageResponse,
    dependencies=[Depends(require_csrf)],
    summary="Revoke all active sessions including the current session",
)
async def delete_all_sessions(
    request: Request,
    response: Response,
    ctx: AuthenticatedContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Revoke every active session owned by the caller and clear auth cookies."""
    count = revoke_all_user_sessions(db, user_id=ctx.user.id)
    settings = _get_settings(request)
    ws_manager: SecurityWebSocketManager | None = getattr(
        request.app.state, "ws_manager", None
    )
    if ws_manager is not None:
        await ws_manager.disconnect_user(ctx.user.id, reason="revoked_all_sessions")

    ip_info = resolve_client_ip(request, settings)
    record_login_event(
        _get_session_factory(request),
        settings=settings,
        event_type="session_revoked",
        login_status="revoked",
        user_id=ctx.user.id,
        ip_address=ip_info.ip_address,
        raw_user_agent=request.headers.get("User-Agent"),
        raw_device_token=request.cookies.get(DEVICE_COOKIE_NAME),
        session_id=ctx.session.id,
        request_id=request_id_ctx.get(),
        ws_manager=ws_manager,
    )
    record_audit_log(
        db,
        actor_user_id=ctx.user.id,
        action_type="sessions_revoked_all",
        target_resource=f"user:{ctx.user.id}",
        metadata={"revoked_count": count},
    )
    clear_auth_cookies(response, settings)
    return MessageResponse(message=f"Revoked {count} active session(s). Please sign in again.")


@router.delete(
    "/sessions/{session_id}",
    response_model=MessageResponse,
    dependencies=[Depends(require_csrf)],
    summary="Revoke a specific session belonging to the authenticated user",
)
async def delete_session(
    session_id: uuid.UUID,
    request: Request,
    response: Response,
    ctx: AuthenticatedContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Revoke a session owned by the caller; returns 404 for missing or foreign sessions."""
    revoked, family_id = revoke_user_session(
        db,
        user_id=ctx.user.id,
        session_id=session_id,
    )
    if not revoked:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active session not found.",
        )

    settings = _get_settings(request)
    ws_manager: SecurityWebSocketManager | None = getattr(
        request.app.state, "ws_manager", None
    )
    if ws_manager is not None:
        await ws_manager.disconnect_session(session_id, reason="session_revoked")

    ip_info = resolve_client_ip(request, settings)
    record_login_event(
        _get_session_factory(request),
        settings=settings,
        event_type="session_revoked",
        login_status="revoked",
        user_id=ctx.user.id,
        ip_address=ip_info.ip_address,
        raw_user_agent=request.headers.get("User-Agent"),
        raw_device_token=request.cookies.get(DEVICE_COOKIE_NAME),
        session_id=session_id,
        request_id=request_id_ctx.get(),
        ws_manager=ws_manager,
    )
    record_audit_log(
        db,
        actor_user_id=ctx.user.id,
        action_type="session_revoked",
        target_resource=f"session:{session_id}",
    )

    if family_id == ctx.session.family_id:
        clear_auth_cookies(response, settings)

    return MessageResponse(message="Session revoked successfully.")
