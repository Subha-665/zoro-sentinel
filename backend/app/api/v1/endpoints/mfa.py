"""Optional TOTP MFA endpoints (enroll, confirm, verify login challenge, disable, regen)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.logging import request_id_ctx
from app.database.base import utc_now
from app.database.session import SessionLocal, get_db
from app.models.user import User
from app.schemas.auth import AuthSessionResponse, MessageResponse, UserPublic
from app.schemas.realtime import (
    MfaCodeRequest,
    MfaEnrollResponse,
    MfaRecoveryCodesResponse,
    MfaStatusResponse,
)
from app.security.cookies import (
    DEVICE_COOKIE_NAME,
    MFA_CHALLENGE_COOKIE_NAME,
    clear_mfa_challenge_cookie,
    set_auth_cookies,
    set_device_cookie,
)
from app.security.dependencies import get_current_user, require_csrf
from app.services.activity_service import record_login_event
from app.services.audit_service import record_audit_log
from app.services.auth_service import _mint_session_bundle
from app.services.device_service import generate_device_token
from app.services.ip_service import resolve_client_ip
from app.services.mfa_service import (
    confirm_mfa_enrollment,
    disable_mfa,
    get_mfa_status,
    regenerate_recovery_codes,
    start_mfa_enrollment,
    verify_and_consume_mfa_challenge,
)

mfa_router = APIRouter(prefix="/auth/mfa", tags=["MFA (TOTP)"])


def _get_settings(request: Request) -> Settings:
    return getattr(request.app.state, "settings", None) or get_settings()


def _get_session_factory(request: Request) -> sessionmaker[Session]:
    return getattr(request.app.state, "session_factory", SessionLocal)


@mfa_router.get(
    "/status",
    response_model=MfaStatusResponse,
    summary="Get MFA enrollment status for the authenticated user",
)
async def mfa_status(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MfaStatusResponse:
    enabled, remaining, enrolled_at = get_mfa_status(db, user_id=current_user.id)
    return MfaStatusResponse(
        enabled=enabled,
        recovery_codes_remaining=remaining,
        enrolled_at=enrolled_at,  # type: ignore[arg-type]
    )


@mfa_router.post(
    "/enroll",
    response_model=MfaEnrollResponse,
    dependencies=[Depends(require_csrf)],
    summary="Begin TOTP MFA enrollment (returns local SVG QR code once)",
)
async def mfa_enroll(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MfaEnrollResponse:
    settings = _get_settings(request)
    try:
        secret, uri, qr_svg = start_mfa_enrollment(
            db,
            user_id=current_user.id,
            user_email=current_user.email,
            settings=settings,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        action_type="mfa_enrollment_started",
        target_resource=f"user:{current_user.id}",
    )
    return MfaEnrollResponse(secret=secret, provisioning_uri=uri, qr_code_svg=qr_svg)


@mfa_router.post(
    "/confirm",
    response_model=MfaRecoveryCodesResponse,
    dependencies=[Depends(require_csrf)],
    summary="Confirm TOTP enrollment and issue one-time recovery codes",
)
async def mfa_confirm(
    payload: MfaCodeRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MfaRecoveryCodesResponse:
    settings = _get_settings(request)
    codes = confirm_mfa_enrollment(
        db,
        user_id=current_user.id,
        code=payload.code,
        settings=settings,
    )
    if codes is None:
        record_audit_log(
            db,
            actor_user_id=current_user.id,
            action_type="mfa_enrollment_confirm",
            target_resource=f"user:{current_user.id}",
            outcome="failure",
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code or no pending enrollment.",
        )

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        action_type="mfa_enabled",
        target_resource=f"user:{current_user.id}",
    )
    return MfaRecoveryCodesResponse(
        message="MFA enabled successfully.",
        recovery_codes=codes,
    )


@mfa_router.post(
    "/verify",
    response_model=AuthSessionResponse,
    summary="Verify pending MFA login challenge and issue HttpOnly session cookies",
)
async def mfa_verify_login(
    payload: MfaCodeRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    settings = _get_settings(request)
    raw_challenge = request.cookies.get(MFA_CHALLENGE_COOKIE_NAME)
    user_id, result = verify_and_consume_mfa_challenge(
        db,
        raw_challenge_token=raw_challenge,
        code=payload.code,
        settings=settings,
    )
    if user_id is None:
        if result in ("challenge_expired", "too_many_attempts", "missing_challenge"):
            err_resp = JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={
                    "error": {
                        "code": "http_error",
                        "message": "Invalid or expired verification challenge.",
                        "status_code": 401,
                        "request_id": request_id_ctx.get(),
                    }
                },
            )
            clear_mfa_challenge_cookie(err_resp, settings)
            return err_resp  # type: ignore[return-value]
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired verification challenge.",
        )

    user = db.query(User).filter(User.id == user_id).first()
    if user is None or not user.is_active:
        err_resp = JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={
                "error": {
                    "code": "http_error",
                    "message": "Authentication failed.",
                    "status_code": 401,
                    "request_id": request_id_ctx.get(),
                }
            },
        )
        clear_mfa_challenge_cookie(err_resp, settings)
        return err_resp  # type: ignore[return-value]

    now = utc_now()
    user.last_login_at = now
    user.updated_at = now
    bundle = _mint_session_bundle(db, user=user, settings=settings)

    clear_mfa_challenge_cookie(response, settings)
    set_auth_cookies(
        response,
        access_token=bundle.access_token,
        refresh_token=bundle.refresh_token,
        csrf_token=bundle.csrf_token,
        settings=settings,
    )

    existing_device_cookie = request.cookies.get(DEVICE_COOKIE_NAME)
    device_token = existing_device_cookie or generate_device_token()
    if not existing_device_cookie:
        set_device_cookie(response, device_token=device_token, settings=settings)

    ip_info = resolve_client_ip(request, settings)
    record_login_event(
        _get_session_factory(request),
        settings=settings,
        event_type="login",
        login_status="success",
        user_id=user.id,
        ip_address=ip_info.ip_address,
        raw_user_agent=request.headers.get("User-Agent"),
        raw_device_token=device_token,
        session_id=bundle.session.id,
        request_id=request_id_ctx.get(),
        predictor=getattr(request.app.state, "anomaly_predictor", None),
        ws_manager=getattr(request.app.state, "ws_manager", None),
    )

    record_audit_log(
        db,
        actor_user_id=user.id,
        action_type="mfa_login_verified",
        target_resource=f"user:{user.id}",
        metadata={"method": result},
    )

    return AuthSessionResponse(
        message="Authentication successful.",
        user=UserPublic.model_validate(bundle.user),
        expires_in=bundle.expires_in,
    )


@mfa_router.post(
    "/disable",
    response_model=MessageResponse,
    dependencies=[Depends(require_csrf)],
    summary="Disable MFA after verifying TOTP or unused recovery code",
)
async def mfa_disable(
    payload: MfaCodeRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    ok = disable_mfa(
        db,
        user_id=current_user.id,
        code=payload.code,
        settings=_get_settings(request),
    )
    if not ok:
        record_audit_log(
            db,
            actor_user_id=current_user.id,
            action_type="mfa_disable_attempt",
            target_resource=f"user:{current_user.id}",
            outcome="failure",
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code.",
        )

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        action_type="mfa_disabled",
        target_resource=f"user:{current_user.id}",
    )
    return MessageResponse(message="MFA has been disabled.")


@mfa_router.post(
    "/recovery-codes",
    response_model=MfaRecoveryCodesResponse,
    dependencies=[Depends(require_csrf)],
    summary="Regenerate recovery codes (invalidates previous codes)",
)
async def mfa_regenerate_codes(
    payload: MfaCodeRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MfaRecoveryCodesResponse:
    codes = regenerate_recovery_codes(
        db,
        user_id=current_user.id,
        code=payload.code,
        settings=_get_settings(request),
    )
    if codes is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code or MFA not enabled.",
        )

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        action_type="mfa_recovery_codes_regenerated",
        target_resource=f"user:{current_user.id}",
    )
    return MfaRecoveryCodesResponse(
        message="Recovery codes regenerated. Previous codes are now invalid.",
        recovery_codes=codes,
    )
