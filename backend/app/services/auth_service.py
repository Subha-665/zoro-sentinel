"""Authentication, rotating refresh-token session, and admin user services."""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.database.base import utc_now
from app.models.session import AuthSession
from app.models.user import User
from app.realtime.manager import SecurityWebSocketManager
from app.schemas.auth import normalize_email
from app.security.passwords import (
    hash_password,
    password_needs_rehash,
    verify_dummy_password,
    verify_password,
)
from app.security.tokens import (
    create_access_token,
    generate_csrf_token,
    generate_refresh_token,
    hash_refresh_token,
)
from app.services.alert_service import create_security_alert

logger = logging.getLogger("zoro_sentinel.auth")


class DuplicateAccountError(Exception):
    """Raised when registering an email that already exists."""


class InvalidCredentialsError(Exception):
    """Raised on invalid email/password or inactive account during login.

    `reason` and `user_id` are strictly for internal telemetry recording and must
    never be exposed to unauthenticated HTTP callers.
    """

    def __init__(
        self,
        *,
        reason: str = "invalid_password",
        user_id: uuid.UUID | None = None,
    ) -> None:
        super().__init__("Invalid credentials")
        self.reason = reason
        self.user_id = user_id


class InvalidRefreshTokenError(Exception):
    """Raised when a refresh token is missing, invalid, expired, or reused."""


@dataclass(frozen=True)
class IssuedSessionBundle:
    """Internal bundle containing newly minted cookies (never serialize raw tokens)."""

    user: User
    session: AuthSession
    access_token: str
    refresh_token: str
    csrf_token: str
    expires_in: int


def register_user(
    db: Session,
    *,
    full_name: str,
    email: str,
    password: str,
) -> User:
    """Register a new standard user account (never allows public admin assignment)."""
    normalized = normalize_email(email)
    # Hash before duplicate check to equalize work and reduce timing enumeration.
    hashed = hash_password(password)

    existing = db.query(User).filter(User.email == normalized).first()
    if existing is not None:
        raise DuplicateAccountError()

    now = utc_now()
    user = User(
        full_name=full_name,
        email=normalized,
        password_hash=hashed,
        role="user",
        is_active=True,
        created_at=now,
        updated_at=now,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise DuplicateAccountError() from exc

    db.refresh(user)
    logger.info(
        "Registered new user account",
        extra={"extra_fields": {"event": "user_registered", "user_id": str(user.id)}},
    )
    return user


def _mint_session_bundle(
    db: Session,
    *,
    user: User,
    settings: Settings,
    family_id: uuid.UUID | None = None,
    previous_session: AuthSession | None = None,
) -> IssuedSessionBundle:
    now = utc_now()
    raw_refresh = generate_refresh_token()
    refresh_hash = hash_refresh_token(raw_refresh)
    resolved_family = family_id or uuid.uuid4()
    expires_at = now + timedelta(days=settings.refresh_token_expire_days)

    new_session = AuthSession(
        id=uuid.uuid4(),
        family_id=resolved_family,
        user_id=user.id,
        refresh_token_hash=refresh_hash,
        created_at=now,
        expires_at=expires_at,
        revoked_at=None,
    )
    db.add(new_session)
    db.flush()

    if previous_session is not None:
        previous_session.revoked_at = now
        previous_session.replaced_by_session_id = new_session.id

    access_token, expires_in = create_access_token(
        user_id=user.id,
        session_id=new_session.id,
        role=user.role,
        settings=settings,
        now=now,
    )
    csrf_token = generate_csrf_token()
    db.commit()
    db.refresh(new_session)
    db.refresh(user)

    return IssuedSessionBundle(
        user=user,
        session=new_session,
        access_token=access_token,
        refresh_token=raw_refresh,
        csrf_token=csrf_token,
        expires_in=expires_in,
    )


def verify_credentials_for_login(
    db: Session,
    *,
    email: str,
    password: str,
) -> User:
    """Verify email/password and active status without minting a session yet."""
    normalized = normalize_email(email)
    user = db.query(User).filter(User.email == normalized).first()

    if user is None:
        verify_dummy_password(password)
        raise InvalidCredentialsError(reason="unknown_account", user_id=None)

    if not verify_password(password, user.password_hash):
        raise InvalidCredentialsError(reason="invalid_password", user_id=user.id)

    if not user.is_active:
        raise InvalidCredentialsError(reason="inactive_account", user_id=user.id)

    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
        db.commit()
        db.refresh(user)

    return user


def issue_login_session(
    db: Session,
    *,
    user: User,
    settings: Settings,
) -> IssuedSessionBundle:
    """Update last_login_at and issue a new authenticated session bundle."""
    now = utc_now()
    user.last_login_at = now
    user.updated_at = now
    bundle = _mint_session_bundle(db, user=user, settings=settings)
    logger.info(
        "User authenticated successfully",
        extra={
            "extra_fields": {
                "event": "user_login_success",
                "user_id": str(user.id),
                "session_id": str(bundle.session.id),
            }
        },
    )
    return bundle


def authenticate_user(
    db: Session,
    *,
    email: str,
    password: str,
    settings: Settings,
) -> IssuedSessionBundle:
    """Verify credentials with Argon2id, update last_login_at, and open a new session."""
    user = verify_credentials_for_login(db, email=email, password=password)
    return issue_login_session(db, user=user, settings=settings)


def revoke_session_family(db: Session, *, family_id: uuid.UUID) -> int:
    """Revoke all active session links in the specified family."""
    now = utc_now()
    count = (
        db.query(AuthSession)
        .filter(
            AuthSession.family_id == family_id,
            AuthSession.revoked_at.is_(None),
        )
        .update({AuthSession.revoked_at: now}, synchronize_session=False)
    )
    db.commit()
    return int(count)


def revoke_all_user_sessions(db: Session, *, user_id: uuid.UUID) -> int:
    """Revoke all active sessions belonging to a user (e.g., on deactivation)."""
    now = utc_now()
    count = (
        db.query(AuthSession)
        .filter(
            AuthSession.user_id == user_id,
            AuthSession.revoked_at.is_(None),
        )
        .update({AuthSession.revoked_at: now}, synchronize_session=False)
    )
    db.commit()
    return int(count)


def revoke_other_user_sessions(
    db: Session,
    *,
    user_id: uuid.UUID,
    keep_family_id: uuid.UUID,
) -> list[uuid.UUID]:
    """Revoke all active sessions for a user except the current session family."""
    rows = (
        db.query(AuthSession.id)
        .filter(
            AuthSession.user_id == user_id,
            AuthSession.family_id != keep_family_id,
            AuthSession.revoked_at.is_(None),
        )
        .all()
    )
    revoked_ids = [row[0] for row in rows]
    if not revoked_ids:
        return []
    now = utc_now()
    (
        db.query(AuthSession)
        .filter(AuthSession.id.in_(revoked_ids))
        .update({AuthSession.revoked_at: now}, synchronize_session=False)
    )
    db.commit()
    return revoked_ids


def rotate_refresh_token(
    db: Session,
    *,
    raw_refresh_token: str | None,
    settings: Settings,
    session_factory: sessionmaker[Session] | None = None,
    ws_manager: SecurityWebSocketManager | None = None,
) -> IssuedSessionBundle:
    """Rotate a valid refresh token or revoke the entire family on reuse detection."""
    if not raw_refresh_token:
        raise InvalidRefreshTokenError()

    token_hash = hash_refresh_token(raw_refresh_token)
    session_row = (
        db.query(AuthSession)
        .filter(AuthSession.refresh_token_hash == token_hash)
        .first()
    )
    if session_row is None:
        raise InvalidRefreshTokenError()

    # Reuse detection: if an already-revoked token is replayed, revoke the entire family.
    if session_row.revoked_at is not None:
        revoked_count = revoke_session_family(db, family_id=session_row.family_id)
        logger.warning(
            "Refresh token reuse detected; revoked session family",
            extra={
                "extra_fields": {
                    "event": "refresh_token_reuse_detected",
                    "user_id": str(session_row.user_id),
                    "family_id": str(session_row.family_id),
                    "revoked_count": revoked_count,
                }
            },
        )
        if session_factory is not None:
            create_security_alert(
                session_factory,
                settings=settings,
                alert_type="refresh_token_reuse_detected",
                severity="high",
                title="Refresh Token Reuse Detected",
                description=(
                    "A previously rotated refresh token was replayed. The entire session "
                    "family has been revoked as a precaution. Please sign in again."
                ),
                user_id=session_row.user_id,
                reason_codes=["refresh_token_reuse"],
                dedup_scope=f"family:{session_row.family_id}",
                ws_manager=ws_manager,
            )
        raise InvalidRefreshTokenError()

    now = utc_now()
    if session_row.expires_at <= now:
        session_row.revoked_at = now
        db.commit()
        raise InvalidRefreshTokenError()

    user = db.query(User).filter(User.id == session_row.user_id).first()
    if user is None or not user.is_active:
        revoke_session_family(db, family_id=session_row.family_id)
        raise InvalidRefreshTokenError()

    # Atomic compare-and-revoke guard prevents concurrent double-rotation races.
    claimed = (
        db.query(AuthSession)
        .filter(
            AuthSession.id == session_row.id,
            AuthSession.revoked_at.is_(None),
        )
        .update({AuthSession.revoked_at: now}, synchronize_session=False)
    )
    if int(claimed) != 1:
        db.rollback()
        revoke_session_family(db, family_id=session_row.family_id)
        raise InvalidRefreshTokenError()

    session_row.revoked_at = now
    return _mint_session_bundle(
        db,
        user=user,
        settings=settings,
        family_id=session_row.family_id,
        previous_session=session_row,
    )


def list_active_sessions(
    db: Session, *, user_id: uuid.UUID
) -> list[AuthSession]:
    """Return active (non-revoked, non-expired) sessions ordered newest first."""
    now = utc_now()
    return (
        db.query(AuthSession)
        .filter(
            AuthSession.user_id == user_id,
            AuthSession.revoked_at.is_(None),
            AuthSession.expires_at > now,
        )
        .order_by(AuthSession.created_at.desc())
        .all()
    )


def revoke_user_session(
    db: Session,
    *,
    user_id: uuid.UUID,
    session_id: uuid.UUID,
) -> tuple[bool, uuid.UUID | None]:
    """Revoke a session family only if owned by user_id. Returns (revoked, family_id)."""
    target = (
        db.query(AuthSession)
        .filter(
            AuthSession.id == session_id,
            AuthSession.user_id == user_id,
            AuthSession.revoked_at.is_(None),
        )
        .first()
    )
    if target is None:
        return False, None

    family_id = target.family_id
    revoke_session_family(db, family_id=family_id)
    logger.info(
        "User revoked session family",
        extra={
            "extra_fields": {
                "event": "session_revoked",
                "user_id": str(user_id),
                "session_id": str(session_id),
            }
        },
    )
    return True, family_id


def logout_by_cookies(
    db: Session,
    *,
    raw_refresh_token: str | None,
    session_id: uuid.UUID | None = None,
) -> None:
    """Revoke the active session family during logout."""
    if raw_refresh_token:
        token_hash = hash_refresh_token(raw_refresh_token)
        row = (
            db.query(AuthSession)
            .filter(AuthSession.refresh_token_hash == token_hash)
            .first()
        )
        if row is not None:
            revoke_session_family(db, family_id=row.family_id)
            return

    if session_id is not None:
        row = db.query(AuthSession).filter(AuthSession.id == session_id).first()
        if row is not None:
            revoke_session_family(db, family_id=row.family_id)
