"""Optional TOTP MFA service with Fernet-encrypted secrets, replay prevention & recovery codes."""

from __future__ import annotations

import base64
import hashlib
import io
import secrets
import uuid
from datetime import timedelta

import pyotp
import qrcode
import qrcode.image.svg
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.database.base import utc_now
from app.models.realtime import MfaChallenge, MfaRecoveryCode, UserMfaConfig
from app.security.crypto import decrypt_secret, encrypt_secret

RECOVERY_CODE_COUNT = 10
MAX_CHALLENGE_ATTEMPTS = 5


def _hash_code(code: str) -> str:
    normalized = code.strip().upper().replace("-", "").replace(" ", "")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _hash_challenge(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    codes: list[str] = []
    for _ in range(count):
        raw = secrets.token_hex(6).upper()  # 48 bits entropy per single-use code
        codes.append(f"{raw[:4]}-{raw[4:8]}-{raw[8:]}")
    return codes


def _generate_svg_qr_data_uri(provisioning_uri: str) -> str:
    """Generate an inline SVG QR code completely locally (zero external calls, no Pillow needed)."""
    factory = qrcode.image.svg.SvgPathImage
    img = qrcode.make(provisioning_uri, image_factory=factory, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


def get_mfa_status(db: Session, *, user_id: uuid.UUID) -> tuple[bool, int, object | None]:
    cfg = db.query(UserMfaConfig).filter(UserMfaConfig.user_id == user_id).first()
    if cfg is None or not cfg.is_enabled:
        return False, 0, None
    unused = int(
        db.query(MfaRecoveryCode)
        .filter(
            MfaRecoveryCode.user_id == user_id,
            MfaRecoveryCode.used_at.is_(None),
        )
        .count()
    )
    return True, unused, cfg.enrolled_at


def is_mfa_enabled(db: Session, *, user_id: uuid.UUID) -> bool:
    cfg = db.query(UserMfaConfig).filter(UserMfaConfig.user_id == user_id).first()
    return bool(cfg and cfg.is_enabled)


def start_mfa_enrollment(
    db: Session,
    *,
    user_id: uuid.UUID,
    user_email: str,
    settings: Settings,
) -> tuple[str, str, str]:
    """Create/replace pending encrypted TOTP secret and return (secret, uri, svg_qr_data_uri)."""
    existing = db.query(UserMfaConfig).filter(UserMfaConfig.user_id == user_id).first()
    if existing is not None and existing.is_enabled:
        raise ValueError("MFA is already enabled for this account.")

    raw_secret = pyotp.random_base32()
    encrypted = encrypt_secret(raw_secret, settings)
    now = utc_now()

    if existing is None:
        cfg = UserMfaConfig(
            id=uuid.uuid4(),
            user_id=user_id,
            secret_encrypted=encrypted,
            is_enabled=False,
            last_used_totp_step=None,
            updated_at=now,
        )
        db.add(cfg)
    else:
        existing.secret_encrypted = encrypted
        existing.is_enabled = False
        existing.last_used_totp_step = None
        existing.updated_at = now
    db.commit()

    totp = pyotp.TOTP(raw_secret)
    uri = totp.provisioning_uri(name=user_email, issuer_name=settings.mfa_issuer)
    qr_uri = _generate_svg_qr_data_uri(uri)
    return raw_secret, uri, qr_uri


def _verify_totp_with_replay_check(
    db: Session,
    *,
    cfg: UserMfaConfig,
    code: str,
    settings: Settings,
) -> bool:
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False

    secret = decrypt_secret(cfg.secret_encrypted, settings)
    if not secret:
        return False

    totp = pyotp.TOTP(secret)
    now_ts = utc_now().timestamp()
    current_step = int(now_ts // totp.interval)

    # Check window of [-1, 0, +1] steps while strictly rejecting reused/older steps.
    matched_step: int | None = None
    for delta in (-1, 0, 1):
        candidate_step = current_step + delta
        if totp.at(candidate_step * totp.interval) == cleaned:
            matched_step = candidate_step
            break

    if matched_step is None:
        return False

    if cfg.last_used_totp_step is not None and matched_step <= cfg.last_used_totp_step:
        return False  # Replay prevented!

    cfg.last_used_totp_step = matched_step
    cfg.updated_at = utc_now()
    db.commit()
    return True


def _consume_recovery_code(db: Session, *, user_id: uuid.UUID, code: str) -> bool:
    code_hash = _hash_code(code)
    now = utc_now()
    # Atomic conditional UPDATE prevents concurrent double-consumption of single-use codes.
    updated = (
        db.query(MfaRecoveryCode)
        .filter(
            MfaRecoveryCode.user_id == user_id,
            MfaRecoveryCode.code_hash == code_hash,
            MfaRecoveryCode.used_at.is_(None),
        )
        .update({MfaRecoveryCode.used_at: now}, synchronize_session=False)
    )
    db.commit()
    return int(updated) == 1


def _replace_recovery_codes(db: Session, *, user_id: uuid.UUID) -> list[str]:
    db.query(MfaRecoveryCode).filter(MfaRecoveryCode.user_id == user_id).delete(
        synchronize_session=False
    )
    plain_codes = _generate_recovery_codes()
    now = utc_now()
    for code in plain_codes:
        db.add(
            MfaRecoveryCode(
                id=uuid.uuid4(),
                user_id=user_id,
                code_hash=_hash_code(code),
                used_at=None,
                created_at=now,
            )
        )
    db.commit()
    return plain_codes


def confirm_mfa_enrollment(
    db: Session,
    *,
    user_id: uuid.UUID,
    code: str,
    settings: Settings,
) -> list[str] | None:
    """Confirm pending enrollment via valid TOTP code and return one-time recovery codes."""
    cfg = db.query(UserMfaConfig).filter(UserMfaConfig.user_id == user_id).first()
    if cfg is None or cfg.is_enabled:
        return None
    if not _verify_totp_with_replay_check(db, cfg=cfg, code=code, settings=settings):
        return None
    cfg.is_enabled = True
    cfg.enrolled_at = utc_now()
    cfg.updated_at = utc_now()
    db.commit()
    return _replace_recovery_codes(db, user_id=user_id)


def verify_mfa_code(
    db: Session,
    *,
    user_id: uuid.UUID,
    code: str,
    settings: Settings,
) -> tuple[bool, str]:
    """Verify either TOTP (with replay check) or an unused single-use recovery code."""
    cfg = db.query(UserMfaConfig).filter(UserMfaConfig.user_id == user_id).first()
    if cfg is None or not cfg.is_enabled:
        return False, "not_enabled"

    if _verify_totp_with_replay_check(db, cfg=cfg, code=code, settings=settings):
        return True, "totp"
    if _consume_recovery_code(db, user_id=user_id, code=code):
        return True, "recovery_code"
    return False, "invalid"


def disable_mfa(
    db: Session,
    *,
    user_id: uuid.UUID,
    code: str,
    settings: Settings,
) -> bool:
    ok, _method = verify_mfa_code(db, user_id=user_id, code=code, settings=settings)
    if not ok:
        return False
    db.query(MfaRecoveryCode).filter(MfaRecoveryCode.user_id == user_id).delete(
        synchronize_session=False
    )
    db.query(UserMfaConfig).filter(UserMfaConfig.user_id == user_id).delete(
        synchronize_session=False
    )
    db.commit()
    return True


def regenerate_recovery_codes(
    db: Session,
    *,
    user_id: uuid.UUID,
    code: str,
    settings: Settings,
) -> list[str] | None:
    ok, _method = verify_mfa_code(db, user_id=user_id, code=code, settings=settings)
    if not ok:
        return None
    return _replace_recovery_codes(db, user_id=user_id)


def create_mfa_challenge(
    db: Session,
    *,
    user_id: uuid.UUID,
    settings: Settings,
    purpose: str = "login_mfa",
) -> str:
    raw_token = secrets.token_urlsafe(32)
    now = utc_now()
    challenge = MfaChallenge(
        id=uuid.uuid4(),
        user_id=user_id,
        challenge_token_hash=_hash_challenge(raw_token),
        purpose=purpose,
        expires_at=now + timedelta(minutes=settings.mfa_challenge_expire_minutes),
        consumed_at=None,
        attempts=0,
        created_at=now,
    )
    db.add(challenge)
    db.commit()
    return raw_token


def verify_and_consume_mfa_challenge(
    db: Session,
    *,
    raw_challenge_token: str | None,
    code: str,
    settings: Settings,
) -> tuple[uuid.UUID | None, str]:
    """Validate short-lived challenge cookie + TOTP/recovery code. Returns (user_id, status)."""
    if not raw_challenge_token:
        return None, "missing_challenge"

    digest = _hash_challenge(raw_challenge_token)
    challenge = (
        db.query(MfaChallenge)
        .filter(MfaChallenge.challenge_token_hash == digest)
        .first()
    )
    now = utc_now()
    if (
        challenge is None
        or challenge.consumed_at is not None
        or challenge.expires_at <= now
    ):
        return None, "challenge_expired"

    if challenge.attempts >= MAX_CHALLENGE_ATTEMPTS:
        return None, "too_many_attempts"

    ok, method = verify_mfa_code(db, user_id=challenge.user_id, code=code, settings=settings)
    if not ok:
        challenge.attempts += 1
        if challenge.attempts >= MAX_CHALLENGE_ATTEMPTS:
            challenge.consumed_at = now
            db.commit()
            return None, "too_many_attempts"
        db.commit()
        return None, "invalid_code"

    challenge.consumed_at = now
    db.commit()
    return challenge.user_id, method
