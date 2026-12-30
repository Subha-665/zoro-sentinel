"""Privacy-conscious User-Agent parsing and advisory first-party device recognition."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import uuid
from dataclasses import dataclass

from sqlalchemy.orm import Session
from user_agents import parse as parse_user_agent

from app.core.config import Settings
from app.database.base import utc_now
from app.models.activity import KnownDevice

MAX_USER_AGENT_LENGTH = 512
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class ParsedDeviceInfo:
    """Sanitized browser, OS, and device category extracted from User-Agent."""

    user_agent: str
    browser: str
    browser_version: str
    operating_system: str
    device_type: str


def sanitize_user_agent(raw_user_agent: str | None) -> str:
    """Strip control characters, collapse whitespace, and cap length."""
    if not raw_user_agent:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub(" ", raw_user_agent)
    cleaned = " ".join(cleaned.split())
    return cleaned[:MAX_USER_AGENT_LENGTH]


def parse_device_info(raw_user_agent: str | None) -> ParsedDeviceInfo:
    """Parse sanitized User-Agent using the maintained `user-agents` library."""
    sanitized = sanitize_user_agent(raw_user_agent)
    if not sanitized:
        return ParsedDeviceInfo(
            user_agent="",
            browser="Unknown",
            browser_version="",
            operating_system="Unknown",
            device_type="unknown",
        )

    ua = parse_user_agent(sanitized)
    browser = (ua.browser.family or "Unknown").strip()[:64]
    if browser.lower() == "other":
        browser = "Unknown"
    browser_version = (ua.browser.version_string or "").strip()[:32]

    os_family = (ua.os.family or "Unknown").strip()
    os_ver = (ua.os.version_string or "").strip()
    if os_family.lower() == "other":
        operating_system = "Unknown"
    else:
        operating_system = f"{os_family} {os_ver}".strip()[:64]

    if ua.is_bot:
        device_type = "bot"
    elif ua.is_tablet:
        device_type = "tablet"
    elif ua.is_mobile:
        device_type = "mobile"
    elif ua.is_pc:
        device_type = "desktop"
    else:
        device_type = "unknown"

    return ParsedDeviceInfo(
        user_agent=sanitized,
        browser=browser,
        browser_version=browser_version,
        operating_system=operating_system,
        device_type=device_type,
    )


def generate_device_token() -> str:
    """Generate a random first-party advisory device identifier (never a hardware fingerprint)."""
    return secrets.token_urlsafe(32)


def _derive_device_hmac_key(settings: Settings) -> bytes:
    if settings.device_hash_secret.strip():
        return settings.device_hash_secret.strip().encode("utf-8")
    # Domain-separated subkey derived from JWT_SECRET_KEY so raw tokens are never stored.
    return hmac.new(
        settings.jwt_secret_key.encode("utf-8"),
        b"zoro-sentinel-device-id-v1",
        hashlib.sha256,
    ).digest()


def hash_device_identifier(raw_device_token: str | None, settings: Settings) -> str | None:
    """Return HMAC-SHA256 hex digest of a first-party device cookie, or None if absent."""
    if not raw_device_token or not raw_device_token.strip():
        return None
    cleaned = raw_device_token.strip()
    if len(cleaned) < 12 or len(cleaned) > 256:
        return None
    key = _derive_device_hmac_key(settings)
    return hmac.new(key, cleaned.encode("utf-8"), hashlib.sha256).hexdigest()


def is_known_device_for_user(
    db: Session,
    *,
    user_id: uuid.UUID,
    device_identifier_hash: str | None,
) -> bool:
    """Check whether this hashed device identifier was previously recorded on a successful login."""
    if not device_identifier_hash:
        return False
    exists = (
        db.query(KnownDevice.id)
        .filter(
            KnownDevice.user_id == user_id,
            KnownDevice.device_identifier_hash == device_identifier_hash,
        )
        .first()
    )
    return exists is not None


def upsert_known_device(
    db: Session,
    *,
    user_id: uuid.UUID,
    device_identifier_hash: str,
    device_info: ParsedDeviceInfo,
) -> KnownDevice:
    """Create or update a KnownDevice record strictly after successful authentication."""
    now = utc_now()
    existing = (
        db.query(KnownDevice)
        .filter(
            KnownDevice.user_id == user_id,
            KnownDevice.device_identifier_hash == device_identifier_hash,
        )
        .first()
    )
    if existing is not None:
        existing.browser = device_info.browser
        existing.operating_system = device_info.operating_system
        existing.device_type = device_info.device_type
        existing.last_seen_at = now
        db.commit()
        db.refresh(existing)
        return existing

    record = KnownDevice(
        id=uuid.uuid4(),
        user_id=user_id,
        device_identifier_hash=device_identifier_hash,
        browser=device_info.browser,
        operating_system=device_info.operating_system,
        device_type=device_info.device_type,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record
