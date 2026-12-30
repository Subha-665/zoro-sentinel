"""Authenticated encryption (Fernet) helpers for TOTP MFA secrets at rest."""

from __future__ import annotations

import base64
import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import Settings


def _get_fernet(settings: Settings) -> Fernet:
    configured = (settings.mfa_encryption_key or "").strip()
    if configured:
        return Fernet(configured.encode("utf-8"))
    # Domain-separated fallback ONLY for non-production local/test runs.
    derived = hmac.new(
        settings.jwt_secret_key.encode("utf-8"),
        b"zoro-sentinel-mfa-fernet-v1",
        hashlib.sha256,
    ).digest()
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt_secret(plaintext: str, settings: Settings) -> str:
    """Encrypt a sensitive secret string with Fernet."""
    return _get_fernet(settings).encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str, settings: Settings) -> str | None:
    """Decrypt a Fernet-encrypted secret string; returns None on tamper/invalid key."""
    try:
        return _get_fernet(settings).decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None
