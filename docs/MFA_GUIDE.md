# ZORO SENTINEL — Optional TOTP Multi-Factor Authentication Guide

## 1. Overview
Phase 6 implements optional RFC 6238 **TOTP-based MFA** using open-source libraries:
- `pyotp` (TOTP generation/verification)
- `qrcode` (pure-Python local SVG QR generation — zero external network calls, no Pillow required)
- `cryptography` (Fernet authenticated encryption at rest)

## 2. Cryptographic & Storage Guarantees
- **Encrypted secrets at rest:** TOTP shared secrets are encrypted with `Fernet` using `MFA_ENCRYPTION_KEY` from environment configuration. In `production`, missing or invalid `MFA_ENCRYPTION_KEY` causes startup validation failure.
- **No secret exposure:** Secrets and QR SVGs are returned **only once** during pending enrollment (`POST /api/v1/auth/mfa/enroll`). Once enabled, secrets are never returned again.
- **Replay prevention:** `user_mfa_configs.last_used_totp_step` rejects any TOTP code whose 30-second window step is less than or equal to the last accepted step.
- **Single-use recovery codes:** Confirming enrollment issues 10 random 48-bit codes (`XXXX-XXXX-XXXX`). Only SHA-256 hashes are stored in `mfa_recovery_codes`; each code is marked `used_at` upon consumption and cannot be reused.
- **Pending login challenge:** When an MFA-enabled user passes password verification (`POST /api/v1/auth/login`), **no** access/refresh cookies or `AuthSession` rows are created. Only a short-lived `HttpOnly` cookie (`zs_mfa_challenge`, default 5 minutes, SHA-256 hashed in `mfa_challenges`, max 5 failed attempts) is issued. Exceeding 5 failed attempts consumes the challenge and clears the cookie immediately.
- **No sensitive logging:** Secrets, QR data URIs, and recovery codes are never logged or recorded in audit metadata.

## 3. API Endpoints
| Method & Path | Auth | CSRF | Purpose |
|---------------|------|------|---------|
| `GET /api/v1/auth/mfa/status` | Required | No | Returns `enabled`, `recovery_codes_remaining`, `enrolled_at`. |
| `POST /api/v1/auth/mfa/enroll` | Required | Yes | Generates encrypted pending secret & local inline SVG QR data URI. |
| `POST /api/v1/auth/mfa/confirm` | Required | Yes | Verifies 6-digit TOTP, enables MFA, returns 10 recovery codes once. |
| `POST /api/v1/auth/mfa/verify` | Challenge Cookie | No | Completes login challenge with TOTP or unused recovery code. |
| `POST /api/v1/auth/mfa/disable` | Required | Yes | Disables MFA after verifying TOTP or unused recovery code. |
| `POST /api/v1/auth/mfa/recovery-codes` | Required | Yes | Invalidates all old codes and issues 10 fresh codes after verification. |

## 4. User Walkthrough
1. Sign in and open **Account Settings** (`/settings`).
2. Under **Two-Factor Authentication (TOTP)**, click **Enable TOTP MFA**.
3. Scan the locally generated QR code with Aegis, 2FAS, Google Authenticator, or 1Password (or copy the manual setup key).
4. Enter the current 6-digit code and click **Verify & Enable**.
5. Save the 10 one-time recovery codes displayed in the modal — they cannot be viewed again.
6. Sign out and sign back in: after entering your email/password, the login screen prompts for a 6-digit authenticator code (from a **new** 30s window, because the confirmation code is replay-protected) or an unused recovery code.

## 5. Recovery Limitations
- If a user loses both their authenticator app and all 10 recovery codes, there is no self-service email/SMS bypass in Phase 6. An authorized administrator would need to manage account recovery via direct database/CLI intervention in a controlled environment.
