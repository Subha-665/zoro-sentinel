# ZORO SENTINEL — Security Policy & Rate-Limiting Engine

## 1. Separation of Detection and Enforcement
`SecurityPolicyEngine` (`backend/app/services/policy_engine.py`) strictly separates **anomaly detection** from **access enforcement**.

Default mode: **`MONITOR_ONLY`** (`SECURITY_POLICY_MODE=MONITOR_ONLY`).

Supported modes:
| Mode | Behavior |
|------|----------|
| `MONITOR_ONLY` *(default)* | Logs events and emits advisory alerts/telemetry without blocking accounts or altering login outcomes. |
| `NOTIFY` | Dispatches advisory notifications for `MEDIUM`/`HIGH` risk or corroborating failure signals. |
| `STEP_UP_VERIFICATION` | Recommends step-up verification **only** when risk is `HIGH`, corroborating failure signals exist, **and** the user has MFA enrolled. Downgrades to advisory notification otherwise to prevent silent lockouts. |
| `ENFORCE_RATE_LIMITS` | Enforces deterministic request rate limits independently of ML anomaly scores. |

## 2. Model False-Positive Safeguard
The active Phase 4 Isolation Forest hybrid engine (`isoforest-20261230075820`) has a measured **18.89% false-positive rate on legitimate unusual synthetic behavior** (travel + new laptop + odd hour).

Therefore, ZORO SENTINEL enforces these hard invariants:
1. **Never automatically block an account** solely because its ML anomaly index or hybrid score is high.
2. **Never permanently ban accounts** automatically.
3. **Never treat anomaly indices as calibrated attack probabilities.**
4. **Never generate `critical` alerts solely because a device or IP is unfamiliar.**
5. Require corroborating evidence (e.g., repeated failed logins within 5 minutes) before escalating beyond advisory monitoring.

## 3. Distributed Rate Limiting
Implemented in `backend/app/security/rate_limit.py` via `create_rate_limiter(...)`:
- **Per-IP + per-account (SHA-256 hashed identifier)** sliding-window tracking.
- Default threshold: `5` failed attempts per `60s` per `(IP, email)` pair, and `max(max_attempts * 4, 20)` per IP.
- Emits HTTP `429 Too Many Requests` with generic message and `Retry-After` header (prevents account enumeration).
- **Bounded memory:** `LoginRateLimiter` enforces `RATE_LIMIT_MAX_BUCKETS=10000`, pruning expired buckets first and evicting oldest entries when capacity is reached.
- **Optional Redis backend:** Set `REDIS_URL=redis://...` and install the optional `redis` package for shared multi-worker rate limiting. If Redis becomes unreachable, it fails gracefully to the bounded in-memory fallback.

### Limitations
- In-memory fallback resets on restart and is isolated per Python process.
- Users behind shared NAT, VPN, or corporate office egress IPs share the IP-level bucket; tune thresholds accordingly.

## 4. Security Audit Trail
`SecurityAuditLog` (`security_audit_logs` table) records sensitive actions:
- `alert_acknowledged`, `alert_resolved`
- `session_revoked`, `sessions_revoked_other`, `sessions_revoked_all`
- `mfa_enrollment_started`, `mfa_enabled`, `mfa_enrollment_confirm` (failures), `mfa_login_verified`, `mfa_disable_attempt`, `mfa_disabled`, `mfa_recovery_codes_regenerated`
- `admin_account_activated`, `admin_account_deactivated`

`audit_service.py` strips sensitive keys (`password`, `token`, `access_token`, `refresh_token`, `secret`, `cookie`, `recovery_code`, `qr_code_svg`, etc.) before persisting JSON metadata. Standard users cannot access or mutate audit logs (`403`).

### Integrity & Retention Note
- Audit logs live in the primary relational database and are append-only at the API layer. High-compliance production deployments should replicate logs to an external immutable/WORM store with configurable retention.
