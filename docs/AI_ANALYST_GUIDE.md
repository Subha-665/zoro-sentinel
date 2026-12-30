# ZORO SENTINEL — ZORO AI Analyst Guide

## 1. Architecture & Default Mode
The Phase 7 AI Threat Analyst (`backend/app/services/ai_analyst_service.py`) integrates the official **Google Gen AI Python SDK** (`google-genai`) as an **optional** backend-only integration.

- **Disabled by default:** `AI_ANALYST_ENABLED=false` and `GEMINI_API_KEY=` (empty).
- **Local deterministic fallback:** Works with zero external API keys, zero network dependency, and zero billing cost.
- **No frontend key exposure:** `GEMINI_API_KEY` never leaves the Python backend.

## 2. Environment Variables (`backend/.env`)
```env
GEMINI_API_KEY=
GEMINI_MODEL=gemini-2.5-flash
AI_ANALYST_ENABLED=false
AI_REQUEST_TIMEOUT=15
AI_MAX_CONCURRENCY=3
AI_RATE_LIMIT_MAX_REQUESTS=20
AI_RATE_LIMIT_WINDOW_SECONDS=60
AI_HISTORY_RETENTION_DAYS=30
```
To activate external Gemini analysis locally, obtain a key from Google AI Studio, set `GEMINI_API_KEY`, configure a supported Flash model in `GEMINI_MODEL`, and set `AI_ANALYST_ENABLED=true`. External calls may incur costs under your Google AI plan and only execute after **explicit user opt-in and consent acknowledgement** in the UI.

## 3. Privacy Redaction & Prompt-Injection Protection
Before any outbound call, `build_sanitized_assessment_payload` / `build_sanitized_alert_payload` applies a strict **allowlist**:
- Permitted fields: numerical feature values, `risk_level`, `final_risk_score`, `rule_based_score`, `normalized_ml_score`, `detection_source`, sanitized `reason_codes`, `alert_type`, `severity`, `status`.
- Never sent: emails, names, raw IP addresses, exact coordinates, passwords, cookies, tokens, session IDs, MFA secrets, recovery codes, or raw user-agent strings.
- Free-text chat input passes through `redact_text(...)`, which masks emails, IPv4/IPv6 addresses, JWTs, UUIDs, and strips prompt-injection delimiters (` ``` `, `<|`, `|>`).
- Untrusted data is fenced inside `<UNTRUSTED_SECURITY_DATA>` / `<UNTRUSTED_USER_QUESTION>` tags with strict system instructions.
- Structured responses are validated with Pydantic (`StructuredThreatExplanation`) and rendered in React via `SafeMarkdown` (zero `dangerouslySetInnerHTML`).

## 4. Verified Database Facts & Boundaries
- Chat statistics (login counts, failed attempts, known devices, open alerts, latest score) are computed **directly in Python from SQLAlchemy queries** before invoking any explainer.
- The assistant never executes arbitrary SQL, never modifies security policies, never blocks users, never revokes sessions, and never claims suspicious activity is confirmed compromise.
- Per-user history is bounded to `60` messages and purged after `AI_HISTORY_RETENTION_DAYS=30` days.
