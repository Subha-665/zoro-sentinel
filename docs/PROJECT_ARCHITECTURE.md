# ZORO SENTINEL — System Architecture

## 1. High-Level Architecture
```mermaid
flowchart LR
    User["Browser (React 18 + Vite + TS)"]
    Proxy["Nginx / Vite Reverse Proxy (Same-Origin)"]
    API["FastAPI Backend (Python 3.13)"]
    DB[("PostgreSQL / SQLite")]
    Redis[("Redis Pub/Sub & Rate Limit (Optional)")]
    ML["Isolation Forest + Hybrid Risk Engine"]
    AI["Optional Google Gemini API (Redacted)"]

    User -->|"HTTPS / WSS (HttpOnly Cookies + CSRF)"| Proxy
    Proxy --> API
    API --> DB
    API --> Redis
    API --> ML
    API -->|"Opt-in + Consent Only"| AI
```

## 2. Database Schema Layers
- **Identity & Auth (Phases 2 & 6):** `users`, `auth_sessions`, `user_mfa_configs`, `mfa_recovery_codes`, `mfa_challenges`
- **Telemetry & ML (Phases 3 & 4):** `login_events`, `known_devices`, `anomaly_assessments`, `ml_model_metadata`
- **Real-Time & Governance (Phase 6):** `security_alerts`, `notifications`, `security_audit_logs`
- **Advanced AI, Reports & Lab (Phase 7):** `ai_analysis_metadata`, `ai_conversation_messages`, `report_generation_audits`, `simulation_runs`

## 3. Core Architectural Principles
- **Detection separated from enforcement:** `SecurityPolicyEngine` defaults to `MONITOR_ONLY`.
- **Failure isolation:** Telemetry, ML assessment, alert generation, and AI explanation failures never crash authentication.
- **Same-origin security:** `HttpOnly` access/refresh/MFA cookies never touch `localStorage` or `sessionStorage`.
- **Trust boundaries:** External Gemini calls are disabled by default and allowlist-redacted; ML artifacts verify origin, schema, co-located SHA-256, and optional pinned `EXPECTED_MODEL_SHA256`.
