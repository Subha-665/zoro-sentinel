<div align="center">

# ZORO SENTINEL

### Unauthorized Access & Login Anomaly Detector

**DETECT • DEFEND • PROTECT**

*Full-stack enterprise cybersecurity platform for hardened authentication, login activity telemetry, unsupervised Isolation Forest anomaly detection, real-time WebSocket alerting, privacy-first threat explanations, PDF reporting, and defensive simulation.*

</div>

---

## Overview

**Problem:** Traditional password-only login systems lack behavioral context, timely visibility into suspicious authentication patterns, and safe explainability — leading either to missed credential attacks or aggressive automated lockouts of legitimate users.

**Solution:** ZORO SENTINEL combines hardened authentication (`Argon2id`, rotating `HttpOnly` JWT sessions, optional TOTP MFA), point-in-time telemetry, unsupervised `IsolationForest` anomaly scoring blended with deterministic rules, real-time authenticated WebSocket alerts, an optional privacy-redacted Gemini analyst (`ZORO AI Analyst`), branded PDF reporting, and an isolated simulation laboratory — keeping **detection strictly separated from enforcement** (`MONITOR_ONLY` default).

---

## System Architecture

```mermaid
flowchart LR
    Client["React 18 + Vite + TypeScript\n(Titanium & Platinum UI)"]
    Proxy["Nginx / Vite Proxy\n(Same-Origin API & WSS)"]
    API["FastAPI Backend\n(Python 3.13)"]
    DB[("PostgreSQL (prod) /\nSQLite (local dev)")]
    Redis[("Redis Pub/Sub & Rate Limit\n(Optional)")]
    ML["Isolation Forest + Hybrid\nRisk Engine (60/40)"]
    AI["Google Gemini API\n(Optional, PII-Redacted)"]

    Client -->|"HTTPS / WSS\n(HttpOnly Cookies + CSRF)"| Proxy
    Proxy --> API
    API --> DB
    API --> Redis
    API --> ML
    API -.->|"Disabled by default;\nOpt-in + Consent"| AI
```

### Authentication & MFA Flow

```mermaid
sequenceDiagram
    participant U as User Browser
    participant A as FastAPI /auth
    participant DB as SQLAlchemy DB

    U->>A: POST /login (email, password)
    A->>DB: Argon2id verify + telemetry + ML score
    alt MFA Enabled
        A-->>U: 200 mfa_required=true + HttpOnly zs_mfa_challenge (5m)
        U->>A: POST /auth/mfa/verify (TOTP or Recovery Code)
        A->>DB: Replay check / Atomic code consume
    end
    A-->>U: HttpOnly zs_access_token (15m) + zs_refresh_token (7d) + CSRF
    U->>A: WS /api/v1/ws/security (Cookie Auth + Origin Check)
```

---

## Technology Stack

| Layer | Stack |
| --- | --- |
| **Frontend** | React 18, Vite 6, TypeScript 5, Tailwind CSS v4, Recharts, Leaflet, Framer Motion, Lucide React, React Router v7, Axios (route-level code splitting; main entry `123.56 kB` gzip `39.80 kB`) |
| **Backend** | Python 3.13, FastAPI, Uvicorn, SQLAlchemy 2, Pydantic v2, Pydantic Settings, Alembic (`362cb10e1cba`) |
| **Security** | Argon2id, HS256 JWT + SHA-256 rotating refresh tokens, CSRF double-submit + Origin validation, RBAC, optional TOTP MFA (Fernet + local SVG QR + hashed recovery codes), `TrustedHostMiddleware`, CSP, HSTS, `SecurityAuditLog` |
| **ML Engine** | Scikit-learn `1.6.1` (`IsolationForest`), NumPy, Pandas, Joblib (origin + schema + SHA-256 + optional pinned `EXPECTED_MODEL_SHA256`), bounded `BoundedSemaphore` executor (`p50=12.22ms`, `p95=18.04ms`) |
| **Real-Time** | Authenticated FastAPI WebSockets, persistent `SecurityAlert` & `Notification`, optional `RedisEventBus` pub/sub |
| **AI & Reports** | Optional `google-genai` (local deterministic fallback, allowlist PII redaction, prompt-injection fencing), zero-dependency pure-Python PDF 1.4 generator (no Pillow / no ReportLab) |
| **Containers & CI** | Multi-stage non-root Dockerfiles, `docker-compose.yml`, hardened `nginx/nginx.conf`, GitHub Actions CI & Dependabot |

---

## Synthetic ML Evaluation Results

> **Disclaimer:** Metrics below were measured strictly on a held-out **synthetic** dataset (`12,000` samples, `seed=42`, model `isoforest-20261230075820`) — **not** real-world production attack ground truth.

| Model | Accuracy | F1 | Recall | FPR | Legitimate-Unusual FPR |
| --- | --- | --- | --- | --- | --- |
| Isolation Forest | `0.9910` | `0.9797` | — | `0.0081` | `0.0222` |
| Rule-Based Baseline | — | — | — | — | `0.0389` |
| **Hybrid (60/40, >34)** | `0.9773` | `0.9511` | `1.0000` | `0.0291` | **`0.1889`** *(documented limitation)* |

Because of the `18.89%` legitimate-unusual synthetic FPR, `SecurityPolicyEngine` defaults to **`MONITOR_ONLY`** and **never** automatically blocks accounts on ML scores alone.

---

## Quick Start

### Local Development (Windows 11 / PowerShell)

**Backend (`http://127.0.0.1:8000`):**
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
# Generate local JWT_SECRET_KEY & MFA_ENCRYPTION_KEY in .env
python -m alembic upgrade head
python -m app.cli.generate_dataset
python -m app.cli.train_model
python -m app.cli.create_admin
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

**Frontend (`http://localhost:5173`):**
```powershell
cd frontend
npm ci
Copy-Item .env.example .env
npm run dev
```

### Docker Compose Deployment
See [DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md) for full local dev override, managed cloud, and VPS HTTPS setup using `docker-compose.yml` and `nginx/nginx.conf`.

---

## Testing & Verification Commands

```powershell
# Backend (65/65 passed in 18.20s)
cd backend
.\.venv\Scripts\python.exe -m pytest tests -v
.\.venv\Scripts\python.exe -m pip_audit -r requirements.txt

# Frontend (typecheck & build passed; 0 npm vulnerabilities)
cd frontend
npm run typecheck
npm run build
npm audit --audit-level=moderate
```

---

## Key Limitations & Disclosures
- **Resolved Dependency Advisory:** Previously reported `pillow 13.0.0` (`CVE-2026-137940`, transitive dep of `reportlab 5.2.0`) was **eliminated** by switching to a built-in pure-Python PDF 1.4 generator (`backend/app/services/report_service.py`) and uninstalling both `reportlab` and `pillow`.
- **Single-Origin Render + Neon Architecture:** Configured via root [Dockerfile](Dockerfile) and [render.yaml](render.yaml) so React SPA, FastAPI REST API, and WebSockets share one HTTPS origin (`SameSite=Lax`, `Secure`, `HttpOnly`). Render Free tier (`0.1 CPU / 512 MB RAM`) spins down after 15 min idle (~50–60s cold start, drops idle WebSockets).
- **Automated Visual QA:** Playwright / Chrome remote debugging were unavailable locally.
- **Portfolio vs. Production:** Ready for portfolio presentation; complete [PRODUCTION_CHECKLIST.md](docs/PRODUCTION_CHECKLIST.md) (always-on tier if persistent WebSockets are required, backups, monitoring) before hosting real user traffic.

---

## Documentation
- **Reports:** [Phase 1](docs/PHASE_1_REPORT.md) · [Phase 2](docs/PHASE_2_REPORT.md) · [Phase 3](docs/PHASE_3_REPORT.md) · [Phase 4](docs/PHASE_4_REPORT.md) · [Phase 5](docs/PHASE_5_REPORT.md) · [Phase 6](docs/PHASE_6_REPORT.md) · [Phase 7](docs/PHASE_7_REPORT.md) · [Phase 8](docs/PHASE_8_REPORT.md)
- **Guides:** [Project Architecture](docs/PROJECT_ARCHITECTURE.md) · [Security Audit](docs/SECURITY_AUDIT.md) · [Test Report](docs/TEST_REPORT.md) · [Deployment Guide](docs/DEPLOYMENT_GUIDE.md) · [Production Checklist](docs/PRODUCTION_CHECKLIST.md) · [DB Backup Guide](docs/DATABASE_BACKUP_GUIDE.md) · [Interview Guide](docs/INTERVIEW_GUIDE.md)
- **Subsystems:** [ML Architecture](docs/ML_ARCHITECTURE.md) · [ML Evaluation](docs/ML_EVALUATION.md) · [Model Card](docs/MODEL_CARD.md) · [Real-Time Architecture](docs/REALTIME_ARCHITECTURE.md) · [Security Policy](docs/SECURITY_POLICY.md) · [MFA Guide](docs/MFA_GUIDE.md) · [AI Analyst Guide](docs/AI_ANALYST_GUIDE.md) · [Geolocation Guide](docs/GEOLOCATION_GUIDE.md) · [Reports Guide](docs/REPORTS_GUIDE.md) · [Simulator Guide](docs/SIMULATOR_GUIDE.md)

---

## License
Released under the [MIT License](LICENSE) &copy; 2026 Ragunandha M.
