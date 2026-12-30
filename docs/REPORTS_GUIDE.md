# ZORO SENTINEL — PDF Security Report Center Guide

## 1. Overview
The `/reports` page (`ReportsPage.tsx`) connects to `GET /api/v1/reports/types` and `POST /api/v1/reports/generate` using **ReportLab** to generate branded PDF documents strictly **in memory**.

## 2. Report Catalog
| Report Type | Access | Contents |
| --- | --- | --- |
| `personal_security` | All Users | Executive KPIs, risk bar chart, logins, assessments, alerts, recommendations |
| `login_activity` | All Users | Scoped login history with browser, OS, device, masked IP |
| `anomaly_detection` | All Users | Scoped hybrid ML + rule risk scores and reason codes |
| `security_alerts` | All Users | Scoped advisory alerts, severities, statuses |
| `admin_overview` | Admin Only | Platform-wide auth stats, users, alerts, risk distribution |
| `ml_evaluation` | Admin Only | Active model metadata & **clearly labeled SYNTHETIC** benchmark metrics |

## 3. Security Controls
- **Authorization:** Standard users receive `403` if requesting `admin_overview` or `ml_evaluation`. Scoped queries strictly filter by `user_id` for non-admin accounts.
- **CSRF & Rate Limiting:** `POST /api/v1/reports/generate` requires a valid CSRF header and enforces `REPORT_RATE_LIMIT_MAX_REQUESTS=10` per minute per user (`429` + `Retry-After`).
- **Bounded Queries:** Date range capped at `365` days; rows capped at `REPORT_MAX_ROWS=500`.
- **No Public Storage:** PDFs stream directly with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.
- **Zero Secrets:** Passwords, tokens, cookies, MFA secrets, and recovery codes are never included.
- **Audit Metadata:** `report_generation_audits` records report ID, user ID, type, date range, and row count.
