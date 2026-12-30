# Security Policy

## Supported Versions
ZORO SENTINEL is a portfolio cybersecurity application. Security fixes target the latest `main` branch.

## Reporting a Vulnerability
Please **do not** open a public GitHub issue for security vulnerabilities.
Report vulnerabilities privately to the repository maintainer with:
- A clear description of the issue and affected component.
- Steps to reproduce using isolated synthetic test data.
- Expected versus actual security behavior.

## Known Model & Dependency Notes
- Phase 4 hybrid ML model (`isoforest-20261230075820`) reports an **18.89% false-positive rate** on legitimate unusual synthetic behavior and is **advisory only** (never auto-blocks accounts).
- External AI (Google Gemini) is **disabled by default** and receives only strictly allowlisted non-PII numeric features and sanitized reason codes when explicitly enabled and consented.
- Previously reported `pillow 13.0.0` (`CVE-2026-137940`) was **eliminated** by replacing `reportlab` with a built-in zero-dependency pure-Python PDF 1.4 generator (`backend/app/services/report_service.py`) and uninstalling both `reportlab` and `pillow`. See `docs/SECURITY_AUDIT.md`.
