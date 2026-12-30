# Contributing to ZORO SENTINEL

Thank you for contributing! Please follow these guidelines:

1. **Preserve Security Boundaries:** Never commit `.env` files, API keys, JWT secrets, MFA encryption keys, SQLite databases, recovery codes, or personal telemetry.
2. **Preserve Branding:** Always use exact branding (`ZORO SENTINEL` / `Unauthorized Access & Login Anomaly Detector` / `DETECT • DEFEND • PROTECT`).
3. **Testing:** Run backend tests (`pytest tests -v`), frontend checks (`npm run typecheck && npm run build`), and dependency audits (`pip-audit`, `npm audit`) before opening a PR.
4. **Defensive Ethics:** All simulation scenarios must remain strictly synthetic and isolated from production telemetry. Never introduce offensive scanning, brute-force, or credential-stuffing capabilities.
