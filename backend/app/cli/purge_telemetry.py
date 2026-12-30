"""Safe CLI command to purge expired login telemetry events.

Usage (PowerShell from backend/):
    .\\.venv\\Scripts\\python.exe -m app.cli.purge_telemetry --dry-run
    .\\.venv\\Scripts\\python.exe -m app.cli.purge_telemetry --days 90
"""

from __future__ import annotations

import argparse

from app.core.config import get_settings
from app.database.session import SessionLocal
from app.services.activity_service import purge_expired_telemetry


def main() -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(
        description="Purge expired ZORO SENTINEL login telemetry events."
    )
    parser.add_argument(
        "--days",
        type=int,
        default=settings.telemetry_retention_days,
        help=f"Retention period in days (default: {settings.telemetry_retention_days}).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Report how many records would be deleted without modifying the database.",
    )
    args = parser.parse_args()

    if args.days < 1:
        parser.error("--days must be at least 1.")

    db = SessionLocal()
    try:
        count = purge_expired_telemetry(
            db,
            retention_days=args.days,
            dry_run=args.dry_run,
        )
        action = "Would delete" if args.dry_run else "Deleted"
        print(f"{action} {count} login event(s) older than {args.days} day(s).")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
