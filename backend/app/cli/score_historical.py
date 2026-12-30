"""Optional CLI command to score historical unscored login events in bounded batches.

Usage (from backend/):
    .\\.venv\\Scripts\\python.exe -m app.cli.score_historical --batch-size 100
"""

from __future__ import annotations

import argparse

from app.database.session import SessionLocal
from app.ml.predictor import AnomalyPredictor
from app.services.anomaly_service import score_unscored_historical_events


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Assess unscored historical login events in bounded batches."
    )
    parser.add_argument("--batch-size", type=int, default=100)
    args = parser.parse_args()
    if args.batch_size < 1 or args.batch_size > 1000:
        parser.error("--batch-size must be between 1 and 1000.")

    predictor = AnomalyPredictor()
    try:
        count = score_unscored_historical_events(
            SessionLocal,
            predictor,
            batch_size=args.batch_size,
        )
        print(f"Scored {count} historical login event(s) (mode={'ml_hybrid' if predictor.is_available else 'rules_fallback'}).")
        return 0
    finally:
        predictor.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
