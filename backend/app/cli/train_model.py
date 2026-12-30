"""CLI command to train the Isolation Forest pipeline on local dataset splits.

Usage (from backend/):
    .\\.venv\\Scripts\\python.exe -m app.cli.train_model --n-estimators 200 --contamination 0.05
"""

from __future__ import annotations

import argparse
import json

from app.ml.config import DEFAULT_ARTIFACTS_DIR, DEFAULT_DATA_DIR, MLConfig
from app.ml.trainer import train_isolation_forest


def main() -> int:
    parser = argparse.ArgumentParser(description="Train ZORO SENTINEL Isolation Forest model.")
    parser.add_argument("--n-estimators", type=int, default=200)
    parser.add_argument("--contamination", type=float, default=0.05)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    cfg = MLConfig(
        n_estimators=args.n_estimators,
        contamination=args.contamination,
        random_state=args.seed,
    )
    _pipeline, metadata = train_isolation_forest(
        config=cfg,
        data_dir=DEFAULT_DATA_DIR,
        artifacts_dir=DEFAULT_ARTIFACTS_DIR,
    )
    print(f"Trained trusted local artifact: {metadata.model_version}")
    print(json.dumps(metadata.model_dump(exclude={"evaluation_summary"}), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
