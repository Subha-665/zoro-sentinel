"""CLI command to generate reproducible synthetic login behavior datasets.

Usage (from backend/):
    .\\.venv\\Scripts\\python.exe -m app.cli.generate_dataset --samples 12000 --seed 42
"""

from __future__ import annotations

import argparse
import json

from app.ml.config import DEFAULT_DATA_DIR, DEFAULT_ML_CONFIG
from app.ml.dataset import generate_synthetic_dataset, save_dataset_bundle


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate synthetic login behavior dataset (separate from production DB)."
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=DEFAULT_ML_CONFIG.default_total_samples,
        help="Total synthetic samples across train/validation/test (min 500, default 12000).",
    )
    parser.add_argument("--seed", type=int, default=42, help="Reproducible random seed.")
    args = parser.parse_args()

    bundle = generate_synthetic_dataset(total_samples=args.samples, seed=args.seed)
    manifest_path = save_dataset_bundle(bundle, DEFAULT_DATA_DIR)
    print(f"Synthetic dataset generated successfully: {manifest_path}")
    print(json.dumps(bundle.manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
