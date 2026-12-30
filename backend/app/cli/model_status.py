"""CLI command to inspect trusted local ML model status and metadata.

Usage (from backend/):
    .\\.venv\\Scripts\\python.exe -m app.cli.model_status
"""

from __future__ import annotations

import json

from app.ml.model_registry import load_trusted_artifact


def main() -> int:
    pipeline, metadata, err = load_trusted_artifact()
    if pipeline is None or metadata is None:
        print(json.dumps({"available": False, "error": err}, indent=2))
        return 1
    print(
        json.dumps(
            {
                "available": True,
                "model_version": metadata.model_version,
                "algorithm": metadata.algorithm,
                "feature_schema_version": metadata.feature_schema_version,
                "trained_at": metadata.trained_at,
                "dataset_provenance": metadata.dataset_provenance,
                "training_samples": metadata.training_samples,
                "score_calibration": metadata.score_calibration,
                "artifact_sha256": metadata.artifact_sha256,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
