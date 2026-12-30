"""CLI command to evaluate the trained model against the held-out test split.

Usage (from backend/):
    .\\.venv\\Scripts\\python.exe -m app.cli.evaluate_model
"""

from __future__ import annotations

import json

from app.ml.evaluator import evaluate_model


def main() -> int:
    report = evaluate_model(write_docs=True)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
