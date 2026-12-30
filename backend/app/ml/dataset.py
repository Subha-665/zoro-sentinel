"""Reproducible synthetic login behavior dataset generator (strictly separate from prod DB).

Generates normal logins, diverse suspicious attack patterns, legitimate unusual
behavior (false-positive stress test), and cold-start new-user scenarios.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from app.ml.config import DEFAULT_DATA_DIR, FEATURE_NAMES, FEATURE_SCHEMA_VERSION

LABEL_COL = "is_anomaly"
SCENARIO_COL = "scenario"
HAS_HISTORY_COL = "has_history"
SPLIT_COL = "split"


@dataclass(frozen=True)
class DatasetBundle:
    train: pd.DataFrame
    validation: pd.DataFrame
    test: pd.DataFrame
    manifest: dict[str, Any]


def _generate_normal(rng: np.random.Generator, n: int) -> pd.DataFrame:
    hours = rng.choice(np.arange(7, 21), size=n)
    days = rng.choice(np.arange(0, 7), size=n, p=[0.18, 0.18, 0.18, 0.18, 0.16, 0.06, 0.06])
    f5 = rng.choice([0, 1], size=n, p=[0.96, 0.04])
    f15 = f5 + rng.choice([0, 1], size=n, p=[0.95, 0.05])
    f60 = f15 + rng.choice([0, 1], size=n, p=[0.92, 0.08])
    return pd.DataFrame(
        {
            "failed_attempts_last_5_minutes": f5,
            "failed_attempts_last_15_minutes": f15,
            "failed_attempts_last_60_minutes": f60,
            "login_hour_utc": hours,
            "day_of_week_utc": days,
            "is_new_device": rng.choice([0, 1], size=n, p=[0.97, 0.03]),
            "is_new_ip": rng.choice([0, 1], size=n, p=[0.96, 0.04]),
            "seconds_since_last_success": rng.lognormal(mean=10.6, sigma=0.75, size=n).clip(600, 604800),
            "distinct_ips_last_24h": rng.choice([1, 2], size=n, p=[0.92, 0.08]),
            "distinct_devices_last_24h": rng.choice([1, 2], size=n, p=[0.94, 0.06]),
            "recent_success_count_24h": rng.integers(1, 5, size=n),
            "recent_failed_count_24h": f60 + rng.choice([0, 1], size=n, p=[0.93, 0.07]),
            HAS_HISTORY_COL: np.ones(n, dtype=int),
            LABEL_COL: np.zeros(n, dtype=int),
            SCENARIO_COL: "normal",
        }
    )


def _generate_legitimate_unusual(rng: np.random.Generator, n: int) -> pd.DataFrame:
    """Normal users behaving unusually (travel, new laptop, late work) — tests false positives."""
    return pd.DataFrame(
        {
            "failed_attempts_last_5_minutes": rng.choice([0, 1], size=n, p=[0.88, 0.12]),
            "failed_attempts_last_15_minutes": rng.choice([0, 1, 2], size=n, p=[0.80, 0.16, 0.04]),
            "failed_attempts_last_60_minutes": rng.choice([0, 1, 2], size=n, p=[0.74, 0.20, 0.06]),
            "login_hour_utc": rng.choice([0, 1, 2, 3, 21, 22, 23, 6], size=n),
            "day_of_week_utc": rng.integers(0, 7, size=n),
            "is_new_device": rng.choice([0, 1], size=n, p=[0.55, 0.45]),
            "is_new_ip": rng.choice([0, 1], size=n, p=[0.40, 0.60]),
            "seconds_since_last_success": rng.lognormal(mean=11.4, sigma=0.9, size=n).clip(1800, 1209600),
            "distinct_ips_last_24h": rng.choice([1, 2, 3], size=n, p=[0.45, 0.45, 0.10]),
            "distinct_devices_last_24h": rng.choice([1, 2], size=n, p=[0.60, 0.40]),
            "recent_success_count_24h": rng.integers(1, 5, size=n),
            "recent_failed_count_24h": rng.choice([0, 1, 2], size=n, p=[0.70, 0.22, 0.08]),
            HAS_HISTORY_COL: np.ones(n, dtype=int),
            LABEL_COL: np.zeros(n, dtype=int),
            SCENARIO_COL: "legitimate_unusual",
        }
    )


def _generate_cold_start(rng: np.random.Generator, n: int) -> pd.DataFrame:
    """Legitimate first-time users with no prior history."""
    return pd.DataFrame(
        {
            "failed_attempts_last_5_minutes": rng.choice([0, 1], size=n, p=[0.90, 0.10]),
            "failed_attempts_last_15_minutes": rng.choice([0, 1], size=n, p=[0.88, 0.12]),
            "failed_attempts_last_60_minutes": rng.choice([0, 1], size=n, p=[0.85, 0.15]),
            "login_hour_utc": rng.integers(7, 22, size=n),
            "day_of_week_utc": rng.integers(0, 7, size=n),
            "is_new_device": np.ones(n, dtype=int),
            "is_new_ip": np.ones(n, dtype=int),
            "seconds_since_last_success": np.full(n, -1.0),
            "distinct_ips_last_24h": np.zeros(n, dtype=int),
            "distinct_devices_last_24h": np.zeros(n, dtype=int),
            "recent_success_count_24h": np.zeros(n, dtype=int),
            "recent_failed_count_24h": np.zeros(n, dtype=int),
            HAS_HISTORY_COL: np.zeros(n, dtype=int),
            LABEL_COL: np.zeros(n, dtype=int),
            SCENARIO_COL: "cold_start",
        }
    )


def _generate_anomalous(rng: np.random.Generator, n: int) -> pd.DataFrame:
    """Diverse suspicious authentication behaviors."""
    frames: list[pd.DataFrame] = []
    q = n // 4
    rem = n - 3 * q

    # 1. Brute-force / rapid failure burst
    f5_bf = rng.integers(4, 15, size=q)
    f15_bf = f5_bf + rng.integers(0, 10, size=q)
    f60_bf = f15_bf + rng.integers(0, 15, size=q)
    frames.append(
        pd.DataFrame(
            {
                "failed_attempts_last_5_minutes": f5_bf,
                "failed_attempts_last_15_minutes": f15_bf,
                "failed_attempts_last_60_minutes": f60_bf,
                "login_hour_utc": rng.integers(0, 24, size=q),
                "day_of_week_utc": rng.integers(0, 7, size=q),
                "is_new_device": rng.choice([0, 1], size=q, p=[0.25, 0.75]),
                "is_new_ip": rng.choice([0, 1], size=q, p=[0.20, 0.80]),
                "seconds_since_last_success": rng.lognormal(mean=11.0, sigma=1.1, size=q).clip(120, 1500000),
                "distinct_ips_last_24h": rng.integers(1, 5, size=q),
                "distinct_devices_last_24h": rng.integers(1, 4, size=q),
                "recent_success_count_24h": rng.integers(0, 3, size=q),
                "recent_failed_count_24h": f60_bf + rng.integers(0, 12, size=q),
                HAS_HISTORY_COL: np.ones(q, dtype=int),
                LABEL_COL: np.ones(q, dtype=int),
                SCENARIO_COL: "brute_force_burst",
            }
        )
    )

    # 2. Odd-hour unseen device + unseen IP takeover pattern
    frames.append(
        pd.DataFrame(
            {
                "failed_attempts_last_5_minutes": rng.integers(2, 6, size=q),
                "failed_attempts_last_15_minutes": rng.integers(3, 9, size=q),
                "failed_attempts_last_60_minutes": rng.integers(4, 12, size=q),
                "login_hour_utc": rng.choice([1, 2, 3, 4, 5], size=q),
                "day_of_week_utc": rng.integers(0, 7, size=q),
                "is_new_device": np.ones(q, dtype=int),
                "is_new_ip": np.ones(q, dtype=int),
                "seconds_since_last_success": rng.lognormal(mean=13.0, sigma=0.8, size=q).clip(86400, 2592000),
                "distinct_ips_last_24h": rng.integers(3, 7, size=q),
                "distinct_devices_last_24h": rng.integers(2, 6, size=q),
                "recent_success_count_24h": rng.integers(0, 4, size=q),
                "recent_failed_count_24h": rng.integers(5, 16, size=q),
                HAS_HISTORY_COL: np.ones(q, dtype=int),
                LABEL_COL: np.ones(q, dtype=int),
                SCENARIO_COL: "unusual_hour_takeover",
            }
        )
    )

    # 3. Multi-device / multi-IP hopping
    frames.append(
        pd.DataFrame(
            {
                "failed_attempts_last_5_minutes": rng.integers(1, 5, size=q),
                "failed_attempts_last_15_minutes": rng.integers(2, 8, size=q),
                "failed_attempts_last_60_minutes": rng.integers(3, 10, size=q),
                "login_hour_utc": rng.integers(0, 24, size=q),
                "day_of_week_utc": rng.integers(0, 7, size=q),
                "is_new_device": np.ones(q, dtype=int),
                "is_new_ip": np.ones(q, dtype=int),
                "seconds_since_last_success": rng.integers(30, 1200, size=q),
                "distinct_ips_last_24h": rng.integers(5, 14, size=q),
                "distinct_devices_last_24h": rng.integers(4, 10, size=q),
                "recent_success_count_24h": rng.integers(3, 12, size=q),
                "recent_failed_count_24h": rng.integers(4, 20, size=q),
                HAS_HISTORY_COL: np.ones(q, dtype=int),
                LABEL_COL: np.ones(q, dtype=int),
                SCENARIO_COL: "multi_device_ip_hop",
            }
        )
    )

    # 4. Abnormal authentication frequency / automated spraying
    frames.append(
        pd.DataFrame(
            {
                "failed_attempts_last_5_minutes": rng.integers(2, 8, size=rem),
                "failed_attempts_last_15_minutes": rng.integers(4, 14, size=rem),
                "failed_attempts_last_60_minutes": rng.integers(8, 30, size=rem),
                "login_hour_utc": rng.integers(0, 24, size=rem),
                "day_of_week_utc": rng.integers(0, 7, size=rem),
                "is_new_device": rng.choice([0, 1], size=rem, p=[0.30, 0.70]),
                "is_new_ip": rng.choice([0, 1], size=rem, p=[0.15, 0.85]),
                "seconds_since_last_success": rng.integers(5, 300, size=rem),
                "distinct_ips_last_24h": rng.integers(4, 12, size=rem),
                "distinct_devices_last_24h": rng.integers(3, 8, size=rem),
                "recent_success_count_24h": rng.integers(10, 35, size=rem),
                "recent_failed_count_24h": rng.integers(10, 45, size=rem),
                HAS_HISTORY_COL: np.ones(rem, dtype=int),
                LABEL_COL: np.ones(rem, dtype=int),
                SCENARIO_COL: "abnormal_frequency",
            }
        )
    )

    return pd.concat(frames, ignore_index=True)


def _shuffle(df: pd.DataFrame, rng: np.random.Generator) -> pd.DataFrame:
    return df.iloc[rng.permutation(len(df))].reset_index(drop=True)


def generate_synthetic_dataset(
    *,
    total_samples: int = 12000,
    seed: int = 42,
) -> DatasetBundle:
    """Create strictly separated train, validation, and held-out test splits."""
    if total_samples < 500:
        raise ValueError("total_samples must be at least 500.")

    rng = np.random.default_rng(seed)

    # Split ratios: ~58% train, ~17% validation, ~25% held-out test
    n_train = int(total_samples * 0.58)
    n_val = int(total_samples * 0.17)
    n_test = total_samples - n_train - n_val

    # Train split is predominantly normal (unsupervised Isolation Forest fitting)
    tr_norm = int(n_train * 0.90)
    tr_unusual = int(n_train * 0.05)
    tr_cold = n_train - tr_norm - tr_unusual
    train_df = _shuffle(
        pd.concat(
            [
                _generate_normal(rng, tr_norm),
                _generate_legitimate_unusual(rng, tr_unusual),
                _generate_cold_start(rng, tr_cold),
            ],
            ignore_index=True,
        ),
        rng,
    )
    train_df[SPLIT_COL] = "train"

    def _build_eval_split(size: int, split_name: str) -> pd.DataFrame:
        n_norm = int(size * 0.58)
        n_unusual = int(size * 0.12)
        n_cold = int(size * 0.08)
        n_anom = size - n_norm - n_unusual - n_cold
        df = _shuffle(
            pd.concat(
                [
                    _generate_normal(rng, n_norm),
                    _generate_legitimate_unusual(rng, n_unusual),
                    _generate_cold_start(rng, n_cold),
                    _generate_anomalous(rng, n_anom),
                ],
                ignore_index=True,
            ),
            rng,
        )
        df[SPLIT_COL] = split_name
        return df

    val_df = _build_eval_split(n_val, "validation")
    test_df = _build_eval_split(n_test, "test")

    manifest: dict[str, Any] = {
        "provenance": "synthetic_generated",
        "label_note": "Strictly synthetic behavioral samples — never inserted into production tables.",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "random_seed": seed,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_samples": int(total_samples),
        "splits": {
            "train": {
                "count": int(len(train_df)),
                "scenarios": train_df[SCENARIO_COL].value_counts().to_dict(),
            },
            "validation": {
                "count": int(len(val_df)),
                "scenarios": val_df[SCENARIO_COL].value_counts().to_dict(),
                "anomalies": int(val_df[LABEL_COL].sum()),
            },
            "test": {
                "count": int(len(test_df)),
                "scenarios": test_df[SCENARIO_COL].value_counts().to_dict(),
                "anomalies": int(test_df[LABEL_COL].sum()),
            },
        },
    }
    return DatasetBundle(train=train_df, validation=val_df, test=test_df, manifest=manifest)


def save_dataset_bundle(bundle: DatasetBundle, output_dir: Path = DEFAULT_DATA_DIR) -> Path:
    """Persist splits as CSVs plus a provenance manifest JSON."""
    output_dir.mkdir(parents=True, exist_ok=True)
    bundle.train.to_csv(output_dir / "train.csv", index=False)
    bundle.validation.to_csv(output_dir / "validation.csv", index=False)
    bundle.test.to_csv(output_dir / "test.csv", index=False)
    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(json.dumps(bundle.manifest, indent=2), encoding="utf-8")
    return manifest_path


def load_dataset_bundle(data_dir: Path = DEFAULT_DATA_DIR) -> DatasetBundle:
    """Load previously generated synthetic splits and manifest."""
    train = pd.read_csv(data_dir / "train.csv")
    val = pd.read_csv(data_dir / "validation.csv")
    test = pd.read_csv(data_dir / "test.csv")
    manifest = json.loads((data_dir / "manifest.json").read_text(encoding="utf-8"))
    return DatasetBundle(train=train, validation=val, test=test, manifest=manifest)
