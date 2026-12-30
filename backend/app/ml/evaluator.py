"""Held-out evaluation comparing Isolation Forest, Hybrid, and Rule-Based baseline."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from app.ml.config import (
    DEFAULT_ARTIFACTS_DIR,
    DEFAULT_DATA_DIR,
    DEFAULT_DOCS_DIR,
    DEFAULT_ML_CONFIG,
    FEATURE_NAMES,
    MLConfig,
)
from app.ml.dataset import HAS_HISTORY_COL, LABEL_COL, SCENARIO_COL, load_dataset_bundle
from app.ml.model_registry import METADATA_FILENAME, load_trusted_artifact
from app.ml.risk_engine import evaluate_rule_score
from app.ml.schemas import ClassificationMetrics, ConfusionMatrixCounts, ModelMetadata
from app.ml.trainer import normalize_raw_score


def _compute_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_scores: np.ndarray,
) -> ClassificationMetrics:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    roc_auc: float | None = None
    pr_auc: float | None = None
    if len(np.unique(y_true)) == 2:
        roc_auc = round(float(roc_auc_score(y_true, y_scores)), 4)
        pr_auc = round(float(average_precision_score(y_true, y_scores)), 4)

    return ClassificationMetrics(
        accuracy=round(float(accuracy_score(y_true, y_pred)), 4),
        precision=round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        recall=round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        f1_score=round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        false_positive_rate=round(fpr, 4),
        false_negative_rate=round(fnr, 4),
        roc_auc=roc_auc,
        pr_auc=pr_auc,
        confusion_matrix=ConfusionMatrixCounts(
            tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp)
        ),
        sample_count=int(len(y_true)),
    )


def evaluate_model(
    *,
    config: MLConfig = DEFAULT_ML_CONFIG,
    data_dir: Path = DEFAULT_DATA_DIR,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    docs_dir: Path = DEFAULT_DOCS_DIR,
    write_docs: bool = True,
) -> dict[str, Any]:
    """Evaluate trusted local model against held-out test split and rule-based baseline."""
    pipeline, metadata, err = load_trusted_artifact(artifacts_dir)
    if pipeline is None or metadata is None:
        raise RuntimeError(f"Cannot evaluate model; artifact unavailable ({err}).")

    bundle = load_dataset_bundle(data_dir)
    test_df: pd.DataFrame = bundle.test
    x_test = test_df.loc[:, list(FEATURE_NAMES)]
    y_true = test_df[LABEL_COL].to_numpy(dtype=int)

    cal = metadata.score_calibration
    score_low = cal["decision_score_p02"]
    score_high = cal["decision_score_p98"]
    score_anchor = cal.get("decision_score_anchor")
    ml_threshold = cal["ml_anomaly_threshold"]

    raw_scores = pipeline.decision_function(x_test)
    ml_scores = np.array(
        [
            normalize_raw_score(
                s,
                score_low=score_low,
                score_high=score_high,
                score_anchor=score_anchor,
            )
            for s in raw_scores
        ]
    )
    ml_preds = (ml_scores >= ml_threshold).astype(int)

    rule_scores = np.array(
        [
            evaluate_rule_score(
                {**row, "has_history": bool(has_hist)}
            )
            for row, has_hist in zip(
                x_test.to_dict(orient="records"),
                test_df[HAS_HISTORY_COL].tolist(),
                strict=True,
            )
        ]
    )
    rule_preds = (rule_scores >= 35.0).astype(int)

    hybrid_scores = np.clip(
        config.ml_weight * ml_scores + config.rule_weight * rule_scores, 0.0, 100.0
    )
    # Mirror cold-start dampening used by runtime risk_engine.
    for idx, (has_hist, f5) in enumerate(
        zip(test_df[HAS_HISTORY_COL].tolist(), test_df["failed_attempts_last_5_minutes"].tolist(), strict=True)
    ):
        if int(has_hist) == 0 and int(f5) < 3:
            hybrid_scores[idx] = min(hybrid_scores[idx], config.low_max)
    hybrid_preds = (hybrid_scores > config.low_max).astype(int)

    iso_metrics = _compute_metrics(y_true, ml_preds, ml_scores)
    rule_metrics = _compute_metrics(y_true, rule_preds, rule_scores)
    hybrid_metrics = _compute_metrics(y_true, hybrid_preds, hybrid_scores)

    # Separate slice metrics for false-positive stress testing.
    unusual_mask = test_df[SCENARIO_COL] == "legitimate_unusual"
    cold_mask = test_df[SCENARIO_COL] == "cold_start"

    report: dict[str, Any] = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "model_version": metadata.model_version,
        "dataset_provenance": metadata.dataset_provenance,
        "evaluation_note": (
            "Metrics measured strictly on a held-out SYNTHETIC test dataset. "
            "Synthetic performance does NOT guarantee identical real-world detection accuracy."
        ),
        "threshold_used": {
            "ml_anomaly_threshold": ml_threshold,
            "rule_baseline_threshold": 35.0,
            "hybrid_low_max": config.low_max,
        },
        "isolation_forest": iso_metrics.model_dump(),
        "rule_based_baseline": rule_metrics.model_dump(),
        "hybrid_risk_engine": hybrid_metrics.model_dump(),
        "special_slices": {
            "legitimate_unusual": {
                "sample_count": int(unusual_mask.sum()),
                "isolation_forest_fpr": round(float(ml_preds[unusual_mask].mean()), 4)
                if unusual_mask.any()
                else 0.0,
                "hybrid_fpr": round(float(hybrid_preds[unusual_mask].mean()), 4)
                if unusual_mask.any()
                else 0.0,
                "rule_baseline_fpr": round(float(rule_preds[unusual_mask].mean()), 4)
                if unusual_mask.any()
                else 0.0,
            },
            "cold_start": {
                "sample_count": int(cold_mask.sum()),
                "isolation_forest_fpr": round(float(ml_preds[cold_mask].mean()), 4)
                if cold_mask.any()
                else 0.0,
                "hybrid_fpr": round(float(hybrid_preds[cold_mask].mean()), 4)
                if cold_mask.any()
                else 0.0,
                "rule_baseline_fpr": round(float(rule_preds[cold_mask].mean()), 4)
                if cold_mask.any()
                else 0.0,
            },
        },
    }

    # Save JSON report inside artifacts directory.
    eval_path = artifacts_dir / "evaluation_latest.json"
    eval_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Update metadata.json evaluation_summary for API/admin inspection.
    updated_meta = ModelMetadata.model_validate(
        {**metadata.model_dump(), "evaluation_summary": report}
    )
    (artifacts_dir / METADATA_FILENAME).write_text(
        updated_meta.model_dump_json(indent=2), encoding="utf-8"
    )

    if write_docs:
        docs_dir.mkdir(parents=True, exist_ok=True)
        md = _render_markdown_report(report)
        (docs_dir / "ML_EVALUATION.md").write_text(md, encoding="utf-8")

    return report


def _render_markdown_report(report: dict[str, Any]) -> str:
    iso = report["isolation_forest"]
    rule = report["rule_based_baseline"]
    hyb = report["hybrid_risk_engine"]
    slices = report["special_slices"]
    cm = iso["confusion_matrix"]
    hcm = hyb["confusion_matrix"]

    return f"""# ZORO SENTINEL — ML Evaluation Report (Synthetic Held-Out Set)

**Model Version:** `{report['model_version']}`  
**Evaluated At:** `{report['evaluated_at']}`  
**Dataset Provenance:** `{report['dataset_provenance']}`  

> **Important Disclosure:** {report['evaluation_note']}

## Held-Out Comparison

| Metric | Isolation Forest | Rule-Based Baseline | Hybrid (60% ML / 40% Rules) |
| --- | ---: | ---: | ---: |
| Sample Count | {iso['sample_count']} | {rule['sample_count']} | {hyb['sample_count']} |
| Accuracy | {iso['accuracy']:.4f} | {rule['accuracy']:.4f} | {hyb['accuracy']:.4f} |
| Precision | {iso['precision']:.4f} | {rule['precision']:.4f} | {hyb['precision']:.4f} |
| Recall | {iso['recall']:.4f} | {rule['recall']:.4f} | {hyb['recall']:.4f} |
| F1 Score | {iso['f1_score']:.4f} | {rule['f1_score']:.4f} | {hyb['f1_score']:.4f} |
| False Positive Rate (FPR) | {iso['false_positive_rate']:.4f} | {rule['false_positive_rate']:.4f} | {hyb['false_positive_rate']:.4f} |
| False Negative Rate (FNR) | {iso['false_negative_rate']:.4f} | {rule['false_negative_rate']:.4f} | {hyb['false_negative_rate']:.4f} |
| ROC-AUC | {iso['roc_auc']} | {rule['roc_auc']} | {hyb['roc_auc']} |
| PR-AUC | {iso['pr_auc']} | {rule['pr_auc']} | {hyb['pr_auc']} |

## Confusion Matrices

### Isolation Forest (Validation-Tuned Threshold: `{report['threshold_used']['ml_anomaly_threshold']}`)
- **TN:** {cm['tn']} · **FP:** {cm['fp']}
- **FN:** {cm['fn']} · **TP:** {cm['tp']}

### Hybrid Risk Engine (Threshold: `> {report['threshold_used']['hybrid_low_max']}`)
- **TN:** {hcm['tn']} · **FP:** {hcm['fp']}
- **FN:** {hcm['fn']} · **TP:** {hcm['tp']}

## False-Positive Stress-Test Slices

| Slice | Samples | Isolation Forest FPR | Rule Baseline FPR | Hybrid FPR |
| --- | ---: | ---: | ---: | ---: |
| Legitimate Unusual | {slices['legitimate_unusual']['sample_count']} | {slices['legitimate_unusual']['isolation_forest_fpr']:.4f} | {slices['legitimate_unusual']['rule_baseline_fpr']:.4f} | {slices['legitimate_unusual']['hybrid_fpr']:.4f} |
| Cold Start (New User) | {slices['cold_start']['sample_count']} | {slices['cold_start']['isolation_forest_fpr']:.4f} | {slices['cold_start']['rule_baseline_fpr']:.4f} | {slices['cold_start']['hybrid_fpr']:.4f} |
"""
