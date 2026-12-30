# ZORO SENTINEL — Model Card (`isoforest-20261230075820`)

## Model Details
- **Algorithm:** `sklearn.ensemble.IsolationForest` (unsupervised)
- **Library Version:** `scikit-learn 1.6.1` (pinned `<1.10.0` for Windows 11 Smart App Control compatibility)
- **Model Version:** `isoforest-20261230075820`
- **Feature Schema:** `v1.0` (12 behavioral features → 15 engineered numeric columns)
- **Hyperparameters:** `n_estimators=200`, `contamination=0.05`, `random_state=42`, `max_samples="auto"`
- **Hybrid Formula:** `0.60 × normalized_ml_score + 0.40 × rule_based_score` (clamped `0–100`)
- **Risk Thresholds:** `LOW` (`0–34`), `MEDIUM` (`35–69`), `HIGH` (`70–100`)

## Intended Use
- Produce **advisory behavioral risk scores** and deterministic rule-based explanations for login events inside ZORO SENTINEL.
- Help security analysts prioritize suspicious authentication patterns for review.

## Out-of-Scope / Prohibited Use
- Do **not** treat scores as calibrated attack probabilities or proof of unauthorized access.
- Do **not** automatically lock out, ban, or punish users solely on the basis of this score (authentication decisions remain unaffected in Phase 4).

## Training Data & Provenance
- **Source:** Reproducible **synthetic** behavioral dataset (`seed=42`, `12,000` total samples; `train=6,959`, `validation=2,040`, `test=3,001`).
- **Train Split Composition:** Normal (`6,263`), Cold-Start (`349`), Legitimate Unusual (`347`) — zero labeled attack traffic in unsupervised training.
- **No PII:** Contains zero passwords, emails, tokens, or raw IP addresses.

## Evaluation Summary (Held-Out Synthetic Test Set, `n=3,001`)
See [ML_EVALUATION.md](ML_EVALUATION.md) for full comparison and confusion matrices:
- **Isolation Forest:** Accuracy `0.9910`, Precision `0.9717`, Recall `0.9879`, F1 `0.9797`, FPR `0.0081`, ROC-AUC `0.9997`
- **Hybrid Risk Engine (`> 34.0`):** Accuracy `0.9773`, Precision `0.9067`, Recall `1.0000`, F1 `0.9511`, FPR `0.0291`, Cold-Start FPR `0.0000`, Legitimate Unusual FPR `0.1889`

## Limitations & Ethical Considerations
- **Synthetic-to-Real Gap:** High synthetic benchmark metrics do **not** reflect real-world production distribution drift, adversarial evasion, or corporate VPN behavior.
- **Legitimate Unusual False Positives:** Users traveling, switching to a new laptop, and working off-peak hours simultaneously currently produce an `18.89%` FPR under the hybrid `> 34.0` threshold (mostly landing in `MEDIUM` advisory review).
- **Explainability:** Textual explanations are deterministic rule signals, not exact Isolation Forest path-depth/SHAP attributions.
- **Model Governance:** Only locally generated artifacts passing SHA-256 checksum, schema version, and `TRUSTED_ARTIFACT_ORIGIN` checks are deserialized.
