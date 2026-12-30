# ZORO SENTINEL — ML Architecture

## Package Layout (`backend/app/ml/`)
- `config.py`: `MLConfig`, version constants (`FEATURE_SCHEMA_VERSION = "v1.0"`), validated hybrid weights (`0.60 / 0.40`), risk thresholds (`LOW: 0–34`, `MEDIUM: 35–69`, `HIGH: 70–100`).
- `schemas.py`: Pydantic contracts for metadata, predictions, explanations, risk assessments, and metrics.
- `dataset.py`: Reproducible synthetic dataset generator (`12,000` samples default, seed `42`), split strictly into `train` (normal-only unsupervised fitting), `validation` (normalization/threshold tuning), and `test` (held-out labeled evaluation including `legitimate_unusual` and `cold_start` slices). Stored outside production tables in gitignored `backend/ml_data/`.
- `preprocessing.py`: Scikit-learn `FeaturePreprocessor` fitted strictly on training data:
  1. Range clipping & NaN/inf sanitization across the exact 12 ordered Phase 3 features.
  2. Explicit cold-start indicator (`missing_elapsed`) + training-median imputation for `seconds_since_last_success`.
  3. `log1p` transform on skewed counts and elapsed seconds.
  4. Cyclical `sin`/`cos` encoding for `login_hour_utc` (period 24) and `day_of_week_utc` (period 7).
  5. `StandardScaler` fit strictly on training data.
- `trainer.py`: Fits `Pipeline([("preprocess", FeaturePreprocessor()), ("model", IsolationForest(n_estimators=200, contamination=0.05, random_state=42))])`, tunes raw decision-function anchor (`decision_score_anchor`) on validation F1, and saves trusted artifact.
- `model_registry.py`: Writes/verifies `model.joblib`, `model.sha256`, and `metadata.json`. Rejects untrusted origins, checksum mismatches, and incompatible feature schemas.
- `predictor.py`: Singleton thread-safe loader initialized once at FastAPI startup. Runs inference in a bounded `ThreadPoolExecutor(max_workers=2)` with graceful `rules_fallback` when artifacts are missing/invalid.
- `risk_engine.py`: Hybrid scoring (`60% ML + 40% deterministic rules`), clamped `0–100`. Avoids double-counting failed-attempt windows (single max bucket), dampens cold-start users without failure bursts, and never penalizes missing geolocation.
- `explanations.py`: Deterministic rule-based explanations with `reason_code`, `explanation`, `evidence`, `severity`, and explicit limitation noting they are **not** exact Isolation Forest feature attributions (e.g. SHAP).
- `evaluator.py`: Evaluates Isolation Forest, Rule-Based Baseline, and Hybrid Engine on the held-out synthetic test split and generates `evaluation_latest.json` and `docs/ML_EVALUATION.md`.

## Feature Schema (`v1.0` — 12 Ordered Inputs)
Reused directly from Phase 3 `app/services/feature_extraction.py` (`created_at < reference_time`, zero future leakage):
1. `failed_attempts_last_5_minutes`
2. `failed_attempts_last_15_minutes`
3. `failed_attempts_last_60_minutes`
4. `login_hour_utc`
5. `day_of_week_utc`
6. `is_new_device`
7. `is_new_ip`
8. `seconds_since_last_success`
9. `distinct_ips_last_24h`
10. `distinct_devices_last_24h`
11. `recent_success_count_24h`
12. `recent_failed_count_24h`

`has_history` is passed alongside for cold-start handling. No passwords, emails, tokens, or raw IP addresses are ever passed to ML models.

## Piecewise Validation-Anchored Normalization
Maps Isolation Forest `decision_function` (lower = more anomalous) monotonically to `0–100` (higher = more unusual):
- `raw >= p98` → `0.0`
- `raw == validation_anchor` → `50.0`
- `raw <= p02` → `100.0`

## Retraining Instructions (Local CLI Only)
```powershell
cd backend
.\.venv\Scripts\Activate.ps1
python -m app.cli.generate_dataset --samples 12000 --seed 42
python -m app.cli.train_model --n-estimators 200 --contamination 0.05 --seed 42
python -m app.cli.evaluate_model
python -m app.cli.model_status
# Restart the FastAPI server to load the newly registered artifact
```
