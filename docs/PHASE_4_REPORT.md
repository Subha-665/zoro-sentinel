# ZORO SENTINEL — Phase 4 Report (AI/ML Anomaly Detection + Branding Update)

**Date:** 2026-12-30  
**Scope:** Phase 4 (AI/ML Anomaly Detection) + Exact Branding Update  
**Status:** Complete (ready for review & Phase 5 approval)

---

## 1. Branding Update Applied
- **Exact Name:** `ZORO SENTINEL` (`#D6DFE8` Platinum Silver)
- **Exact Subtitle:** `Unauthorized Access & Login Anomaly Detector` (`#8995A5` Brushed Steel — no "AI-Powered" prefix)
- **Tagline Preserved:** `DETECT • DEFEND • PROTECT`
- Updated across: Landing hero, Login page, Registration page, Dashboard header, Sidebar branding (responsive wrapping), Auth layout, Public footer, browser `<title>` (`index.html`), and `README.md`.
- Source scan confirmed zero remaining `"AI-Powered"` strings in `frontend/src` or `backend/app`.

---

## 2. Implemented ML Architecture (`backend/app/ml/`)
- Modules: `config.py`, `schemas.py`, `dataset.py`, `preprocessing.py`, `model_registry.py`, `trainer.py`, `evaluator.py`, `explanations.py`, `risk_engine.py`, `predictor.py`.
- Reuses Phase 3 leak-free `LoginBehaviorFeatures` (12 ordered inputs + `has_history`), versioned `v1.0`.
- `FeaturePreprocessor`: range clipping, NaN/inf sanitization, cold-start missing elapsed indicator + training median imputation, `log1p` skewed transforms, cyclical `sin`/`cos` time encoding, `StandardScaler` fit strictly on train split.
- Trusted local artifacts verified via SHA-256 checksum, `feature_schema_version`, and `trusted_origin == "zoro_sentinel_local_cli"`.
- Singleton `AnomalyPredictor` loaded once during FastAPI startup (`ml_available=True`), runs in bounded `ThreadPoolExecutor(max_workers=2)`, falls back gracefully to `rules_fallback`.
- CLIs: `generate_dataset`, `train_model`, `evaluate_model`, `model_status`, `score_historical`.

---

## 3. Dataset & Model Configuration
- **Dataset:** Reproducible **synthetic** dataset (`seed=42`, `12,000` samples; gitignored `backend/ml_data/`):
  - `train`: `6,959` (normal `6,263`, cold_start `349`, legitimate_unusual `347`)
  - `validation`: `2,040` (`450` anomalies; used strictly for score anchor & threshold tuning)
  - `test`: `3,001` (`661` anomalies; held-out evaluation)
- **Algorithm:** `IsolationForest(n_estimators=200, contamination=0.05, random_state=42, max_samples="auto")`
- **Model Version:** `isoforest-20261230075820`
- **Library Pin:** `scikit-learn==1.6.1` (`>=1.6.1,<1.10.0`) because Windows 11 Smart App Control blocked `_kd_tree.pyd` inside the brand-new `scikit-learn 1.10.0` wheel.
- **Validation Calibration:** Piecewise monotonic mapping (`p98 → 0.0`, `anchor -0.066385 → 50.0`, `p02 → 100.0`; `validation_best_f1 = 0.9912`).

---

## 4. Actual Held-Out Synthetic Evaluation Metrics (`n=3,001`)
Full details in [ML_EVALUATION.md](ML_EVALUATION.md) and [MODEL_CARD.md](MODEL_CARD.md).

| Metric | Isolation Forest | Rule Baseline | Hybrid (60% ML / 40% Rules) |
| --- | ---: | ---: | ---: |
| Accuracy | `0.9910` | `0.9953` | `0.9773` |
| Precision | `0.9717` | `0.9793` | `0.9067` |
| Recall | `0.9879` | `1.0000` | `1.0000` |
| F1 Score | `0.9797` | `0.9895` | `0.9511` |
| FPR | `0.0081` | `0.0060` | `0.0291` |
| FNR | `0.0121` | `0.0000` | `0.0000` |
| ROC-AUC | `0.9997` | `1.0000` | `1.0000` |
| PR-AUC | `0.9989` | `1.0000` | `1.0000` |

- **Isolation Forest Confusion Matrix:** `TN=2321, FP=19, FN=8, TP=653`
- **Hybrid Confusion Matrix:** `TN=2272, FP=68, FN=0, TP=661`
- **Special Slices:**
  - `legitimate_unusual` (`n=360`): Isolation Forest FPR `0.0222`, Rule FPR `0.0389`, Hybrid FPR `0.1889` (improved from `0.7500` after validation-anchored calibration).
  - `cold_start` (`n=240`): Isolation Forest FPR `0.0458`, Rule FPR `0.0000`, Hybrid FPR `0.0000`.

---

## 5. Database Migration & API Endpoints
- Migration `f45e1a30d1ff` (`create anomaly_assessments and ml_model_metadata tables`, revises `220636807a18`):
  - Full round-trip verified on disposable SQLite DB.
  - Non-destructive `upgrade head` applied to `backend/zoro_sentinel.db` preserving all prior accounts/sessions/events.
  - `ON DELETE CASCADE` on `login_event_id` automatically deletes assessments during telemetry retention purges.
- Endpoints (`/api/v1`):
  - `GET /anomalies/me`, `GET /anomalies/me/summary`, `GET /anomalies/me/{assessment_id}`
  - `GET /admin/anomalies`, `GET /admin/anomalies/summary`, `GET /admin/anomalies/{assessment_id}`
  - `GET /admin/ml/status`, `GET /admin/ml/metrics`

---

## 6. Verification Results

| Check | Result | Notes |
| --- | --- | --- |
| Backend pytest suite (`tests -v`) | **PASSED (42/42)** | 9 Phase 1 + 17 Phase 2 + 9 Phase 3 + 7 Phase 4 tests in `17.53s` |
| Alembic disposable round-trip & app DB upgrade | **PASSED** | `f45e1a30d1ff (head)` |
| Dataset gen + train + eval + status CLIs | **PASSED** | `isoforest-20261230075820`, SHA-256 verified |
| Frontend `npm run typecheck` & `npm run build` | **PASSED** | 0 TS errors; built in `11.71s` |
| Frontend `npm audit --audit-level=moderate` | **PASSED** | `0 vulnerabilities` |
| Backend `pip-audit -r requirements.txt` | **PASSED** | `No known vulnerabilities found` |
| Secret / web-storage / branding scan | **PASSED** | 0 secrets, 0 web storage, 0 `"AI-Powered"` remnants |
| Live E2E proxy smoke test (`localhost:5173`) | **PASSED** | Auto-scored `ml_hybrid` (`47.28 MEDIUM` after 1 failed + new device/IP), admin ML `403` for normal user, SPA `/anomalies` & `/admin/ml` `200`, smoke user cleaned up |
| Automated browser visual/interactive QA | **NOT EXECUTED** | Chrome remote debugging (`DevToolsActivePort`) unavailable (`403`) |

---

## 7. Remaining Issues & Limitations
- **Synthetic vs. real-world gap:** Evaluation metrics reflect synthetic distributions only and will differ on real organizational traffic.
- **Legitimate unusual FPR:** Combined travel + new device + odd hour patterns produce `18.89%` FPR under the hybrid `> 34.0` threshold (mostly landing in `MEDIUM` advisory review).
- **Rule-based explanations:** Human-readable explanations are deterministic security signals, not exact Isolation Forest path-depth/SHAP attributions.
- **Smart App Control pin:** `scikit-learn` is pinned to `>=1.6.1,<1.10.0` due to Windows 11 blocking `1.10.0`'s `_kd_tree.pyd`.
- **Vite chunk warning:** Bundle size `929.52 kB`; code-splitting queued for Phase 8.
