# ZORO SENTINEL — ML Evaluation Report (Synthetic Held-Out Set)

**Model Version:** `isoforest-20261230075820`  
**Evaluated At:** `2026-12-30T07:58:23.604250+00:00`  
**Dataset Provenance:** `synthetic_generated`  

> **Important Disclosure:** Metrics measured strictly on a held-out SYNTHETIC test dataset. Synthetic performance does NOT guarantee identical real-world detection accuracy.

## Held-Out Comparison

| Metric | Isolation Forest | Rule-Based Baseline | Hybrid (60% ML / 40% Rules) |
| --- | ---: | ---: | ---: |
| Sample Count | 3001 | 3001 | 3001 |
| Accuracy | 0.9910 | 0.9953 | 0.9773 |
| Precision | 0.9717 | 0.9793 | 0.9067 |
| Recall | 0.9879 | 1.0000 | 1.0000 |
| F1 Score | 0.9797 | 0.9895 | 0.9511 |
| False Positive Rate (FPR) | 0.0081 | 0.0060 | 0.0291 |
| False Negative Rate (FNR) | 0.0121 | 0.0000 | 0.0000 |
| ROC-AUC | 0.9997 | 1.0 | 1.0 |
| PR-AUC | 0.9989 | 1.0 | 1.0 |

## Confusion Matrices

### Isolation Forest (Validation-Tuned Threshold: `50.0`)
- **TN:** 2321 · **FP:** 19
- **FN:** 8 · **TP:** 653

### Hybrid Risk Engine (Threshold: `> 34.0`)
- **TN:** 2272 · **FP:** 68
- **FN:** 0 · **TP:** 661

## False-Positive Stress-Test Slices

| Slice | Samples | Isolation Forest FPR | Rule Baseline FPR | Hybrid FPR |
| --- | ---: | ---: | ---: | ---: |
| Legitimate Unusual | 360 | 0.0222 | 0.0389 | 0.1889 |
| Cold Start (New User) | 240 | 0.0458 | 0.0000 | 0.0000 |
