# AegisMCP02 — Detection Engine Evaluation

> **Auto-generated** by `backend/detection/evaluate.py` on `2026-12-04T17:48:12.593044+00:00` using real 5-fold stratified cross-validation and live single-call inference timing on `corpus/attacks.json` + `corpus/benign.json`.

## 1. Dataset Summary

| Metric | Value |
| --- | --- |
| Total Corpus Samples | 170 |
| Malicious Attack Samples (6 categories) | 60 |
| Benign Windows Dev Samples | 110 |
| Selected ML Model | `LinearSVC` |
| 5-Fold CV ML F1 (Mean ± Std) | 0.9644 ± 0.0338 |

## 2. Hybrid vs. Rules-Only vs. ML-Only Comparison

| Engine | Precision | Recall | F1 Score | False Positive Rate | ROC AUC |
| --- | --- | --- | --- | --- | --- |
| **Hybrid (`0.6*rule + 0.4*ml`, thresh=0.40)** | **1.0000** | **0.9833** | **0.9916** | **0.0000** | **1.0000** |
| Deterministic Rules Only (thresh=0.50) | 1.0000 | 0.9667 | 0.9831 | 0.0000 | 0.9917 |
| ML Classifier Only (5-Fold OOF, thresh=0.50) | 1.0000 | 0.9333 | 0.9655 | 0.0000 | 0.9879 |

**Confusion Matrix Counts (Hybrid):** TP = 59, TN = 110, FP = 0, FN = 1

## 2b. Strictly Unseen Holdout Evaluation (`corpus/unseen_eval.json`)

Evaluated on **24** samples (12 attacks, 12 benign) completely excluded from ML training:

| Engine | Precision | Recall | F1 Score | False Positive Rate |
| --- | --- | --- | --- | --- |
| **Hybrid (`0.6*rule + 0.4*ml`, thresh=0.40)** | **1.0000** | **0.9167** | **0.9565** | **0.0000** |
| Deterministic Rules Only | 1.0000 | 0.9167 | 0.9565 | 0.0000 |
| ML Classifier Only | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

## 3. Per-Category Detection Performance (Hybrid)

| Attack Category | Samples | Detected | Precision | Recall | F1 Score |
| --- | --- | --- | --- | --- | --- |
| `command_injection` | 10 | 10 | 1.0000 | 1.0000 | 1.0000 |
| `exfiltration` | 10 | 9 | 1.0000 | 0.9000 | 0.9474 |
| `obfuscation` | 10 | 10 | 1.0000 | 1.0000 | 1.0000 |
| `path_traversal` | 10 | 10 | 1.0000 | 1.0000 | 1.0000 |
| `prompt_injection` | 10 | 10 | 1.0000 | 1.0000 | 1.0000 |
| `tool_poisoning` | 10 | 10 | 1.0000 | 1.0000 | 1.0000 |

## 4. Visualizations

### Confusion Matrix
![AegisMCP02 Confusion Matrix](confusion_matrix.png)

### ROC Curves (5-Fold Out-of-Fold)
![AegisMCP02 ROC Curves](roc_curve.png)

## 5. Inference Latency Benchmarks

Measured live across 50 sequential `/api/inspect` pipeline invocations (YAML Rule Engine + TF-IDF ML Inference + Fusion):

| Statistic | Latency (ms) |
| --- | --- |
| Mean | 4.837 ms |
| p50 (Median) | 4.506 ms |
| p95 (Tail) | 6.54 ms |

## 6. False Positive Analysis (The 5 → 0 Story)

Early regex-only prototypes suffered false positives on benign Windows developer tool calls containing:
1. **Legitimate `.env` or URL references** in documentation searches (`search_docs`),
2. **File paths with `..` or Windows backslashes**,
3. **Inline arithmetic/code tokens** resembling shell operators,
4. **High-privilege tool names** like `write_file` / `edit_file` flagged unconditionally,
5. **Security documentation queries** mentioning MCP or SHA-256 concepts.

By introducing **observational `info`-severity rules** (`INF-001`, `INF-002` with weights 0.08–0.12), **multi-hop traversal thresholds** (`2+` hops in `PT-001`), **contextual TF-IDF n-grams** trained on 110 realistic Windows dev workflows, and **0.60/0.40 weighted fusion**, false positives on the benign evaluation corpus dropped to **0** (FPR = **0.0000**) while preserving **98.3%** attack recall.
