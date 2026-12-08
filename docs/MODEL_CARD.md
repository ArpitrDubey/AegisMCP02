# AegisMCP02 — Model Card

## Model Overview

- **Model Name:** AegisMCP02 Hybrid ML Threat Classifier (`LinearSVC` calibrated with Platt/sigmoid scaling over TF-IDF unigrams & bigrams)
- **Version:** `1.0.0` (saved in `backend/models/classifier.joblib`, metadata in `backend/models/model_card.json`)
- **Task:** Binary classification of MCP tool calls (`0 = benign`, `1 = malicious`) returning calibrated threat probability `[0.0, 1.0]`.
- **Feature Representation:** `TfidfVectorizer(ngram_range=(1, 2), max_features=3000, sublinear_tf=True)` yielding 1,985 vocabulary terms.
- **Explainability:** Per-prediction top-5 contributing TF-IDF features computed via input term inverse transform dot-producted with linear classifier coefficients.
- **Drift Detection:** Rolling window (25 calls) mean probability compared against corpus baseline mean (`0.3535`), triggering an alert if `|rolling_mean - baseline_mean| > 0.20`.

## Training & Holdout Comparison

Trained and compared across three scikit-learn architectures on the 170-sample corpus (60 attacks across 6 categories + 110 benign Windows developer calls) using a 75/25 stratified split (`random_state=42`):

| Candidate Model | Accuracy | Precision | Recall | F1 Score | ROC AUC |
| --- | --- | --- | --- | --- | --- |
| **LinearSVC (Selected)** | **0.9070** | **0.9231** | **0.8000** | **0.8571** | **0.9381** |
| LogisticRegression | 0.8837 | 0.9167 | 0.7333 | 0.8148 | 0.9381 |
| RandomForest | 0.7907 | 1.0000 | 0.4000 | 0.5714 | 0.8714 |

5-Fold Stratified Cross-Validation ML F1: **0.9644 ± 0.0338** (see `docs/EVALUATION.md` for full hybrid evaluation).

## Intended Use & Out-of-Scope Use

- **Intended Use:** Real-time local pre-execution scoring alongside deterministic YAML rules (`rules.yaml`) and zero-trust policy (`policy.yaml`) inside AegisMCP02.
- **Out-of-Scope Use:** Standalone deployment without deterministic rules/policy gates, or inspecting arbitrary binary executables/malware PE files.

## Limitations & Biases

- Trained on a curated 170-sample academic corpus; novel obfuscation encodings or domain-specific enterprise tool names not seen in training may shift scores, making the YAML rule layer and HITL gate essential defense-in-depth layers.
- Benign samples reflect typical Windows software engineering workflows (`git`, `read_file`, `search_docs`, `query_db_readonly`); non-dev workflows may benefit from adding domain examples to `corpus/benign.json` and re-running `python backend/models/train.py`.
