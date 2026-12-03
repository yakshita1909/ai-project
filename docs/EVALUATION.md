# Offline Evaluation Guide: Agent 1 (ML) & Agent 3 (Laya)

This guide explains how to evaluate **Agent 1 (`MLAgent`)** and **Agent 3 (`LayaAgent`)** separately on local labeled email corpora without training, fine-tuning, recalibrating, or making any network calls.

---

## 1. Hard Safety & Privacy Guarantees

- **Evaluation only:** Running `eval-baseline` never modifies agent weights, training data, prediction logic, or `calibration_status`.
- **100% offline:** Gemini (`ENABLE_GEMINI=false`) and Domain Intelligence (`ENABLE_DOMAIN_INTEL=false`) are forced off in-process. No URLs are opened, no attachments are executed, and no datasets or model weights are downloaded.
- **No email text in outputs:** Logs, locked split files (`eval/splits/`), immutable JSON run records (`eval/runs/`), Markdown reports (`eval/reports/`), and the System Status UI store **IDs, counts, and SHA-256 hashes only**.
- **Strict label isolation:** Gold labels are stored separately from `EvalRecord` objects and are never passed into `EmailParser`, `MLAgent`, or `LayaAgent`.
- **Real local Laya only:** Every reported Laya score comes from the real local `laya` model (`convaiinnovations/laya-typed-decisions` at the pinned revision). If Laya weights or runtime are unavailable, the Laya evaluation stops and records `UNAVAILABLE` instead of substituting mocks or stubs.

---

## 2. Placing Labeled Datasets (`data/raw/`)

Place local labeled datasets under `data/raw/` (this directory is listed in `.gitignore` and never committed):

- **CSV:** e.g. `data/raw/my_corpus.csv` with explicit subject/body (or combined text) and label columns.
- **JSONL:** e.g. `data/raw/my_corpus.jsonl` with one JSON object per line.
- **`.eml` folder (`eml_dir`):** e.g. `data/raw/my_eml/<label_folder>/*.eml`, where the immediate subfolder name provides the raw label (`label_column: "_folder"`).

---

## 3. Configuration Files

### A. `eval/datasets.yaml`
Maps each dataset source:
- `name`, `source_name`, `path`, `format` (`csv | jsonl | eml_dir`)
- `text_columns`: `subject`, `body`, `from`, `date`, or `combined`
- `label_column` and `label_map_id` (key from `eval/label_maps.yaml`)
- `year` (optional integer, used to flag aged corpora)
- `group_column` / `template_column` (optional: keeps related emails or campaigns strictly on one side of the train/test split)
- `synthetic` (`true | false`) and `same_source_as_training` (`true | false`)
- `enabled` (`true | false`)

### B. `eval/label_maps.yaml`
Maps raw dataset labels to canonical agent classes (`PHISHING`, `SPAM`, `SUSPICIOUS`, `LEGITIMATE`).
- **No silent conversions:** Never map `SPAM` to `PHISHING`. Use `binary_spam_vs_legitimate` (`0=LEGITIMATE, 1=SPAM`) for spam corpora and `binary_phishing_vs_legitimate` (`0=LEGITIMATE, 1=PHISHING`) only for verified phishing corpora.
- **Label-mismatch refusal:** If a dataset contains unmapped raw labels or labels outside `{PHISHING, SPAM, SUSPICIOUS, LEGITIMATE}` (e.g., `GENERIC_THREAT` from a merged spam+phishing CSV), the evaluator reports the mismatch explicitly in `label_mismatches` rather than producing a misleading accuracy number.

### C. `eval/eval_config.yaml`
Pins all evaluation parameters:
- **Split (`split`):** `seed: 42`, `test_fraction: 0.20`, `split_file: eval/splits/locked_test_split.json`, `max_test_examples_per_source: null`.
- **Near-duplicate detection (`near_duplicate`):**
  - Default method: `char_ngram_jaccard` (`shingle_size: 5`, `num_perm: 64`, `bands: 16`, `threshold: 0.85`).
  - Checks train-reserved vs test pairs (exact Jaccard verification after LSH candidate discovery on large corpora) and excludes near-duplicate test records.
- **Bootstrap CIs (`bootstrap`):** `n_resamples: 1000`, `confidence_level: 0.95`, `seed: 42`.
- **Calibration (`calibration`):** `ece_bins: 10`.
- **Limited-result thresholds (`limited_thresholds`):**
  - `min_test_examples: 200`
  - `min_per_class_examples: 30`
  - `max_age_years: 5`
  - `flag_synthetic: true`
  - `flag_same_source_as_training: true`
- **Locked Laya question config (`laya`):**
  - `questions_config_path: config/laya_questions.v1.json`
  - `expected_questions_version: "1.0.0"`
  - Changing Laya's question config invalidates reuse of an older locked test split and requires bumping the config version and generating a brand-new split.

---

## 4. Running the Evaluation Offline

```powershell
python scripts/manage.py eval-baseline
```

Optional flags:
- `--config <path>`: alternate `eval_config.yaml`
- `--datasets <path>`: alternate `datasets.yaml`
- `--label-maps <path>`: alternate `label_maps.yaml`
- `--regenerate-split`: explicitly regenerate `eval/splits/locked_test_split.json` (never do this after inspecting test results unless evaluating a new question-config version on a new split)
- `--skip-laya`: skip Agent 3 (recorded honestly as `SKIPPED`)

Outputs created per run:
1. **Immutable Run Record (JSON):** `eval/runs/<run_id>.json` (refuses to overwrite an existing run ID)
2. **Human-Readable Report (Markdown):** `eval/reports/<run_id>.md`
3. **System Status Panel:** `GET /api/evaluation/baseline` reads the latest stored run JSON and displays it under **Baseline evaluation** on `/status` (shows **Not evaluated** if no run exists).

---

## 5. How to Read the Report

- **Headline Metrics & 95% Bootstrap CIs:** Accuracy, Macro-F1, Binary Threat F1, Phishing False Negative rate (`PHISHING -> LEGITIMATE`), and Legitimate False Positive rate (`LEGITIMATE -> {PHISHING, SPAM, SUSPICIOUS}`), each reported with percentile 95% bootstrap confidence intervals.
- **Confusion Matrix:** `SUSPICIOUS` and `ABSTAIN` (and `ERROR`) are always separate columns—never collapsed into `PHISHING` or `LEGITIMATE`.
- **Binary Threat vs LEGITIMATE View:** Explicitly counts `{PHISHING, SPAM, SUSPICIOUS}` as flagged (Threat) and `LEGITIMATE` as Benign; `ABSTAIN`/`ERROR` are tracked separately in coverage.
- **Calibration (Separate Section):** Brier score and 10-bin ECE are reported separately from classification accuracy and labeled `UNCALIBRATED`.
- **Reference Baselines:** Every run evaluates two baselines on the exact same locked test split:
  1. `always_majority_class` (fitted strictly on the train-reserved split)
  2. `keyword_rule_baseline` (deterministic lexical heuristic documented in `eval/baselines.py`)
- **Laya Chunking & Latency:** Reports how many emails were chunked, total chunks, total/median tokens excluded as attachment/markup, median/p95 ms per email, and inference device (`cuda` or `cpu`).
- **Leave-One-Source-Out (LOSO):** Automatically computed whenever at least two label-compatible sources exist, showing per-source slices and cross-source variance.
- **Error Analysis:** Lists counts and `record_id`s only—look up specific IDs locally if needed; no email text is printed.

---

## 6. Known Limits

- **Demo dataset provenance:** Agent 1's `data/demo_dataset.json` is verified for exact hash overlap against the test set, but its external origin is synthetic and unverified.
- **Laya upstream pretraining:** The pretraining and fine-tuning corpus of `convaiinnovations/laya-typed-decisions` is not locally inspectable, so zero overlap with Laya's upstream pretraining data cannot be guaranteed.
- **Calibration status:** Evaluation measures calibration error (Brier/ECE) but does not recalibrate models or change `calibration_status`.
- **Limited-result badge:** Any run failing the size, per-class support, recency, synthetic, or training-source-overlap thresholds is clearly marked **LIMITED** in the JSON record, Markdown report, and System Status UI.

---

## 7. PhishFuzzer Dataset Source (Evaluation & Training)

PhishFuzzer is supported as an offline, read-only dataset source for evaluating and training email threat models under `data/raw/phishfuzzer/`.

### A. Provenance & Download Metadata
- **Dataset Name:** PhishFuzzer
- **Repository URL:** `[PHISHFUZZER_REPO_URL — confirm with authors/repository]`
- **Download Date:** `[YYYY-MM-DD — fill in after download]`
- **Local Directory:** `data/raw/phishfuzzer/` (gitignored under `.gitignore:L40`; never committed or redistributed)
- **Permitted Files:** Exactly two JSON files are permitted and processed (all other files in the directory are ignored):
  1. `PhishFuzzer_emails_original_seed_v1.json` (original seed templates; `is_seed=True`)
  2. `PhishFuzzer_emails_entity_rephrased_v1.json` (entity-rephrased variants; `is_seed=False`)

### B. File Integrity & SHA-256 Hashes
*(Populate offline using `python scripts/manage.py inspect-phishfuzzer` once files are placed):*
| File | Size / Status | SHA-256 Hash |
| :--- | :--- | :--- |
| `PhishFuzzer_emails_original_seed_v1.json` | Local file | `[Populate via python scripts/manage.py inspect-phishfuzzer]` |
| `PhishFuzzer_emails_entity_rephrased_v1.json` | Local file | `[Populate via python scripts/manage.py inspect-phishfuzzer]` |
| **Combined Corpus Hash** | Deterministic pair | `[Populate via python scripts/manage.py inspect-phishfuzzer]` |

### C. 14-Field Schema & Label Mapping
Both JSON files must contain exactly the 14 defined fields:
`No.`, `Original_ID`, `Subject`, `Body`, `Sender`, `URL`, `File`, `Type`, `Motivation`, `Created by`, `Source`, `Year`, `Entity_Type`, `Length_Type`.

If any file deviates, `PhishFuzzerSchemaError` is raised with the field diffs (never disclosing email text).

- **Label Map (`eval/label_maps.yaml` -> `phishfuzzer_three_class`):**
  - `Phishing` -> `PHISHING`
  - `Spam` -> `SPAM`
  - `Valid` -> `LEGITIMATE`

### D. Configurable Filters & Drop Reporting
- `human_only: true`: Retains only rows where `Created by` is `human` (case-insensitive); LLM-generated rows are dropped and counted in `dropped_non_human`.
- `max_year: 2020`: Date-filtered runs exclude emails with `Year > 2020` (`dropped_year_gt_max`).
- **Year Unknown Group:** Rows with missing, empty, or non-numeric `Year` are placed in a separate "year unknown" group, reported by count (`year_unknown_count`), and excluded from date-filtered runs.
- `seeds_only: true` (for training by default): Training splits use seed templates only; rephrased variants are excluded from training and reserved for robustness evaluation.

| Filter Stage | Threshold / Condition | Action |
| :--- | :--- | :--- |
| Schema Validation | Exact 14 fields | Rejects file if schema differs |
| Human Only | `Created by == 'human'` | Drops non-human rows (`filter_counts['non_human']`) |
| Year Filter | `Year <= 2020` | Drops `Year > 2020` (`filter_counts['year_gt_max']`) |
| Year Unknown | Missing/null/non-numeric `Year` | Tracked in `year_unknown_count`; excluded from date runs |
| Seeds Only (Training) | `_is_seed == True` | Excludes variants from train splits |

### E. Grouped Splits & Robustness Evaluation
- **Grouping:** All rows sharing an `Original_ID` template share the same `group_id` (`PhishFuzzer::grp::<hash>`). All variants of a template remain strictly on one side of any train/test split.
- **Locked Test Split:** Contains seeds only (`is_seed=True`).
- **Robustness Test Set:** Variants belonging to templates assigned to the test set are assigned strictly to `robustness_test_records`, evaluated and reported separately as a robustness set.
- **Zero Train Leakage:** No variant of a train-reserved template can ever enter the locked test set or robustness test set.

### F. Provenance Flags & Public Synthetic Fields
- **Private Collection:** Rows where `Source == 'Manual'` are tagged `PhishFuzzer_Private` (`provenance_tier = "private"`).
- **Public Sources:** Rows from other sources are tagged `PhishFuzzer_Public` (`provenance_tier = "public"`).
- **Synthetic Field Disclosures:** Public sources have LLM-filled `URL` and `File` placeholders. These fields are tagged `synthetic` and are **strictly excluded** from composed text (`raw_email_text` is composed exclusively from `Subject` and `Body`). URL-based and filename-based features are excluded from any detection claim on this dataset.
- **Private vs Public LOSO:** When both private and public subsets contain sufficient rows, Leave-One-Source-Out (LOSO) evaluates cross-source transfer between private and public tiers.

### G. Text-Only Caveat
- **Header-based checks:** PhishFuzzer contains no raw RFC 5322 header chains (no `Received` headers, no DKIM signatures, no SPF results). Header-based checks (SPF/DKIM/DMARC, Received relay hops, header mismatches) are **not testable on this dataset**.

### H. Mandatory Legal & Quality Disclosures
> [!WARNING]
> **License Notice:** No license file was found in the PhishFuzzer repository listing; confirm licensing with the authors before sharing or redistributing any derivative data.

> [!CAUTION]
> **Noisy Spam Labels:** Spam labels in PhishFuzzer are known to be hard and noisy. Model performance on the spam class should not be treated as ground-truth production accuracy without secondary human verification.

