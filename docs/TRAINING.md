# Offline Training & Evaluation Guide: Agent 1 (ML) & Agent 3 (Laya)

This guide covers offline training of versioned **Agent 1 (TF-IDF + MultinomialNB)** and **Agent 3 (Laya System 1 typed-decisions)** models strictly on the train-reserved portion of the locked split, followed by single-use final evaluation on the locked held-out test set.

---

## 1. Prerequisites

Before training, **both** of the following must already exist (never recreated during training):
1. **Locked test split:** `eval/splits/locked_test_split.json` (IDs and SHA-256 hashes only).
2. **Stored baseline evaluation run & report:** `eval/runs/<baseline_id>.json` and `eval/reports/<baseline_id>.md`.

If either is missing, run `python scripts/manage.py eval-baseline` first (see [docs/EVALUATION.md](EVALUATION.md)).

### Data Placement & Privacy
- Place labeled datasets under `data/raw/` (gitignored).
- Never commit datasets, trained `.joblib` models, or `.safetensors` checkpoints (`models/ml/*/`, `models/laya/*/`, and `data/raw/` are all in `.gitignore`).
- Real email content is processed as text only (never open links, never execute attachments) and is **never** written to logs, split files, manifests, JSON runs, or Markdown reports.

---

## 2. Hardware & 6 GB VRAM Memory Notes (Laya Fine-Tuning)

Measured on an **NVIDIA GeForce RTX 4050 Laptop GPU (6.0 GB VRAM)** with `laya==0.4.34` and `convaiinnovations/laya-typed-decisions` (`421,293,827` total parameters = `394,781,696` ModernBERT-large encoder + `26,512,131` decision head):

| Mode | Trainable Params | Peak VRAM Estimate | Fits in 6.0 GB VRAM? |
| :--- | ---: | ---: | :--- |
| Full fine-tuning (`freeze_encoder=False`) | 421.3M | ~8.0–8.8 GB (6.75 GB static weights+grads+AdamW alone) | **No (CUDA OOM)** |
| **`freeze_encoder` (Default — native `laya.train`)** | **26.5M (decision head)** | **~2.5–2.9 GB** (`amp=True`, `micro_batch=8, grad_accum=8`, `max_len=512`) | **Yes (>3 GB headroom)** |
| `top_k_layers` (Optional — top 4 encoder layers + head) | ~83M | ~3.9–4.3 GB (`amp=True`, `gradient_checkpointing=True`, `micro_batch=2, grad_accum=32`) | **Yes (~1.7 GB headroom)** |

### License & Attribution
- Base checkpoint: `convaiinnovations/laya-typed-decisions` at pinned revision `1a793eb568e6718f15941d08f85432581df534e3` (**Apache-2.0**, Convai Innovations / Nandakishor Mukkunnoth).
- Backbone encoder: `answerdotai/ModernBERT-large` (**Apache-2.0**).
- Apache-2.0 explicitly permits fine-tuning and derivative checkpoints with attribution retained in `docs/TRAINING.md` and every `models/laya/<run_id>/manifest.json`.

---

## 3. Offline CLI Commands

All three commands are **100% offline** (Gemini and Domain Intel forced off; zero downloads).

### Step 1: Train Agent 1 (TF-IDF + MultinomialNB)
```powershell
python scripts/manage.py train-ml
```
- Creates or reuses `eval/splits/train_val_split.json` strictly from `train_reserved_records` (guarded by `LockedTestGuard`).
- Runs the mandatory **shuffled-label sanity control** first (aborts if validation macro-F1 exceeds chance ceiling).
- Tunes `(ngram_range, min_df, alpha, max_features, class_prior_mode)` with stratified group CV, selecting by validation macro-F1.
- Optionally fits validation-only Platt calibration (stored separately).
- Saves `models/ml/<ml_run_id>/model.joblib` and `manifest.json`. **Never touches `models/ml_baseline.joblib`.**

### Step 2: Fine-Tune Agent 3 (Laya)
```powershell
python scripts/manage.py train-laya
```
Optional flags:
- `--mode freeze_encoder|top_k_layers`: choose 6 GB VRAM strategy (default: `freeze_encoder`)
- `--max-epochs N`: override max epochs (default: `5`, early stopping patience `2`)
- `--max-minutes M`: override wall-clock cap (default: `25` minutes)
- `--resume <laya_run_id>`: resume an interrupted run from `checkpoint_epoch_<n>/` + `resume_state.json`

Saves `models/laya/<laya_run_id>/checkpoint/` (best validation macro-F1), `checkpoint_val_calibrated/` (validation-only temperature fit), per-epoch checkpoints, and `manifest.json`. **Never touches the cached official Hugging Face checkpoint.**

### Step 3: Single-Use Final Evaluation on Locked Test Set + LOSO
```powershell
python scripts/manage.py eval-trained --ml-run <ml_run_id> --laya-run <laya_run_id>
```
Optional flag: `--skip-laya-loso` to skip 5-fold Laya LOSO retraining while still running full 5-fold ML LOSO.

- Freezes all settings (`frozen_config_hash`) and unlocks the locked test set **once**.
- Evaluates new trained models alongside original untouched models and both reference baselines (`always_majority_class`, `keyword_rule_baseline`).
- Runs true **Leave-One-Source-Out (LOSO)** (train on other sources, test on held-out source) and presents it next to same-source metrics.
- Writes immutable `eval/runs/<eval_run_id>.json` and `eval/reports/<eval_run_id>.md` with a **Before vs After** table including 95% bootstrap CIs and plain-text CI-overlap callouts.

---

## 4. Switching the App to a Trained Model (Opt-In Only)

The app continues using the untouched original models by default. To switch explicitly, edit `config/active_models.json` and restart the server:

```json
{
  "ml": { "mode": "trained", "run_id": "ML-20261117T180000Z-ABC123" },
  "laya": { "mode": "trained", "run_id": "LAYA-20261117T180500Z-DEF456" }
}
```

When switched:
- Agent 3 (Laya) is explicitly labeled **`Fine-tuned from convaiinnovations/laya-typed-decisions (run <id>)`** in `/api/health` and the System Status UI—never as the official checkpoint.
- Startup readiness requires a real successful local typed decision on the loaded checkpoint.
- `calibration_status` promotes to `VALIDATED` **only** when the stored evaluation satisfies the strict policy in `eval/train_config.yaml` (minimum sample sizes, `>= 2` sources, and **not** marked `limited`).

### Rolling Back to Original Models
Set `config/active_models.json` back to:
```json
{
  "ml": { "mode": "original", "run_id": null },
  "laya": { "mode": "original", "run_id": null }
}
```
Restart the server. Both `models/ml_baseline.joblib` and the pinned official Hugging Face checkpoint remain untouched at all times.

---

## 5. Limits & Honest Interpretation

- **Not production-grade:** Neither trained model should be treated as production-grade without evaluation on recent, representative operational mail.
- **Same-source vs unseen-source (LOSO):** Same-source test gains on historical 2000–2008 corpora (`SpamAssassin`, `Enron`, `Ling`, `CEAS_08`, `Nazario`) often overstate real-world performance. Always compare same-source scores against the **LOSO** unseen-source scores in the report.
- **Overlapping 95% CIs:** When a Before-vs-After difference lies within overlapping 95% bootstrap confidence intervals, treat it as statistically indistinguishable rather than an improvement.
- **Aged corpora:** Runs trained/evaluated on 2000–2008 corpora remain permanently flagged **LIMITED**, keeping `calibration_status` conservative (`UNVALIDATED`).
