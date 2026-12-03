"""Offline Training & Validation Pipeline for Agent 1 (TF-IDF + MultinomialNB).

Hard guarantees:
- Uses ONLY train_reserved records from eval/splits/locked_test_split.json.
- Never touches locked test records (enforced by LockedTestGuard).
- Runs mandatory shuffled-label sanity control before final training.
- Tunes hyperparameters via stratified CV on train and selects by validation macro-F1.
- Optional post-hoc Platt calibration fitted strictly on validation (never test), stored separately.
- Never overwrites models/ml_baseline.joblib or any existing run directory.
- Zero email text in logs, splits, or manifests.
"""
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
import itertools
import json
import logging
import os
import platform
import random
import time
from typing import Any, Dict, List, Optional, Tuple
import uuid

import joblib
import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold
from sklearn.naive_bayes import MultinomialNB
from sklearn.utils.class_weight import compute_sample_weight

from core.parser import EmailParser
from eval.loader import EvalRecord, build_agent_input, load_datasets, load_yaml_file, sha256_file
from eval.metrics import PredictionRow, compute_agent_metrics
from training.guards import (
    LockedTestGuard,
    compute_config_hash,
    verify_prerequisites,
    verify_shuffled_label_control,
)
from training.splits import create_or_load_train_val_split

logger = logging.getLogger("email_threat_platform.training.ml")


def extract_ml_text(record: EvalRecord, parser: EmailParser) -> str:
    """Extract subject + plain body through EmailParser, matching MLAgent.analyze_round1 exactly."""
    parsed_meta, _ = build_agent_input(record, parser=parser)
    return f"{parsed_meta.get('subject', '')} {parsed_meta.get('body_plain', '')}".strip()


def fit_tfidf_nb(
    texts: List[str],
    labels: List[str],
    ngram_range: Tuple[int, int] = (1, 2),
    min_df: int = 2,
    alpha: float = 0.5,
    max_features: int = 50000,
    class_prior_mode: str = "empirical",
) -> Tuple[TfidfVectorizer, MultinomialNB]:
    """Fit a TF-IDF + MultinomialNB pair cleanly inside a training split."""
    eff_min_df = min(min_df, max(1, len(texts) // 10)) if len(texts) < 20 else min_df
    vec = TfidfVectorizer(
        ngram_range=tuple(ngram_range),
        stop_words="english",
        min_df=eff_min_df,
        max_features=max_features,
    )
    X = vec.fit_transform(texts)
    fit_prior = class_prior_mode != "uniform"
    clf = MultinomialNB(alpha=alpha, fit_prior=fit_prior)
    if class_prior_mode == "balanced_weights":
        sw = compute_sample_weight(class_weight="balanced", y=labels)
        clf.fit(X, labels, sample_weight=sw)
    else:
        clf.fit(X, labels)
    return vec, clf


def predict_with_model(
    vec: TfidfVectorizer,
    clf: MultinomialNB,
    texts: List[str],
    calibrator: Optional[LogisticRegression] = None,
) -> Tuple[List[str], List[float], np.ndarray]:
    """Return predicted labels, top confidences, and full probability matrix."""
    X = vec.transform(texts)
    probs = clf.predict_proba(X)
    if calibrator is not None:
        probs = calibrator.predict_proba(probs)
    classes = list(clf.classes_) if calibrator is None else list(calibrator.classes_)
    top_idx = np.argmax(probs, axis=1)
    preds = [str(classes[i]) for i in top_idx]
    confs = [float(probs[r, top_idx[r]]) for r in range(len(texts))]
    return preds, confs, probs


def fit_validation_calibrator(
    vec: TfidfVectorizer,
    clf: MultinomialNB,
    val_texts: List[str],
    val_labels: List[str],
) -> Optional[LogisticRegression]:
    """Fit post-hoc multinomial logistic calibration strictly on validation predictions."""
    if len(set(val_labels)) < 2 or len(val_labels) < 10:
        return None
    X_val = vec.transform(val_texts)
    raw_probs = clf.predict_proba(X_val)
    cal = LogisticRegression(C=1.0, max_iter=500, random_state=42)
    cal.fit(raw_probs, val_labels)
    return cal


def train_ml_pipeline(
    base_dir: str,
    train_config_path: Optional[str] = None,
    datasets_yaml_path: Optional[str] = None,
    label_maps_yaml_path: Optional[str] = None,
    run_id: Optional[str] = None,
    regenerate_val_split: bool = False,
) -> Dict[str, Any]:
    """Run full offline ML training: prereq check -> train/val split -> shuffled control -> CV -> save."""
    os.environ["ENABLE_GEMINI"] = "false"
    os.environ["ENABLE_DOMAIN_INTEL"] = "false"
    t_start = time.perf_counter()

    tcfg_path = train_config_path or os.path.join(base_dir, "eval", "train_config.yaml")
    ds_path = datasets_yaml_path or os.path.join(base_dir, "eval", "datasets.yaml")
    lm_path = label_maps_yaml_path or os.path.join(base_dir, "eval", "label_maps.yaml")

    tcfg = load_yaml_file(tcfg_path)
    prereq_cfg = tcfg.get("prerequisites", {})
    val_cfg = tcfg.get("validation", {})
    sanity_cfg = tcfg.get("sanity_control", {})
    ml_cfg = tcfg.get("ml", {})

    locked_split_rel = prereq_cfg.get("locked_split_file", "eval/splits/locked_test_split.json")
    locked_split_path = locked_split_rel if os.path.isabs(locked_split_rel) else os.path.join(base_dir, locked_split_rel)
    runs_rel = prereq_cfg.get("baseline_runs_dir", "eval/runs")
    reports_rel = prereq_cfg.get("baseline_reports_dir", "eval/reports")
    runs_dir = runs_rel if os.path.isabs(runs_rel) else os.path.join(base_dir, runs_rel)
    reports_dir = reports_rel if os.path.isabs(reports_rel) else os.path.join(base_dir, reports_rel)

    # 1. Verify prerequisites & initialize LockedTestGuard (test set remains LOCKED throughout!)
    locked_split_doc, baseline_run_doc = verify_prerequisites(locked_split_path, runs_dir, reports_dir)
    guard = LockedTestGuard(locked_split_doc)

    # 2. Load labeled corpus (clean & label-isolated)
    corpus = load_datasets(ds_path, lm_path, base_dir=base_dir)
    compat_records = [
        r for r in corpus.records if "ml" in corpus.compatible_agents_by_dataset.get(r.dataset_name, set())
    ]

    # 3. Create or load train/validation split strictly from train_reserved_records
    val_split_rel = val_cfg.get("split_file", "eval/splits/train_val_split.json")
    val_split_path = val_split_rel if os.path.isabs(val_split_rel) else os.path.join(base_dir, val_split_rel)
    tv_split = create_or_load_train_val_split(
        all_records=compat_records,
        gold_labels=corpus.gold_labels,
        locked_split_doc=locked_split_doc,
        guard=guard,
        split_file=val_split_path,
        seed=int(val_cfg.get("seed", 101)),
        val_fraction=float(val_cfg.get("val_fraction", 0.15)),
        near_dup_config=val_cfg.get("near_duplicate"),
        regenerate=regenerate_val_split,
    )

    guard.assert_no_test_contamination(tv_split.train_records, context="ml_train")
    guard.assert_no_test_contamination(tv_split.val_records, context="ml_val")

    # 4. Extract text via app's EmailParser (strictly label-free)
    parser = EmailParser(enable_test_subnets=False)
    train_texts = [extract_ml_text(r, parser) for r in tv_split.train_records]
    train_labels = [corpus.gold_labels[r.record_id] for r in tv_split.train_records]
    train_groups = [r.group_id for r in tv_split.train_records]

    val_texts = [extract_ml_text(r, parser) for r in tv_split.val_records]
    val_labels = [corpus.gold_labels[r.record_id] for r in tv_split.val_records]

    seed = int(ml_cfg.get("seed", 42))
    unique_classes = sorted(set(train_labels))

    # 5. Mandatory Shuffled-Label Sanity Control
    rng = random.Random(seed)
    shuffled_labels = list(train_labels)
    rng.shuffle(shuffled_labels)
    shuf_vec, shuf_clf = fit_tfidf_nb(
        train_texts,
        shuffled_labels,
        ngram_range=(1, 2),
        min_df=2,
        alpha=0.5,
        max_features=25000,
        class_prior_mode="uniform",
    )
    shuf_preds, _, _ = predict_with_model(shuf_vec, shuf_clf, val_texts)
    shuf_val_f1 = float(f1_score(val_labels, shuf_preds, average="macro", zero_division=0))
    shuf_val_acc = float(accuracy_score(val_labels, shuf_preds))
    shuffled_control = verify_shuffled_label_control(
        agent_name="ml",
        val_macro_f1=shuf_val_f1,
        val_accuracy=shuf_val_acc,
        num_classes=len(unique_classes),
        max_macro_f1_above_chance=float(sanity_cfg.get("max_macro_f1_above_chance", 0.15)),
    )

    # 6. Hyperparameter Tuning via CV on Training Split + Validation Selection
    grid = ml_cfg.get("grid", {})
    ngram_options = [tuple(x) for x in grid.get("ngram_range", [[1, 1], [1, 2]])]
    min_df_options = [int(x) for x in grid.get("min_df", [2, 5])]
    alpha_options = [float(x) for x in grid.get("alpha", [0.1, 0.5, 1.0])]
    max_feat_options = [int(x) for x in grid.get("max_features", [25000, 50000])]
    prior_options = [str(x) for x in grid.get("class_prior_mode", ["empirical", "uniform", "balanced_weights"])]

    cv_folds = int(ml_cfg.get("cv_folds", 3))
    min_class_n = min(Counter(train_labels).values()) if train_labels else 1
    eff_folds = max(2, min(cv_folds, min_class_n))

    try:
        splitter = StratifiedGroupKFold(n_splits=eff_folds)
        fold_indices = list(splitter.split(train_texts, train_labels, groups=train_groups))
    except Exception:
        splitter = StratifiedKFold(n_splits=eff_folds, shuffle=True, random_state=seed)
        fold_indices = list(splitter.split(train_texts, train_labels))

    candidates = list(itertools.product(ngram_options, min_df_options, alpha_options, max_feat_options, prior_options))
    trials: List[Dict[str, Any]] = []
    best_val_f1 = -1.0
    best_params: Optional[Dict[str, Any]] = None
    best_model_pair: Optional[Tuple[TfidfVectorizer, MultinomialNB]] = None

    for ngram_r, min_df, alpha, max_feat, prior_mode in candidates:
        # Cross-validation macro-F1 on training split
        fold_f1s = []
        for tr_idx, va_idx in fold_indices:
            f_tr_x = [train_texts[i] for i in tr_idx]
            f_tr_y = [train_labels[i] for i in tr_idx]
            f_va_x = [train_texts[i] for i in va_idx]
            f_va_y = [train_labels[i] for i in va_idx]
            v_f, c_f = fit_tfidf_nb(
                f_tr_x, f_tr_y,
                ngram_range=ngram_r, min_df=min_df, alpha=alpha,
                max_features=max_feat, class_prior_mode=prior_mode,
            )
            p_f, _, _ = predict_with_model(v_f, c_f, f_va_x)
            fold_f1s.append(float(f1_score(f_va_y, p_f, average="macro", zero_division=0)))
        cv_mean_f1 = float(np.mean(fold_f1s))

        # Fit on full train split and score on held-out validation split
        vec_cand, clf_cand = fit_tfidf_nb(
            train_texts, train_labels,
            ngram_range=ngram_r, min_df=min_df, alpha=alpha,
            max_features=max_feat, class_prior_mode=prior_mode,
        )
        val_preds_c, _, _ = predict_with_model(vec_cand, clf_cand, val_texts)
        val_f1_c = float(f1_score(val_labels, val_preds_c, average="macro", zero_division=0))
        val_acc_c = float(accuracy_score(val_labels, val_preds_c))

        params = {
            "ngram_range": list(ngram_r),
            "min_df": min_df,
            "alpha": alpha,
            "max_features": max_feat,
            "class_prior_mode": prior_mode,
        }
        trials.append({
            "params": params,
            "cv_macro_f1": round(cv_mean_f1, 4),
            "val_macro_f1": round(val_f1_c, 4),
            "val_accuracy": round(val_acc_c, 4),
        })

        if val_f1_c > best_val_f1:
            best_val_f1 = val_f1_c
            best_params = params
            best_model_pair = (vec_cand, clf_cand)

    assert best_model_pair is not None and best_params is not None
    best_vec, best_clf = best_model_pair

    # 7. Detailed validation metrics (uncalibrated + optional validation-fitted calibrator)
    val_preds, val_confs, _ = predict_with_model(best_vec, best_clf, val_texts)
    val_rows_raw = [
        PredictionRow(
            record_id=r.record_id,
            normalized_text_sha256=r.normalized_text_sha256,
            source_name=r.source_name,
            dataset_name=r.dataset_name,
            gold_label=corpus.gold_labels[r.record_id],
            predicted_label=p,
            confidence=c,
            latency_ms=0.0,
        )
        for r, p, c in zip(tv_split.val_records, val_preds, val_confs)
    ]
    val_metrics_raw = compute_agent_metrics(val_rows_raw, device="cpu", bootstrap_resamples=200)

    calibrator = None
    val_metrics_cal = None
    if ml_cfg.get("fit_val_calibration", True):
        calibrator = fit_validation_calibrator(best_vec, best_clf, val_texts, val_labels)
        if calibrator is not None:
            cal_preds, cal_confs, _ = predict_with_model(best_vec, best_clf, val_texts, calibrator=calibrator)
            val_rows_cal = [
                PredictionRow(
                    record_id=r.record_id,
                    normalized_text_sha256=r.normalized_text_sha256,
                    source_name=r.source_name,
                    dataset_name=r.dataset_name,
                    gold_label=corpus.gold_labels[r.record_id],
                    predicted_label=p,
                    confidence=c,
                    latency_ms=0.0,
                )
                for r, p, c in zip(tv_split.val_records, cal_preds, cal_confs)
            ]
            val_metrics_cal = compute_agent_metrics(val_rows_cal, device="cpu", bootstrap_resamples=200)

    # 8. Save new immutable versioned artifact under models/ml/<run_id>/ (NEVER touch original)
    now_utc = datetime.now(timezone.utc)
    final_run_id = run_id or f"ML-{now_utc.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6].upper()}"
    models_root_rel = ml_cfg.get("models_root", "models/ml")
    models_root = models_root_rel if os.path.isabs(models_root_rel) else os.path.join(base_dir, models_root_rel)
    run_dir = os.path.join(models_root, final_run_id)
    if os.path.exists(run_dir):
        raise FileExistsError(f"Versioned ML model directory already exists and cannot be overwritten: {run_dir}")
    os.makedirs(run_dir, exist_ok=False)

    model_file = os.path.join(run_dir, "model.joblib")
    joblib.dump(
        {
            "vectorizer": best_vec,
            "classifier": best_clf,
            "calibrator": calibrator,
            "sample_count": len(train_texts),
            "data_origin": f"Labeled train split ({final_run_id})",
            "run_id": final_run_id,
            "best_params": best_params,
            "calibration_status": "UNVALIDATED",
            "created_at_utc": now_utc.isoformat(),
        },
        model_file,
    )
    model_sha256 = sha256_file(model_file)

    elapsed_sec = round(time.perf_counter() - t_start, 2)
    frozen_cfg_hash = compute_config_hash({
        "agent": "ml",
        "best_params": best_params,
        "seed": seed,
        "locked_split_hash": locked_split_doc["split_hash"],
        "train_val_split_hash": tv_split.split_hash,
    })

    manifest = {
        "schema_version": "1.0.0",
        "agent": "ml",
        "run_id": final_run_id,
        "display_name": f"Trained TF-IDF + MultinomialNB (run {final_run_id})",
        "created_at_utc": now_utc.isoformat(),
        "elapsed_seconds": elapsed_sec,
        "baseline_run_id": baseline_run_doc["run_id"],
        "locked_test_split_hash": locked_split_doc["split_hash"],
        "train_val_split_hash": tv_split.split_hash,
        "test_set_touched": False,
        "guard_log": list(guard.access_log),
        "frozen_config_hash": frozen_cfg_hash,
        "seed": seed,
        "dataset_hashes": {m.name: m.sha256 for m in corpus.manifests},
        "train_count": len(train_texts),
        "val_count": len(val_texts),
        "train_class_counts": dict(Counter(train_labels)),
        "val_class_counts": dict(Counter(val_labels)),
        "best_params": best_params,
        "cv_trials_count": len(trials),
        "cv_top_5_trials": sorted(trials, key=lambda x: -x["val_macro_f1"])[:5],
        "shuffled_label_control": shuffled_control,
        "validation_metrics_raw": {
            "accuracy": val_metrics_raw["accuracy"],
            "macro_f1": val_metrics_raw["macro_f1"],
            "binary_f1": val_metrics_raw["binary_threat_vs_legitimate"]["f1"],
            "brier_score": val_metrics_raw["calibration"]["binary_threat_brier_score"],
            "ece": val_metrics_raw["calibration"]["binary_threat_ece"],
        },
        "validation_metrics_calibrated": (
            {
                "method": "multinomial_logistic_platt_on_validation",
                "accuracy": val_metrics_cal["accuracy"],
                "macro_f1": val_metrics_cal["macro_f1"],
                "binary_f1": val_metrics_cal["binary_threat_vs_legitimate"]["f1"],
                "brier_score": val_metrics_cal["calibration"]["binary_threat_brier_score"],
                "ece": val_metrics_cal["calibration"]["binary_threat_ece"],
            }
            if val_metrics_cal else None
        ),
        "model_file": "model.joblib",
        "model_file_sha256": model_sha256,
        "calibration_status": "UNVALIDATED",
        "package_versions": {
            "python": platform.python_version(),
            "scikit_learn": sklearn.__version__,
            "numpy": np.__version__,
            "joblib": joblib.__version__,
        },
    }

    manifest_path = os.path.join(run_dir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)

    logger.info(
        "Completed ML training run_id=%s train=%d val=%d val_macro_f1=%.4f elapsed=%.2fs sha256=%s",
        final_run_id,
        len(train_texts),
        len(val_texts),
        best_val_f1,
        elapsed_sec,
        model_sha256[:12],
    )

    return {
        "run_id": final_run_id,
        "run_dir": run_dir,
        "model_path": model_file,
        "manifest_path": manifest_path,
        "manifest": manifest,
    }
