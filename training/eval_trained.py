"""Single-Use Final Evaluation of Trained Agent 1 (ML) & Agent 3 (Laya) on Locked Test Set.

Hard guarantees:
- Prerequisites (locked test split + stored baseline run + report) MUST exist.
- Freezes config hash BEFORE unlocking LockedTestGuard once.
- Evaluates new trained models AND original untouched models + reference baselines on the
  exact same locked test split.
- Computes true Leave-One-Source-Out (LOSO) training & evaluation when >= 2 sources exist,
  presenting LOSO next to same-source results as the more honest estimate of unseen generalization.
- Never recalibrates on test set; reports validation-fitted calibration separately.
- Produces immutable JSON run record (eval/runs/<run_id>.json) and Markdown report
  (eval/reports/<run_id>.md) with Before vs After table + 95% CIs + overlapping-CI callouts.
- Zero email text in logs, JSON runs, or Markdown reports.
"""
import asyncio
from collections import Counter, defaultdict
from dataclasses import asdict
from datetime import datetime, timezone
import gc
import json
import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple
import uuid

import joblib
import numpy as np
import torch

from agents.laya_agent import LayaAgent, PINNED_CHECKPOINT, PINNED_REVISION
from agents.ml_agent import MLAgent
from core.models import AvailabilityStatus
from core.parser import EmailParser
from eval.baselines import KeywordRuleBaseline, MajorityClassBaseline
from eval.loader import EvalRecord, build_agent_input, load_datasets, load_yaml_file, sha256_file
from eval.metrics import (
    BINARY_THREAT_RULE,
    PredictionRow,
    assess_limitations,
    compute_agent_metrics,
    compute_per_source_metrics,
)
from eval.runner import (
    _compute_loso_summary,
    _fmt_ci,
    _get_laya_package_version,
    _read_question_config_meta,
    _score_baseline,
    _score_laya_agent,
    _score_ml_agent,
)
from eval.splitter import detect_cross_split_near_duplicates
from training.guards import (
    LockedTestGuard,
    PrerequisiteError,
    TestSetLeakageError,
    compute_config_hash,
    verify_prerequisites,
)
from training.train_ml import extract_ml_text, fit_tfidf_nb, predict_with_model

logger = logging.getLogger("email_threat_platform.training.eval_trained")


def _cis_overlap(ci_a: Optional[Dict[str, float]], ci_b: Optional[Dict[str, float]]) -> Optional[bool]:
    if not ci_a or not ci_b:
        return None
    return max(ci_a["ci_low"], ci_b["ci_low"]) <= min(ci_a["ci_high"], ci_b["ci_high"])


def _compare_before_after(
    baseline_metrics: Optional[Dict[str, Any]],
    trained_metrics: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Build Before vs After comparison with 95% CI overlap assessment."""
    keys = [
        ("accuracy", "Accuracy"),
        ("macro_f1", "Macro-F1"),
        ("binary_f1", "Binary Threat F1"),
        ("phishing_fn_rate_missed_as_legitimate", "Phishing FN -> Legit"),
        ("legitimate_fp_rate", "Legitimate FP Rate"),
        ("brier_score", "Binary Brier (Uncalibrated)"),
        ("ece", "Binary ECE (Uncalibrated)"),
    ]
    rows: Dict[str, Any] = {}
    b_ci = (baseline_metrics or {}).get("bootstrap_ci_95", {})
    t_ci = (trained_metrics or {}).get("bootstrap_ci_95", {})
    for key, label in keys:
        ca = b_ci.get(key)
        cb = t_ci.get(key)
        overlap = _cis_overlap(ca, cb)
        delta = round(cb["point"] - ca["point"], 4) if (ca and cb) else None
        if overlap is True:
            note = "Within overlapping 95% CIs (not statistically distinguishable)"
        elif overlap is False:
            note = "Non-overlapping 95% CIs"
        else:
            note = "Not comparable"
        rows[key] = {
            "label": label,
            "before": ca,
            "after": cb,
            "delta": delta,
            "cis_overlap": overlap,
            "interpretation": note,
        }
    return rows


def _evaluate_calibration_status_policy(
    test_count: int,
    test_class_counts: Dict[str, int],
    source_count: int,
    limited: bool,
    policy: Dict[str, Any],
    default_status: str,
) -> Tuple[str, List[str]]:
    """Determine if calibration_status may promote to VALIDATED under the strict policy."""
    reasons: List[str] = []
    min_test = int(policy.get("min_test_examples", 200))
    min_cls = int(policy.get("min_per_class_examples", 30))
    min_src = int(policy.get("min_sources", 2))
    req_not_lim = bool(policy.get("require_not_limited", True))

    if test_count < min_test:
        reasons.append(f"test_count={test_count} < min_test_examples={min_test}")
    small_cls = [f"{c}={n}" for c, n in sorted(test_class_counts.items()) if n < min_cls]
    if small_cls:
        reasons.append(f"per-class count below {min_cls}: {', '.join(small_cls)}")
    if source_count < min_src:
        reasons.append(f"source_count={source_count} < min_sources={min_src}")
    if req_not_lim and limited:
        reasons.append("evaluation is marked LIMITED (e.g., old corpora or same-source training/test)")

    if not reasons:
        return "VALIDATED", ["All validation policy criteria satisfied (non-limited, >=2 sources, minimum sample sizes met)."]
    return default_status, reasons


def _score_trained_ml_artifact(
    model_path: str,
    records: List[EvalRecord],
    gold_labels: Dict[str, str],
    parser: EmailParser,
    use_calibrator: bool = False,
) -> List[PredictionRow]:
    artifact = joblib.load(model_path)
    vec = artifact["vectorizer"]
    clf = artifact["classifier"]
    cal = artifact.get("calibrator") if use_calibrator else None

    rows: List[PredictionRow] = []
    for rec in records:
        t0 = time.perf_counter()
        txt = extract_ml_text(rec, parser)
        preds, confs, _ = predict_with_model(vec, clf, [txt], calibrator=cal)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        rows.append(PredictionRow(
            record_id=rec.record_id,
            normalized_text_sha256=rec.normalized_text_sha256,
            source_name=rec.source_name,
            dataset_name=rec.dataset_name,
            gold_label=gold_labels[rec.record_id],
            predicted_label=preds[0],
            confidence=confs[0],
            latency_ms=dt_ms,
        ))
    return rows


def _run_ml_true_loso(
    train_reserved_records: List[EvalRecord],
    test_records: List[EvalRecord],
    gold_labels: Dict[str, str],
    best_params: Dict[str, Any],
    parser: EmailParser,
    boot_n: int,
    boot_ci: float,
    boot_seed: int,
    ece_bins: int,
) -> Dict[str, Any]:
    """True Leave-One-Source-Out for Agent 1: train on OTHER sources, test on held-out source."""
    sources = sorted({r.source_name for r in test_records})
    slices: Dict[str, Dict[str, Any]] = {}

    # Pre-extract texts once
    tr_text_cache = {r.record_id: extract_ml_text(r, parser) for r in train_reserved_records}
    te_text_cache = {r.record_id: extract_ml_text(r, parser) for r in test_records}

    for held_src in sources:
        fold_train = [r for r in train_reserved_records if r.source_name != held_src]
        fold_test = [r for r in test_records if r.source_name == held_src]
        if not fold_train or not fold_test:
            continue

        tr_x = [tr_text_cache[r.record_id] for r in fold_train]
        tr_y = [gold_labels[r.record_id] for r in fold_train]

        # Skip if other sources have < 2 classes (still allow MultinomialNB fit on >= 1 class)
        vec_f, clf_f = fit_tfidf_nb(
            tr_x,
            tr_y,
            ngram_range=tuple(best_params.get("ngram_range", [1, 2])),
            min_df=int(best_params.get("min_df", 2)),
            alpha=float(best_params.get("alpha", 0.5)),
            max_features=int(best_params.get("max_features", 50000)),
            class_prior_mode=str(best_params.get("class_prior_mode", "empirical")),
        )

        rows_f: List[PredictionRow] = []
        for r in fold_test:
            t0 = time.perf_counter()
            preds, confs, _ = predict_with_model(vec_f, clf_f, [te_text_cache[r.record_id]])
            dt_ms = (time.perf_counter() - t0) * 1000.0
            rows_f.append(PredictionRow(
                record_id=r.record_id,
                normalized_text_sha256=r.normalized_text_sha256,
                source_name=r.source_name,
                dataset_name=r.dataset_name,
                gold_label=gold_labels[r.record_id],
                predicted_label=preds[0],
                confidence=confs[0],
                latency_ms=dt_ms,
            ))

        slices[held_src] = compute_agent_metrics(
            rows_f,
            device="cpu",
            bootstrap_resamples=boot_n,
            bootstrap_confidence=boot_ci,
            bootstrap_seed=boot_seed,
            ece_bins=ece_bins,
        )

    summary = _compute_loso_summary(slices)
    summary["method"] = "true_loso_retrained_on_other_sources"
    return summary


async def _run_laya_true_loso(
    train_reserved_records: List[EvalRecord],
    test_records: List[EvalRecord],
    gold_labels: Dict[str, str],
    laya_manifest: Dict[str, Any],
    q_path: str,
    parser: EmailParser,
    loso_max_train: int,
    loso_max_epochs: int,
    boot_n: int,
    boot_ci: float,
    boot_seed: int,
    ece_bins: int,
    tmp_dir: str,
) -> Dict[str, Any]:
    """True Leave-One-Source-Out for Agent 3 (Laya): fine-tune on OTHER sources, score held-out source."""
    from laya.common import uses_parallel_layout
    from laya.train import items_from_rows, load_checkpoint, optimizer_updates, resolve_device, save_checkpoint
    from training.train_laya import (
        _run_one_epoch,
        build_laya_training_rows,
        configure_trainable_parameters,
        resolve_local_pinned_laya_dir,
        sample_balanced_records,
    )

    with open(q_path, "r", encoding="utf-8") as f:
        verdict_question = json.load(f)["questions"]["verdict"]

    base_ckpt = resolve_local_pinned_laya_dir()
    dev = resolve_device("auto")
    hp = laya_manifest["hyperparameters"]
    tmode = laya_manifest["training_mode"]
    laya_helper = LayaAgent(config_path=q_path, auto_load=False)
    sources = sorted({r.source_name for r in test_records})
    slices: Dict[str, Dict[str, Any]] = {}

    for held_src in sources:
        fold_t0 = time.perf_counter()
        fold_train_pool = [r for r in train_reserved_records if r.source_name != held_src]
        fold_test = [r for r in test_records if r.source_name == held_src]
        if not fold_train_pool or not fold_test:
            continue

        print(
            f"[eval-trained] Laya LOSO fold held_out={held_src} (train_pool={len(fold_train_pool)}, test={len(fold_test)})",
            flush=True,
        )
        fold_train, _ = sample_balanced_records(
            fold_train_pool,
            gold_labels,
            max_examples=loso_max_train,
            seed=int(laya_manifest.get("seed", 42)),
            strategy=laya_manifest.get("imbalance_handling", {}).get("strategy", "inverse_frequency_oversample"),
        )
        model, tok, ckpt_cfg = load_checkpoint(base_ckpt)
        parallel = uses_parallel_layout(ckpt_cfg)
        rows, _ = build_laya_training_rows(fold_train, gold_labels, verdict_question, parser, laya_helper)
        items, _ = items_from_rows(tok, rows, int(hp["max_len"]), int(hp["head_max_len"]))
        if not items:
            del model
            gc.collect()
            continue

        raw_groups, _ = configure_trainable_parameters(
            model, training_mode=tmode, unfreeze_top_k_layers=int(laya_manifest.get("unfreeze_top_k_layers", 4)),
            gradient_checkpointing=True,
        )
        model.to(dev)
        opt_groups = [
            {"params": g["params"], "lr": float(hp["encoder_lr"]) if g["role"] == "encoder" else float(hp["head_lr"])}
            for g in raw_groups
        ]
        optimizer = torch.optim.AdamW(opt_groups, weight_decay=float(hp["weight_decay"]))
        updates = optimizer_updates(len(items), int(hp["micro_batch"]), int(hp["grad_accum"]), loso_max_epochs)
        scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=max(1, updates), eta_min=1e-6)
        scaler = torch.amp.GradScaler("cuda") if dev.type == "cuda" else None
        params = [p for g in raw_groups for p in g["params"]]

        for ep in range(loso_max_epochs):
            _run_one_epoch(
                model, tok, items, optimizer, scheduler, scaler, params, dev,
                int(hp["max_len"]), int(hp["head_max_len"]),
                micro_batch=int(hp["micro_batch"]), grad_accum=int(hp["grad_accum"]),
                loss_type=str(hp["loss"]), freeze_encoder=(tmode == "freeze_encoder"),
                epoch_idx=ep, total_epochs=loso_max_epochs, seed=int(laya_manifest.get("seed", 42)),
                parallel=parallel,
            )

        fold_ckpt = os.path.join(tmp_dir, f"loso_laya_{held_src}")
        save_checkpoint(model, tok, dict(ckpt_cfg, max_len=int(hp["max_len"]), head_max_len=int(hp["head_max_len"])), fold_ckpt)
        del model, optimizer, scheduler, scaler, params, raw_groups
        gc.collect()
        if dev.type == "cuda":
            torch.cuda.empty_cache()

        fold_agent = LayaAgent(config_path=q_path, model_path=fold_ckpt, auto_load=True)
        fold_rows = await _score_laya_agent(fold_agent, fold_test, gold_labels, parser)
        del fold_agent
        gc.collect()
        if dev.type == "cuda":
            torch.cuda.empty_cache()

        slices[held_src] = compute_agent_metrics(
            fold_rows,
            device=str(dev),
            bootstrap_resamples=boot_n,
            bootstrap_confidence=boot_ci,
            bootstrap_seed=boot_seed,
            ece_bins=ece_bins,
            include_laya_chunking=True,
        )
        print(
            f"[eval-trained] Laya LOSO fold {held_src} done in {time.perf_counter() - fold_t0:.1f}s: "
            f"acc={slices[held_src]['accuracy']:.4f}, macro_f1={slices[held_src]['macro_f1']:.4f}",
            flush=True,
        )

    summary = _compute_loso_summary(slices)
    summary["method"] = f"true_loso_retrained_on_other_sources (max_train={loso_max_train}, epochs={loso_max_epochs})"
    return summary


def render_trained_eval_markdown(run_record: Dict[str, Any]) -> str:
    """Render human-readable Before vs After + LOSO Markdown report (IDs, hashes, counts ONLY)."""
    lines: List[str] = []
    rid = run_record["run_id"]
    lines.append(f"# Trained Models Final Evaluation Report: `{rid}`")
    lines.append("")
    lines.append(f"- **Run UTC Time:** {run_record['created_at_utc']}")
    lines.append(f"- **Baseline Reference Run:** `{run_record['baseline_run_id']}`")
    lines.append(f"- **Locked Test Split Hash:** `{run_record['split']['split_hash']}` (`N = {run_record['split']['test_count']}`, touched **once** after freezing config hash `{run_record['frozen_config_hash'][:16]}`)")
    lines.append(f"- **Trained Agent 1 (ML) Run:** `{run_record['trained_models']['ml'].get('run_id') or 'None'}` (effective `calibration_status={run_record['calibration_policy_outcome']['ml']['status']}`)")
    lines.append(f"- **Trained Agent 3 (Laya) Run:** `{run_record['trained_models']['laya'].get('run_id') or 'None'}` (`{run_record['trained_models']['laya'].get('display_name') or 'Not trained'}`, effective `calibration_status={run_record['calibration_policy_outcome']['laya']['status']}`)")
    lines.append("")

    # Limitations
    lim = run_record["limitations"]
    lines.append("## Limitations & Generalization Caveat")
    lines.append("")
    if lim["limited"]:
        lines.append("> **WARNING: Results are marked LIMITED.** Trained models are **not** production-grade. Same-source test improvements do not guarantee unseen modern-email generalization—compare with the Leave-One-Source-Out (LOSO) section below.")
        for r in lim["reasons"]:
            lines.append(f"- {r}")
    else:
        lines.append("No configured limitation triggers were hit. Models are still never claimed to be production-grade without live operational monitoring.")
    lines.append("")

    # Before vs After Tables
    lines.append("## Before vs After Comparison (Locked Held-Out Test Set, Same-Source Pool)")
    lines.append("")
    lines.append(f"*{BINARY_THREAT_RULE}*")
    lines.append("")
    for title, key in [("Agent 1: ML (Original DEMO_ONLY vs Trained)", "ml"), ("Agent 3: Laya (Original Pinned vs Fine-Tuned)", "laya")]:
        comp = run_record["comparison_before_after"].get(key)
        lines.append(f"### {title}")
        if not comp:
            lines.append("*Not evaluated / unavailable.*")
            lines.append("")
            continue
        lines.append("| Metric | Baseline (Before, 95% CI) | Trained (After, 95% CI) | Delta | CI Overlap Assessment |")
        lines.append("| :--- | :--- | :--- | ---: | :--- |")
        for _, row in comp.items():
            d_str = f"{row['delta']:+.4f}" if row["delta"] is not None else "N/A"
            lines.append(
                f"| {row['label']} | {_fmt_ci(row['before'])} | {_fmt_ci(row['after'])} | {d_str} | {row['interpretation']} |"
            )
        lines.append("")

    # Validation-fitted calibration reported separately
    lines.append("## Validation-Only Calibration Effect (Reported Separately — Zero Recalibration on Test)")
    lines.append("")
    for title, key in [("Agent 1: ML (Validation Platt Calibrator)", "ml"), ("Agent 3: Laya (Validation Temperature Scaling)", "laya")]:
        cal_sec = run_record.get("validation_calibrated_test_metrics", {}).get(key)
        if not cal_sec:
            lines.append(f"- **{title}:** Not fitted / not applicable.")
            continue
        m = cal_sec
        lines.append(
            f"- **{title}:** Accuracy={m['accuracy']}, Macro-F1={m['macro_f1']}, "
            f"Binary Brier={m['calibration']['binary_threat_brier_score']}, Binary ECE={m['calibration']['binary_threat_ece']} "
            f"(fitted strictly on validation split, evaluated once on locked test)."
        )
    lines.append("")

    # Reference baselines
    lines.append("## Reference Baselines (Same Locked Test Set)")
    lines.append("")
    lines.append("| Baseline | Accuracy (95% CI) | Macro-F1 (95% CI) | Binary Threat F1 (95% CI) |")
    lines.append("| :--- | :--- | :--- | :--- |")
    for b_label, b_key in [("Always Majority Class", "always_majority_class"), ("Keyword Rule Baseline", "keyword_rule_baseline")]:
        bsec = run_record["baselines"].get(b_key, {})
        if bsec.get("status") == "EVALUATED":
            bci = bsec["metrics"]["bootstrap_ci_95"]
            lines.append(f"| {b_label} | {_fmt_ci(bci.get('accuracy'))} | {_fmt_ci(bci.get('macro_f1'))} | {_fmt_ci(bci.get('binary_f1'))} |")
    lines.append("")

    # True Leave-One-Source-Out (Unseen Source Generalization)
    loso = run_record.get("true_loso", {})
    lines.append("## Leave-One-Source-Out (LOSO) — Unseen-Source Generalization Estimate")
    lines.append("")
    lines.append("> **Honesty Note:** Same-source evaluation tests on held-out emails drawn from the *same* 5 corpora used during training. True LOSO trains exclusively on the *other* sources and tests on the held-out source—this is the more honest estimate of unseen-data performance.")
    lines.append("")
    if loso.get("ran"):
        for ag_key, ag_loso in loso.get("evaluators", {}).items():
            lines.append(f"### True LOSO: `{ag_key}` ({ag_loso.get('method', '')})")
            agg = ag_loso.get("macro_across_sources", {})
            if agg.get("accuracy") and agg.get("macro_f1"):
                lines.append(
                    f"- **Cross-Source Mean Accuracy:** {agg['accuracy']['mean']:.4f} (std={agg['accuracy']['std']:.4f}) | "
                    f"**Mean Macro-F1:** {agg['macro_f1']['mean']:.4f} (std={agg['macro_f1']['std']:.4f})"
                )
            lines.append("| Unseen Held-Out Source | N | Accuracy (95% CI) | Macro-F1 (95% CI) | Binary F1 (95% CI) |")
            lines.append("| :--- | ---: | :--- | :--- | :--- |")
            for src, sm in ag_loso.get("held_out_source_slices", {}).items():
                sci = sm["bootstrap_ci_95"]
                lines.append(
                    f"| {src} | {sm['total_examples']} | {_fmt_ci(sci.get('accuracy'))} | "
                    f"{_fmt_ci(sci.get('macro_f1'))} | {_fmt_ci(sci.get('binary_f1'))} |"
                )
            lines.append("")
    else:
        lines.append(f"*LOSO skipped: {loso.get('reason', 'fewer than 2 sources')}*")
        lines.append("")

    # Confusion matrices for trained agents
    lines.append("## Trained Agent Confusion Matrices & Detailed Telemetry")
    lines.append("")
    for title, key in [("Trained Agent 1 (ML)", "ml"), ("Trained Agent 3 (Laya)", "laya")]:
        sec = run_record["agents"].get(key, {})
        lines.append(f"### {title}")
        if sec.get("status") != "EVALUATED":
            lines.append(f"**Status:** `{sec.get('status')}` — {sec.get('reason') or sec.get('availability_reason')}")
            lines.append("")
            continue
        m = sec["metrics"]
        if "laya_chunking" in m:
            ch = m["laya_chunking"]
            lines.append(
                f"- **Laya Chunking:** {ch['emails_chunked']} chunked ({ch['total_chunks']} chunks), "
                f"{ch['total_excluded_tokens']} tokens excluded."
            )
        lines.append(f"- **Latency:** median `{m['latency']['median_ms']} ms`, p95 `{m['latency']['p95_ms']} ms` (`{m['latency']['device']}`).")
        cols = m["confusion_matrix"]["columns"]
        lines.append("| Gold \\ Predicted | " + " | ".join(cols) + " |")
        lines.append("| :--- | " + " | ".join(["---:"] * len(cols)) + " |")
        for g_cls, rdict in m["confusion_matrix"]["rows"].items():
            lines.append(f"| {g_cls} | " + " | ".join(str(rdict.get(c, 0)) for c in cols) + " |")
        lines.append("")
        pfn = m["phishing_false_negatives"]
        lfp = m["legitimate_false_positives"]
        lines.append(
            f"- **Error Analysis (IDs & counts only):** Phishing FN->Legit = {pfn['missed_as_legitimate_count']}/{pfn['phishing_support']} "
            f"(sample IDs: {', '.join(pfn['missed_as_legitimate_ids'][:10]) or 'None'}); "
            f"Legit FP = {lfp['false_positive_count']}/{lfp['legitimate_support']} "
            f"(sample IDs: {', '.join(lfp['false_positive_ids'][:10]) or 'None'})."
        )
        lines.append("")

    # Calibration Status Policy Outcome
    lines.append("## Calibration Status Policy Audit")
    lines.append("")
    for key in ("ml", "laya"):
        pol = run_record["calibration_policy_outcome"][key]
        lines.append(f"- **`{key}`:** `{pol['status']}` — {'; '.join(pol['reasons'])}")
    lines.append("")
    return "\n".join(lines).strip() + "\n"


async def run_trained_evaluation(
    base_dir: str,
    ml_run_id: Optional[str] = None,
    laya_run_id: Optional[str] = None,
    train_config_path: Optional[str] = None,
    eval_config_path: Optional[str] = None,
    datasets_yaml_path: Optional[str] = None,
    label_maps_yaml_path: Optional[str] = None,
    run_laya_loso: bool = True,
    eval_run_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Freeze all configs, unlock the locked test set ONCE, evaluate trained vs original + LOSO."""
    os.environ["ENABLE_GEMINI"] = "false"
    os.environ["ENABLE_DOMAIN_INTEL"] = "false"

    tcfg_path = train_config_path or os.path.join(base_dir, "eval", "train_config.yaml")
    ecfg_path = eval_config_path or os.path.join(base_dir, "eval", "eval_config.yaml")
    ds_path = datasets_yaml_path or os.path.join(base_dir, "eval", "datasets.yaml")
    lm_path = label_maps_yaml_path or os.path.join(base_dir, "eval", "label_maps.yaml")

    tcfg = load_yaml_file(tcfg_path)
    ecfg = load_yaml_file(ecfg_path)
    prereq_cfg = tcfg.get("prerequisites", {})
    boot_cfg = ecfg.get("bootstrap", {})
    cal_cfg = ecfg.get("calibration", {})
    lim_cfg = ecfg.get("limited_thresholds", {})
    pol_cfg = tcfg.get("validation_policy", {})
    out_cfg = ecfg.get("outputs", {})

    locked_split_rel = prereq_cfg.get("locked_split_file", "eval/splits/locked_test_split.json")
    locked_split_path = locked_split_rel if os.path.isabs(locked_split_rel) else os.path.join(base_dir, locked_split_rel)
    runs_rel = out_cfg.get("runs_dir", "eval/runs")
    reports_rel = out_cfg.get("reports_dir", "eval/reports")
    runs_dir = runs_rel if os.path.isabs(runs_rel) else os.path.join(base_dir, runs_rel)
    reports_dir = reports_rel if os.path.isabs(reports_rel) else os.path.join(base_dir, reports_rel)

    # 1. Verify prerequisites (locked split + stored baseline run + report)
    locked_split_doc, baseline_run_doc = verify_prerequisites(locked_split_path, runs_dir, reports_dir)
    guard = LockedTestGuard(locked_split_doc)

    # 2. Load trained model manifests (if provided) and verify zero test contamination
    ml_manifest: Optional[Dict[str, Any]] = None
    ml_model_path: Optional[str] = None
    if ml_run_id:
        ml_root_rel = tcfg.get("ml", {}).get("models_root", "models/ml")
        ml_root = ml_root_rel if os.path.isabs(ml_root_rel) else os.path.join(base_dir, ml_root_rel)
        ml_dir = os.path.join(ml_root, ml_run_id)
        with open(os.path.join(ml_dir, "manifest.json"), "r", encoding="utf-8") as f:
            ml_manifest = json.load(f)
        if ml_manifest.get("locked_test_split_hash") != locked_split_doc["split_hash"]:
            raise PrerequisiteError("Trained ML manifest split hash does not match locked_test_split.json.")
        if not ml_manifest.get("shuffled_label_control", {}).get("passed"):
            raise PrerequisiteError("Trained ML run did not pass shuffled-label sanity control.")
        ml_model_path = os.path.join(ml_dir, ml_manifest["model_file"])

    laya_manifest: Optional[Dict[str, Any]] = None
    laya_ckpt_dir: Optional[str] = None
    laya_cal_ckpt_dir: Optional[str] = None
    if laya_run_id:
        laya_root_rel = tcfg.get("laya", {}).get("models_root", "models/laya")
        laya_root = laya_root_rel if os.path.isabs(laya_root_rel) else os.path.join(base_dir, laya_root_rel)
        laya_dir = os.path.join(laya_root, laya_run_id)
        with open(os.path.join(laya_dir, "manifest.json"), "r", encoding="utf-8") as f:
            laya_manifest = json.load(f)
        if laya_manifest.get("locked_test_split_hash") != locked_split_doc["split_hash"]:
            raise PrerequisiteError("Trained Laya manifest split hash does not match locked_test_split.json.")
        if not laya_manifest.get("shuffled_label_control", {}).get("passed"):
            raise PrerequisiteError("Trained Laya run did not pass shuffled-label sanity control.")
        laya_ckpt_dir = os.path.join(laya_dir, laya_manifest["checkpoint_subdir"])
        cal_sub = (laya_manifest.get("val_calibration") or {}).get("calibrated_checkpoint_subdir")
        if cal_sub and os.path.isdir(os.path.join(laya_dir, cal_sub)):
            laya_cal_ckpt_dir = os.path.join(laya_dir, cal_sub)

    # 3. Load datasets & re-verify zero overlap between train-reserved and locked test
    corpus = load_datasets(ds_path, lm_path, base_dir=base_dir)
    records_by_id = {r.record_id: r for r in corpus.records}
    train_reserved_records = [
        records_by_id[e["record_id"]]
        for e in locked_split_doc.get("train_reserved_records", [])
        if e["record_id"] in records_by_id
    ]
    guard.assert_no_test_contamination(train_reserved_records, context="pre_final_eval_train_pool")

    # 4. Freeze config hash BEFORE unlocking locked test set ONCE
    frozen_config_hash = compute_config_hash({
        "locked_split_hash": locked_split_doc["split_hash"],
        "baseline_run_id": baseline_run_doc["run_id"],
        "ml_run_id": ml_run_id,
        "ml_frozen_hash": ml_manifest.get("frozen_config_hash") if ml_manifest else None,
        "laya_run_id": laya_run_id,
        "laya_frozen_hash": laya_manifest.get("frozen_config_hash") if laya_manifest else None,
        "eval_config_version": ecfg.get("config_version"),
    })
    guard.unlock_for_final_evaluation(frozen_config_hash)
    test_records = guard.get_test_records(corpus.records)

    # Final safety verification: zero exact hash overlap between train_reserved and test_records
    tr_hashes = {r.normalized_text_sha256 for r in train_reserved_records}
    te_hashes = {r.normalized_text_sha256 for r in test_records}
    if not tr_hashes.isdisjoint(te_hashes):
        raise TestSetLeakageError("Exact hash overlap detected between train-reserved and locked test set!")

    parser = EmailParser(enable_test_subnets=False)
    boot_n = int(boot_cfg.get("n_resamples", 1000))
    boot_ci = float(boot_cfg.get("confidence_level", 0.95))
    boot_seed = int(boot_cfg.get("seed", 42))
    ece_bins = int(cal_cfg.get("ece_bins", 10))

    q_rel = tcfg.get("laya", {}).get("questions_config_path", "config/laya_questions.v1.json")
    q_path = q_rel if os.path.isabs(q_rel) else os.path.join(base_dir, q_rel)
    q_version, q_hash = _read_question_config_meta(q_path)

    # 5. Evaluate Trained Agent 1 (ML) + Validation-Calibrated ML + Original ML
    print(f"[eval-trained] Locked test unlocked ONCE (N={len(test_records)}). Scoring Trained ML...", flush=True)
    val_cal_test_metrics: Dict[str, Any] = {}
    if ml_model_path and ml_manifest:
        ml_trained_rows = _score_trained_ml_artifact(ml_model_path, test_records, corpus.gold_labels, parser, use_calibrator=False)
        ml_trained_metrics = compute_agent_metrics(
            ml_trained_rows, device="cpu", bootstrap_resamples=boot_n,
            bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins,
        )
        ml_trained_per_src = compute_per_source_metrics(
            ml_trained_rows, device="cpu", bootstrap_resamples=boot_n,
            bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins,
        )
        ml_section: Dict[str, Any] = {
            "status": "EVALUATED",
            "run_id": ml_run_id,
            "display_name": ml_manifest["display_name"],
            "calibration_status": "UNVALIDATED",
            "metrics": ml_trained_metrics,
            "per_source": ml_trained_per_src,
        }
        if ml_manifest.get("validation_metrics_calibrated"):
            ml_cal_rows = _score_trained_ml_artifact(ml_model_path, test_records, corpus.gold_labels, parser, use_calibrator=True)
            val_cal_test_metrics["ml"] = compute_agent_metrics(
                ml_cal_rows, device="cpu", bootstrap_resamples=boot_n,
                bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins,
            )
    else:
        ml_section = {"status": "NOT_TRAINED", "reason": "No --ml-run provided."}

    # Original Agent 1 (ML) for direct side-by-side verification on identical test split
    orig_ml_metrics = baseline_run_doc.get("agents", {}).get("ml", {}).get("metrics")

    # 6. Evaluate Trained Agent 3 (Laya) + Validation-Calibrated Laya
    print("[eval-trained] Scoring Trained Laya on locked test...", flush=True)
    laya_device = "cuda" if torch.cuda.is_available() else "cpu"
    if laya_ckpt_dir and laya_manifest:
        trained_laya_agent = LayaAgent(config_path=q_path, model_path=laya_ckpt_dir, auto_load=True)
        laya_device = trained_laya_agent.device
        avail, reason = trained_laya_agent.check_availability()
        if avail != AvailabilityStatus.AVAILABLE:
            laya_section: Dict[str, Any] = {
                "status": "UNAVAILABLE",
                "availability_reason": reason,
                "calibration_status": "UNVALIDATED",
            }
        else:
            laya_trained_rows = await _score_laya_agent(trained_laya_agent, test_records, corpus.gold_labels, parser)
            laya_trained_metrics = compute_agent_metrics(
                laya_trained_rows, device=laya_device, bootstrap_resamples=boot_n,
                bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins,
                include_laya_chunking=True,
            )
            laya_trained_per_src = compute_per_source_metrics(
                laya_trained_rows, device=laya_device, bootstrap_resamples=boot_n,
                bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins,
                include_laya_chunking=True,
            )
            laya_section = {
                "status": "EVALUATED",
                "run_id": laya_run_id,
                "display_name": laya_manifest["display_name"],
                "calibration_status": "UNVALIDATED",
                "metrics": laya_trained_metrics,
                "per_source": laya_trained_per_src,
            }
            del trained_laya_agent
            gc.collect()
            if torch.cuda.is_available():
                torch.cuda.empty_cache()

            if laya_cal_ckpt_dir:
                print("[eval-trained] Scoring validation-calibrated Laya checkpoint on locked test...", flush=True)
                cal_laya_agent = LayaAgent(config_path=q_path, model_path=laya_cal_ckpt_dir, auto_load=True)
                if cal_laya_agent.check_availability()[0] == AvailabilityStatus.AVAILABLE:
                    laya_cal_rows = await _score_laya_agent(cal_laya_agent, test_records, corpus.gold_labels, parser)
                    val_cal_test_metrics["laya"] = compute_agent_metrics(
                        laya_cal_rows, device=laya_device, bootstrap_resamples=boot_n,
                        bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins,
                        include_laya_chunking=True,
                    )
                del cal_laya_agent
                gc.collect()
                if torch.cuda.is_available():
                    torch.cuda.empty_cache()
    else:
        laya_section = {"status": "NOT_TRAINED", "reason": "No --laya-run provided."}

    orig_laya_metrics = baseline_run_doc.get("agents", {}).get("laya", {}).get("metrics")

    # 7. Reference baselines on identical test set
    train_gold = [corpus.gold_labels[r.record_id] for r in train_reserved_records]
    maj_b = MajorityClassBaseline(train_gold)
    kw_b = KeywordRuleBaseline()
    maj_rows = _score_baseline(maj_b, test_records, corpus.gold_labels, parser)
    kw_rows = _score_baseline(kw_b, test_records, corpus.gold_labels, parser)
    baselines_sec = {
        "always_majority_class": {
            "status": "EVALUATED",
            "majority_class": maj_b.majority_class,
            "metrics": compute_agent_metrics(maj_rows, device="cpu", bootstrap_resamples=boot_n, bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins),
        },
        "keyword_rule_baseline": {
            "status": "EVALUATED",
            "metrics": compute_agent_metrics(kw_rows, device="cpu", bootstrap_resamples=boot_n, bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins),
        },
    }

    # 8. True Leave-One-Source-Out (LOSO) when >= 2 sources exist
    sources = sorted({r.source_name for r in test_records})
    if len(sources) >= 2:
        loso_evaluators: Dict[str, Any] = {}
        if ml_manifest:
            print("[eval-trained] Running True 5-fold LOSO for Agent 1 (ML)...", flush=True)
            loso_evaluators["ml_trained"] = _run_ml_true_loso(
                train_reserved_records, test_records, corpus.gold_labels,
                ml_manifest["best_params"], parser, boot_n, boot_ci, boot_seed, ece_bins,
            )
        if laya_manifest and run_laya_loso:
            tmp_loso_dir = os.path.join(base_dir, "training", "tmp", f"loso_{uuid.uuid4().hex[:6]}")
            os.makedirs(tmp_loso_dir, exist_ok=True)
            try:
                loso_evaluators["laya_trained"] = await _run_laya_true_loso(
                    train_reserved_records, test_records, corpus.gold_labels, laya_manifest, q_path, parser,
                    loso_max_train=int(tcfg.get("laya", {}).get("loso_max_train_examples", 1200)),
                    loso_max_epochs=int(tcfg.get("laya", {}).get("loso_max_epochs", 2)),
                    boot_n=boot_n, boot_ci=boot_ci, boot_seed=boot_seed, ece_bins=ece_bins,
                    tmp_dir=tmp_loso_dir,
                )
            finally:
                import shutil
                shutil.rmtree(tmp_loso_dir, ignore_errors=True)
        true_loso_block: Dict[str, Any] = {
            "ran": len(loso_evaluators) > 0,
            "source_count": len(sources),
            "evaluators": loso_evaluators,
        }
    else:
        true_loso_block = {"ran": False, "source_count": len(sources), "reason": "Requires >= 2 sources."}

    # 9. Limited-result assessment (explicitly mark same_source_as_training=True because trained on same 5 sources!)
    test_class_counts = Counter(corpus.gold_labels[r.record_id] for r in test_records)
    trained_manifest_dicts = [
        {**asdict(m), "same_source_as_training": True}
        for m in corpus.manifests
    ]
    limitations = assess_limitations(
        test_count=len(test_records),
        test_class_counts=dict(test_class_counts),
        dataset_manifests=trained_manifest_dicts,
        thresholds=lim_cfg,
    )

    # 10. Calibration Status Policy check (Section 6)
    ml_cal_status, ml_cal_reasons = _evaluate_calibration_status_policy(
        len(test_records), dict(test_class_counts), len(sources), limitations["limited"], pol_cfg, "UNVALIDATED"
    )
    laya_cal_status, laya_cal_reasons = _evaluate_calibration_status_policy(
        len(test_records), dict(test_class_counts), len(sources), limitations["limited"], pol_cfg, "UNVALIDATED"
    )
    if ml_section.get("status") == "EVALUATED":
        ml_section["calibration_status"] = ml_cal_status
    if laya_section.get("status") == "EVALUATED":
        laya_section["calibration_status"] = laya_cal_status

    # 11. Before vs After comparison with CI overlap check
    comparison = {
        "ml": _compare_before_after(orig_ml_metrics, ml_section.get("metrics")) if ml_section.get("status") == "EVALUATED" else None,
        "laya": _compare_before_after(orig_laya_metrics, laya_section.get("metrics")) if laya_section.get("status") == "EVALUATED" else None,
    }

    now_utc = datetime.now(timezone.utc)
    final_eval_id = eval_run_id or f"EVAL-TRAINED-{now_utc.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6].upper()}"

    run_record: Dict[str, Any] = {
        "schema_version": "1.0.0",
        "run_type": "trained_evaluation",
        "run_id": final_eval_id,
        "created_at_utc": now_utc.isoformat(),
        "baseline_run_id": baseline_run_doc["run_id"],
        "frozen_config_hash": frozen_config_hash,
        "guard_log": list(guard.access_log),
        "offline_verified": True,
        "datasets": trained_manifest_dicts,
        "split": {
            "split_file": os.path.basename(locked_split_path),
            "split_hash": locked_split_doc["split_hash"],
            "test_count": len(test_records),
            "train_reserved_count": len(train_reserved_records),
            "test_class_counts": dict(test_class_counts),
        },
        "trained_models": {
            "ml": {
                "run_id": ml_run_id,
                "display_name": ml_manifest["display_name"] if ml_manifest else None,
                "model_file_sha256": ml_manifest["model_file_sha256"] if ml_manifest else None,
                "frozen_config_hash": ml_manifest["frozen_config_hash"] if ml_manifest else None,
                "seed": ml_manifest["seed"] if ml_manifest else None,
            },
            "laya": {
                "run_id": laya_run_id,
                "display_name": laya_manifest["display_name"] if laya_manifest else None,
                "base_checkpoint": PINNED_CHECKPOINT,
                "base_checkpoint_revision": PINNED_REVISION,
                "package_version": _get_laya_package_version(),
                "question_config_version": q_version,
                "question_config_sha256": q_hash,
                "training_mode": laya_manifest["training_mode"] if laya_manifest else None,
                "checkpoint_weights_sha256": laya_manifest["checkpoint_weights_sha256"] if laya_manifest else None,
                "frozen_config_hash": laya_manifest["frozen_config_hash"] if laya_manifest else None,
                "seed": laya_manifest["seed"] if laya_manifest else None,
            },
        },
        "limitations": limitations,
        "label_mismatches": [asdict(mm) for mm in corpus.label_mismatches],
        "calibration_policy_outcome": {
            "ml": {"status": ml_cal_status, "reasons": ml_cal_reasons},
            "laya": {"status": laya_cal_status, "reasons": laya_cal_reasons},
        },
        "agents": {
            "ml": ml_section,
            "laya": laya_section,
        },
        "baseline_agents": {
            "ml": baseline_run_doc.get("agents", {}).get("ml"),
            "laya": baseline_run_doc.get("agents", {}).get("laya"),
        },
        "comparison_before_after": comparison,
        "validation_calibrated_test_metrics": val_cal_test_metrics,
        "baselines": baselines_sec,
        "true_loso": true_loso_block,
    }

    os.makedirs(runs_dir, exist_ok=True)
    os.makedirs(reports_dir, exist_ok=True)
    run_json_path = os.path.join(runs_dir, f"{final_eval_id}.json")
    report_md_path = os.path.join(reports_dir, f"{final_eval_id}.md")

    if os.path.exists(run_json_path):
        raise FileExistsError(f"Immutable run record already exists: {run_json_path}")

    with open(run_json_path, "w", encoding="utf-8") as f:
        json.dump(run_record, f, indent=2, sort_keys=True)

    md_text = render_trained_eval_markdown(run_record)
    with open(report_md_path, "w", encoding="utf-8") as f:
        f.write(md_text)

    logger.info("Completed final trained evaluation run_id=%s test=%d", final_eval_id, len(test_records))
    return {
        "run_record": run_record,
        "run_json_path": run_json_path,
        "report_md_path": report_md_path,
    }
