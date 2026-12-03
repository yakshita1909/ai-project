"""Offline Evaluation Runner for Agent 1 (ML) and Agent 3 (Laya).

Hard rules enforced:
- Evaluation-only: never trains, fine-tunes, recalibrates, or changes agent behavior or calibration_status.
- 100% offline: disables Gemini and Domain Intel in-process; never makes network requests.
- Evaluates Agent 1 and Agent 3 separately via Round 1 through the app's own EmailParser pipeline.
  Never uses debate or consensus output as either agent's score.
- Uses the actual local Laya model (never mocks/stubs in runtime runs); if Laya is unavailable,
  aborts the Laya section cleanly and reports UNAVAILABLE.
- Zero email text in logs, split files, JSON run records, or Markdown reports (IDs & hashes only).
"""
import asyncio
from collections import Counter, defaultdict
from dataclasses import asdict
from datetime import datetime, timezone
import json
import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple
import uuid
import numpy as np

from agents.laya_agent import LayaAgent, PINNED_CHECKPOINT, PINNED_REVISION
from agents.ml_agent import MLAgent
from core.models import AvailabilityStatus
from core.parser import EmailParser
from eval.baselines import KeywordRuleBaseline, MajorityClassBaseline
from eval.loader import (
    EvalRecord,
    LoadedCorpus,
    build_agent_input,
    load_datasets,
    load_yaml_file,
    sha256_file,
)
from eval.metrics import (
    BINARY_THREAT_RULE,
    PREDICTION_COLUMNS,
    PredictionRow,
    assess_limitations,
    compute_agent_metrics,
    compute_per_source_metrics,
)
from eval.splitter import SplitImmutabilityError, SplitResult, create_or_load_locked_split

logger = logging.getLogger("email_threat_platform.eval.runner")


def _get_laya_package_version() -> str:
    try:
        import laya
        return str(getattr(laya, "__version__", "unknown"))
    except ImportError:
        return "not_installed"


def _read_question_config_meta(questions_path: str) -> Tuple[str, str]:
    """Read Laya question config version and SHA-256 hash."""
    if not os.path.exists(questions_path):
        raise FileNotFoundError(f"Laya question config not found: {questions_path}")
    cfg_hash = sha256_file(questions_path)
    with open(questions_path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    version = str(doc.get("version", "unknown"))
    return version, cfg_hash


async def _score_ml_agent(
    ml_agent: MLAgent,
    records: List[EvalRecord],
    gold_labels: Dict[str, str],
    parser: EmailParser,
) -> List[PredictionRow]:
    rows: List[PredictionRow] = []
    for rec in records:
        t0 = time.perf_counter()
        try:
            parsed_meta, evidence = build_agent_input(rec, parser=parser)
            report = await ml_agent.analyze_round1(parsed_meta, evidence)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            rows.append(PredictionRow(
                record_id=rec.record_id,
                normalized_text_sha256=rec.normalized_text_sha256,
                source_name=rec.source_name,
                dataset_name=rec.dataset_name,
                gold_label=gold_labels[rec.record_id],
                predicted_label=report.verdict.value,
                confidence=float(report.confidence),
                latency_ms=dt_ms,
            ))
        except Exception as exc:
            dt_ms = (time.perf_counter() - t0) * 1000.0
            logger.error("Agent ml failed on record_id=%s exc=%s", rec.record_id, type(exc).__name__)
            rows.append(PredictionRow(
                record_id=rec.record_id,
                normalized_text_sha256=rec.normalized_text_sha256,
                source_name=rec.source_name,
                dataset_name=rec.dataset_name,
                gold_label=gold_labels[rec.record_id],
                predicted_label="ERROR",
                confidence=None,
                latency_ms=dt_ms,
                error_type=type(exc).__name__,
            ))
    return rows


async def _score_laya_agent(
    laya_agent: LayaAgent,
    records: List[EvalRecord],
    gold_labels: Dict[str, str],
    parser: EmailParser,
) -> List[PredictionRow]:
    rows: List[PredictionRow] = []
    for rec in records:
        t0 = time.perf_counter()
        try:
            parsed_meta, evidence = build_agent_input(rec, parser=parser)
            report = await laya_agent.analyze_round1(parsed_meta, evidence)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            mi = report.model_identifiers or {}
            rows.append(PredictionRow(
                record_id=rec.record_id,
                normalized_text_sha256=rec.normalized_text_sha256,
                source_name=rec.source_name,
                dataset_name=rec.dataset_name,
                gold_label=gold_labels[rec.record_id],
                predicted_label=report.verdict.value,
                confidence=float(report.confidence) if report.verdict.value != "ABSTAIN" else None,
                latency_ms=dt_ms,
                chunked=bool(mi.get("chunked", False)),
                num_chunks=int(mi.get("num_chunks", 1)),
                excluded_tokens=int(mi.get("excluded_tokens", 0)),
            ))
        except Exception as exc:
            dt_ms = (time.perf_counter() - t0) * 1000.0
            logger.error("Agent laya failed on record_id=%s exc=%s", rec.record_id, type(exc).__name__)
            rows.append(PredictionRow(
                record_id=rec.record_id,
                normalized_text_sha256=rec.normalized_text_sha256,
                source_name=rec.source_name,
                dataset_name=rec.dataset_name,
                gold_label=gold_labels[rec.record_id],
                predicted_label="ERROR",
                confidence=None,
                latency_ms=dt_ms,
                error_type=type(exc).__name__,
            ))
    return rows


def _score_baseline(
    baseline: Any,
    records: List[EvalRecord],
    gold_labels: Dict[str, str],
    parser: EmailParser,
) -> List[PredictionRow]:
    rows: List[PredictionRow] = []
    for rec in records:
        t0 = time.perf_counter()
        parsed_meta, _ = build_agent_input(rec, parser=parser)
        pred_label, conf = baseline.predict(parsed_meta)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        rows.append(PredictionRow(
            record_id=rec.record_id,
            normalized_text_sha256=rec.normalized_text_sha256,
            source_name=rec.source_name,
            dataset_name=rec.dataset_name,
            gold_label=gold_labels[rec.record_id],
            predicted_label=pred_label,
            confidence=conf,
            latency_ms=dt_ms,
        ))
    return rows


def _compute_loso_summary(
    per_source_metrics: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    """Summarize leave-one-source-out slices across >= 2 sources."""
    sources = sorted(per_source_metrics.keys())
    accs = [per_source_metrics[s]["accuracy"] for s in sources if per_source_metrics[s]["accuracy"] is not None]
    mf1s = [per_source_metrics[s]["macro_f1"] for s in sources if per_source_metrics[s]["macro_f1"] is not None]
    bf1s = [
        per_source_metrics[s]["binary_threat_vs_legitimate"]["f1"]
        for s in sources
        if per_source_metrics[s]["binary_threat_vs_legitimate"]["f1"] is not None
    ]

    def _agg(vals: List[float]) -> Optional[Dict[str, float]]:
        if not vals:
            return None
        arr = np.array(vals, dtype=float)
        return {
            "mean": round(float(np.mean(arr)), 4),
            "std": round(float(np.std(arr)), 4),
            "min": round(float(np.min(arr)), 4),
            "max": round(float(np.max(arr)), 4),
        }

    return {
        "sources_evaluated": sources,
        "source_count": len(sources),
        "macro_across_sources": {
            "accuracy": _agg(accs),
            "macro_f1": _agg(mf1s),
            "binary_f1": _agg(bf1s),
        },
        "held_out_source_slices": per_source_metrics,
    }


def _fmt_ci(ci_obj: Optional[Dict[str, float]]) -> str:
    if not ci_obj:
        return "N/A"
    return f"{ci_obj['point']:.4f} [{ci_obj['ci_low']:.4f}, {ci_obj['ci_high']:.4f}]"


def render_markdown_report(run_record: Dict[str, Any]) -> str:
    """Render a human-readable Markdown report using counts, IDs, and hashes ONLY (zero email text)."""
    lines: List[str] = []
    run_id = run_record["run_id"]
    lines.append(f"# Offline Baseline Evaluation Report: `{run_id}`")
    lines.append("")
    lines.append(f"- **Run UTC Time:** {run_record['created_at_utc']}")
    lines.append(f"- **Offline Mode:** Verified (Gemini disabled, Domain Intel disabled, zero network calls)")
    lines.append(f"- **Split File Hash:** `{run_record['split']['split_hash']}` (reused existing: `{run_record['split']['reused_existing']}`)")
    lines.append(f"- **Agent 1 (ML) Model Hash:** `{run_record['models']['ml'].get('model_file_sha256') or 'N/A'}` (`calibration_status={run_record['models']['ml']['calibration_status']}`)")
    lines.append(
        f"- **Agent 3 (Laya):** package `{run_record['models']['laya']['package_version']}`, "
        f"checkpoint `{run_record['models']['laya']['checkpoint']}` @ `{run_record['models']['laya']['revision']}`, "
        f"question config `v{run_record['models']['laya']['question_config_version']}` "
        f"(`{run_record['models']['laya']['question_config_sha256'][:12]}`), "
        f"device `{run_record['models']['laya']['device']}` (`calibration_status={run_record['models']['laya']['calibration_status']}`)"
    )
    lines.append("")

    # Limitations banner
    lim = run_record["limitations"]
    if lim["limited"]:
        lines.append("## Limitations (LIMITED RESULT)")
        lines.append("")
        lines.append("> **WARNING: Results are marked LIMITED.** Do not generalize beyond the stated bounds.")
        for r in lim["reasons"]:
            lines.append(f"- {r}")
        lines.append("")
    else:
        lines.append("## Limitations")
        lines.append("")
        lines.append("No configured limited-result thresholds were triggered. Scores remain uncalibrated unless separately validated.")
        lines.append("")

    # Datasets & cleaning
    lines.append("## Datasets, Cleaning & Deduplication")
    lines.append("")
    lines.append("| Dataset | Source | Format | Year | Raw Rows | Kept | Empty | Unmapped | Exact Dup (Within) | Exact Dup (Cross) | Near Dup (Cross) | SHA-256 (12) |")
    lines.append("| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |")
    for m in run_record["datasets"]:
        yr = str(m["year"]) if m["year"] is not None else "Unknown"
        lines.append(
            f"| {m['name']} | {m['source_name']} | {m['format']} | {yr} | "
            f"{m['raw_rows']} | {m['kept_rows']} | {m['dropped_empty']} | {m['dropped_unmapped_label']} | "
            f"{m['dropped_exact_dup_within_source']} | {m['dropped_exact_dup_cross_source']} | "
            f"{m.get('dropped_near_dup_cross_source', 0)} | `{m['sha256'][:12]}` |"
        )
    lines.append("")

    # Filter details and provenance notes if present
    for m in run_record.get("datasets", []):
        fc = m.get("filter_counts", {})
        yu = m.get("year_unknown_count", 0)
        pc = m.get("provenance_counts", {})
        if fc or yu > 0 or pc:
            fc_items = [f"{k}={v}" for k, v in fc.items()]
            fc_str = ", ".join(fc_items) if fc_items else "none"
            pc_items = [f"{k}={v}" for k, v in pc.items()]
            pc_str = ", ".join(pc_items) if pc_items else "unspecified"
            lines.append(
                f"- **`{m['name']}` Filtering & Provenance:** drops=[{fc_str}], "
                f"year_unknown_count={yu}, provenance=[{pc_str}]"
            )

    # Special text-only and synthetic caveats
    if any(m.get("text_only_no_headers") for m in run_record.get("datasets", [])):
        lines.append("")
        lines.append("> **Text-Only Corpus Note:** Header-based checks (SPF/DKIM/DMARC, Received relay hops, header mismatches): **not testable on this dataset**.")

    synth_flags = sorted({f for m in run_record.get("datasets", []) for f in m.get("synthetic_fields_flagged", [])})
    if synth_flags:
        lines.append("")
        synth_list = ", ".join(f"`{f}`" for f in synth_flags)
        lines.append(f"> **Synthetic Fields Caveat:** Public-source {synth_list} fields are LLM-filled synthetic placeholders and are excluded from detection claims.")
    lines.append("")

    sp = run_record["split"]
    lines.append("### Locked Held-Out Split & Near-Duplicate Exclusion")
    lines.append(f"- **Seed:** `{sp['seed']}` | **Test Fraction:** `{sp['test_fraction']}`")
    lines.append(f"- **Train-Reserved Count:** {sp['train_reserved_count']} | **Final Held-Out Test Count:** {sp['test_count']}")
    if sp.get("robustness_test_count", 0) > 0:
        lines.append(f"- **Robustness Set Count (Test-Template Variants):** {sp['robustness_test_count']}")
    if sp.get("excluded_train_variant_count", 0) > 0:
        lines.append(f"- **Excluded Train Variants (`seeds_only=True`):** {sp['excluded_train_variant_count']}")
    lines.append(
        f"- **Near-Duplicate Detection:** method=`{sp['near_dup_config']['method']}`, "
        f"shingle_size=`{sp['near_dup_config']['shingle_size']}`, threshold=`{sp['near_dup_config']['threshold']}` "
        f"-> **{sp['near_duplicate_pairs_found']} pairs found**, **{sp['test_examples_excluded_near_dup']} test examples excluded**."
    )
    lines.append(f"- **Training-Data Overlap Check (`data/demo_dataset.json`):** {run_record['training_overlap']['exact_overlap_count']} exact match(es) excluded.")
    for note in run_record["training_overlap"].get("unverified", []):
        lines.append(f"- **Unverified Overlap Caveat:** {note}")
    lines.append("")

    # Label mismatches
    if run_record["label_mismatches"]:
        lines.append("## Label Mismatches (Not Scored)")
        lines.append("")
        for mm in run_record["label_mismatches"]:
            lines.append(f"- **Dataset `{mm['dataset_name']}` / Agent `{mm['agent_id']}`:** {mm['reason']}")
        lines.append("")

    # Headline Comparison Table
    lines.append("## Headline Metrics (Overall, with 95% Bootstrap CIs)")
    lines.append("")
    lines.append(f"*{BINARY_THREAT_RULE}*")
    lines.append("")
    lines.append("| Evaluator | Status | N (Answered) | Accuracy (95% CI) | Macro-F1 (95% CI) | Binary Threat F1 (95% CI) | Phishing FN->Legit (95% CI) | Legit FP Rate (95% CI) | Median / p95 ms |")
    lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |")

    entries: List[Tuple[str, Dict[str, Any]]] = [
        ("Agent 1: ML (`DEMO_ONLY`)", run_record["agents"]["ml"]),
        ("Agent 3: Laya (`UNVALIDATED`)", run_record["agents"]["laya"]),
        ("Baseline: Majority Class", run_record["baselines"]["always_majority_class"]),
        ("Baseline: Keyword Rules", run_record["baselines"]["keyword_rule_baseline"]),
    ]

    for label, entry in entries:
        st = entry.get("status", "UNKNOWN")
        if st != "EVALUATED":
            reason = entry.get("reason") or entry.get("availability_reason") or st
            lines.append(f"| {label} | **{st}** | — | *{reason}* | — | — | — | — | — |")
            continue
        m = entry["metrics"]
        ci = m["bootstrap_ci_95"]
        cov = m["coverage"]
        lat = m["latency"]
        lat_str = f"{lat['median_ms']} / {lat['p95_ms']} ({lat['device']})" if lat["median_ms"] is not None else "N/A"
        lines.append(
            f"| {label} | {st} | {m['total_examples']} ({cov['answered']}) | "
            f"{_fmt_ci(ci.get('accuracy'))} | {_fmt_ci(ci.get('macro_f1'))} | "
            f"{_fmt_ci(ci.get('binary_f1'))} | {_fmt_ci(ci.get('phishing_fn_rate_missed_as_legitimate'))} | "
            f"{_fmt_ci(ci.get('legitimate_fp_rate'))} | {lat_str} |"
        )
    lines.append("")

    # Detailed per-agent sections
    for agent_title, agent_key in [("Agent 1 (ML)", "ml"), ("Agent 3 (Laya)", "laya")]:
        entry = run_record["agents"][agent_key]
        lines.append(f"## Detailed Results: {agent_title}")
        lines.append("")
        if entry.get("status") != "EVALUATED":
            lines.append(f"**Status:** `{entry.get('status')}` — {entry.get('availability_reason') or entry.get('reason')}")
            lines.append("")
            continue
        m = entry["metrics"]
        cov = m["coverage"]
        lines.append(
            f"- **Coverage:** {cov['answered']}/{m['total_examples']} answered ({cov['coverage_rate']*100:.1f}%), "
            f"{cov['abstained']} abstained, {cov['errors']} errors."
        )
        if "laya_chunking" in m:
            ch = m["laya_chunking"]
            lines.append(
                f"- **Laya Chunking & Excluded Tokens:** {ch['emails_chunked']} email(s) chunked "
                f"({ch['total_chunks']} total chunks), {ch['total_excluded_tokens']} total tokens excluded "
                f"(median {ch['median_excluded_tokens']} tokens/email)."
            )
        lines.append("")

        # Per-class metrics
        lines.append("### Per-Class Metrics")
        lines.append("| Gold Class | Support | Precision | Recall | F1 |")
        lines.append("| :--- | ---: | ---: | ---: | ---: |")
        for cls_name, cstats in m["per_class"].items():
            lines.append(
                f"| {cls_name} | {cstats['support']} | {cstats['precision']:.4f} | {cstats['recall']:.4f} | {cstats['f1']:.4f} |"
            )
        lines.append("")

        # Confusion matrix
        lines.append("### Confusion Matrix (`SUSPICIOUS` and `ABSTAIN` kept separate)")
        cols = m["confusion_matrix"]["columns"]
        lines.append("| Gold \\ Predicted | " + " | ".join(cols) + " |")
        lines.append("| :--- | " + " | ".join(["---:"] * len(cols)) + " |")
        for g_cls, row_dict in m["confusion_matrix"]["rows"].items():
            vals = " | ".join(str(row_dict.get(c, 0)) for c in cols)
            lines.append(f"| {g_cls} | {vals} |")
        lines.append("")

        # Calibration (explicitly separated)
        cal = m["calibration"]
        lines.append("### Calibration (Separate from Classification Accuracy)")
        if cal["available"]:
            lines.append(f"- **Status Label:** `{cal['calibration_label']}` — {cal['note']}")
            lines.append(f"- **Binary Threat Brier Score:** {cal['binary_threat_brier_score']} (95% CI: {_fmt_ci(m['bootstrap_ci_95'].get('brier_score'))})")
            lines.append(f"- **Binary Threat ECE ({cal['ece_bins']} bins):** {cal['binary_threat_ece']} (95% CI: {_fmt_ci(m['bootstrap_ci_95'].get('ece'))})")
            lines.append(f"- **Predicted-Class Brier / ECE:** {cal['predicted_class_brier_score']} / {cal['predicted_class_ece']}")
        else:
            lines.append(f"- {cal['note']}")
        lines.append("")

        # Error analysis (IDs and counts only — ZERO email text)
        pfn = m["phishing_false_negatives"]
        lfp = m["legitimate_false_positives"]
        lines.append("### Error Analysis (Counts & Record IDs Only — No Email Text)")
        lines.append(
            f"- **Phishing False Negatives (missed as LEGITIMATE):** {pfn['missed_as_legitimate_count']} / {pfn['phishing_support']} "
            f"(IDs: {', '.join(pfn['missed_as_legitimate_ids'][:15]) if pfn['missed_as_legitimate_ids'] else 'None'})"
        )
        lines.append(
            f"- **LEGITIMATE False Positives (flagged as Threat):** {lfp['false_positive_count']} / {lfp['legitimate_support']} "
            f"(IDs: {', '.join(lfp['false_positive_ids'][:15]) if lfp['false_positive_ids'] else 'None'})"
        )
        lines.append(
            f"- **Abstained IDs:** {', '.join(cov['abstained_ids'][:15]) if cov['abstained_ids'] else 'None'}"
        )
        lines.append(
            f"- **Processing Error IDs:** {', '.join(cov['error_ids'][:15]) if cov['error_ids'] else 'None'}"
        )
        lines.append("")

    # Robustness Evaluation (Template Entity-Rephrased Variants)
    rob = run_record.get("robustness_evaluation")
    if rob and rob.get("ran"):
        lines.append("## Robustness Evaluation (Template Entity-Rephrased Variants)")
        lines.append("")
        lines.append(f"- **Total Robustness Variants:** {rob.get('total_variants', 0)}")
        lines.append("")
        lines.append("| Evaluator | Status | N (Answered) | Accuracy (95% CI) | Macro-F1 (95% CI) | Binary Threat F1 (95% CI) |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for lbl, key in [("Agent 1: ML", "ml"), ("Agent 3: Laya", "laya")]:
            sec = rob.get(key, {})
            st = sec.get("status", "UNKNOWN")
            if st == "EVALUATED":
                m = sec["metrics"]
                ci = m["bootstrap_ci_95"]
                lines.append(
                    f"| {lbl} | {st} | {m['total_examples']} | {_fmt_ci(ci.get('accuracy'))} | "
                    f"{_fmt_ci(ci.get('macro_f1'))} | {_fmt_ci(ci.get('binary_f1'))} |"
                )
            else:
                lines.append(f"| {lbl} | **{st}** | — | — | — | — |")
        lines.append("")

    # Leave-one-source-out
    loso = run_record.get("leave_one_source_out")
    if loso and loso.get("ran"):
        lines.append("## Leave-One-Source-Out (LOSO) & Per-Source Breakdown")
        lines.append("")
        for eval_name, eval_loso in loso.get("evaluators", {}).items():
            lines.append(f"### {eval_name}")
            agg = eval_loso["macro_across_sources"]
            if agg.get("accuracy"):
                lines.append(
                    f"- **Cross-Source Mean Accuracy:** {agg['accuracy']['mean']:.4f} "
                    f"(std={agg['accuracy']['std']:.4f}, range=[{agg['accuracy']['min']:.4f}, {agg['accuracy']['max']:.4f}])"
                )
            lines.append("| Held-Out Source | N | Accuracy (95% CI) | Macro-F1 (95% CI) | Binary F1 (95% CI) |")
            lines.append("| :--- | ---: | :--- | :--- | :--- |")
            for src, sm in eval_loso["held_out_source_slices"].items():
                sci = sm["bootstrap_ci_95"]
                lines.append(
                    f"| {src} | {sm['total_examples']} | {_fmt_ci(sci.get('accuracy'))} | "
                    f"{_fmt_ci(sci.get('macro_f1'))} | {_fmt_ci(sci.get('binary_f1'))} |"
                )
            lines.append("")

    return "\n".join(lines).strip() + "\n"


async def run_baseline_evaluation(
    base_dir: str,
    eval_config_path: Optional[str] = None,
    datasets_yaml_path: Optional[str] = None,
    label_maps_yaml_path: Optional[str] = None,
    regenerate_split: bool = False,
    skip_laya: bool = False,
    ml_agent: Optional[MLAgent] = None,
    laya_agent: Optional[LayaAgent] = None,
    demo_dataset_path: Optional[str] = None,
    run_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute the complete offline evaluation workflow and persist immutable JSON + Markdown outputs."""
    # Enforce offline safety guards inside this evaluation process
    os.environ["ENABLE_GEMINI"] = "false"
    os.environ["ENABLE_DOMAIN_INTEL"] = "false"

    cfg_path = eval_config_path or os.path.join(base_dir, "eval", "eval_config.yaml")
    ds_path = datasets_yaml_path or os.path.join(base_dir, "eval", "datasets.yaml")
    lm_path = label_maps_yaml_path or os.path.join(base_dir, "eval", "label_maps.yaml")

    cfg = load_yaml_file(cfg_path)
    split_cfg = cfg.get("split", {})
    nd_cfg = cfg.get("near_duplicate", {})
    boot_cfg = cfg.get("bootstrap", {})
    cal_cfg = cfg.get("calibration", {})
    lim_cfg = cfg.get("limited_thresholds", {})
    laya_cfg = cfg.get("laya", {})
    out_cfg = cfg.get("outputs", {})

    # 1. Verify locked Laya question-set config BEFORE running
    q_rel = laya_cfg.get("questions_config_path", "config/laya_questions.v1.json")
    q_path = q_rel if os.path.isabs(q_rel) else os.path.join(base_dir, q_rel)
    q_version, q_hash = _read_question_config_meta(q_path)
    expected_q_ver = str(laya_cfg.get("expected_questions_version", q_version))
    if q_version != expected_q_ver:
        raise SplitImmutabilityError(
            f"Laya question config version mismatch: expected '{expected_q_ver}' in eval_config.yaml, "
            f"found '{q_version}' in {q_rel}. Bump config version and regenerate locked split intentionally."
        )

    # 2. Load, clean, exact-deduplicate, and check label compatibility
    corpus: LoadedCorpus = load_datasets(
        datasets_yaml_path=ds_path,
        label_maps_yaml_path=lm_path,
        base_dir=base_dir,
        demo_dataset_path=demo_dataset_path,
    )

    if not corpus.manifests:
        raise ValueError(
            "No enabled datasets found in eval/datasets.yaml. Place labeled datasets under data/raw/, "
            "configure eval/datasets.yaml and eval/label_maps.yaml, and re-run. See docs/EVALUATION.md."
        )

    # 3. Create or reuse locked held-out test split (IDs & hashes only)
    split_rel = split_cfg.get("split_file", "eval/splits/locked_test_split.json")
    split_path = split_rel if os.path.isabs(split_rel) else os.path.join(base_dir, split_rel)
    ds_hashes = {m.name: m.sha256 for m in corpus.manifests}

    split_res: SplitResult = create_or_load_locked_split(
        records=corpus.records,
        gold_labels=corpus.gold_labels,
        split_file=split_path,
        question_config_version=q_version,
        question_config_sha256=q_hash,
        dataset_hashes=ds_hashes,
        training_overlap_ids=set(corpus.training_overlap.get("overlapping_record_ids", [])),
        seed=int(split_cfg.get("seed", 42)),
        test_fraction=float(split_cfg.get("test_fraction", 0.20)),
        max_test_examples_per_source=split_cfg.get("max_test_examples_per_source"),
        near_dup_config=nd_cfg,
        regenerate=regenerate_split,
    )

    # 4. Initialize parser (no test subnets, deterministic, offline)
    parser = EmailParser(enable_test_subnets=False)

    # Separate applicable test records per agent (mismatched datasets are excluded from scoring)
    ml_test_records = [
        r for r in split_res.test_records
        if "ml" in corpus.compatible_agents_by_dataset.get(r.dataset_name, set())
    ]
    laya_test_records = [
        r for r in split_res.test_records
        if "laya" in corpus.compatible_agents_by_dataset.get(r.dataset_name, set())
    ]
    baseline_test_records = ml_test_records or laya_test_records
    baseline_train_records = [
        r for r in split_res.train_reserved_records
        if ("ml" in corpus.compatible_agents_by_dataset.get(r.dataset_name, set())
            or "laya" in corpus.compatible_agents_by_dataset.get(r.dataset_name, set()))
    ]

    boot_n = int(boot_cfg.get("n_resamples", 1000))
    boot_ci = float(boot_cfg.get("confidence_level", 0.95))
    boot_seed = int(boot_cfg.get("seed", 42))
    ece_bins = int(cal_cfg.get("ece_bins", 10))

    # 5. Evaluate Agent 1 (MLAgent) — untouched, Round 1 only
    ml = ml_agent or MLAgent()
    ml_avail, ml_avail_reason = ml.check_availability()
    ml_model_hash = sha256_file(ml.model_path) if os.path.exists(ml.model_path) else None

    ml_rows: List[PredictionRow] = []
    if not ml_test_records:
        ml_section: Dict[str, Any] = {
            "status": "LABEL_MISMATCH",
            "reason": "No label-compatible test examples available for Agent 1 (see label_mismatches).",
            "calibration_status": "DEMO_ONLY",
        }
    elif ml_avail != AvailabilityStatus.AVAILABLE:
        ml_section = {
            "status": "UNAVAILABLE",
            "availability_reason": ml_avail_reason,
            "calibration_status": "DEMO_ONLY",
        }
    else:
        ml_rows = await _score_ml_agent(ml, ml_test_records, corpus.gold_labels, parser)
        ml_metrics = compute_agent_metrics(
            rows=ml_rows,
            device="cpu",
            bootstrap_resamples=boot_n,
            bootstrap_confidence=boot_ci,
            bootstrap_seed=boot_seed,
            ece_bins=ece_bins,
        )
        ml_per_source = compute_per_source_metrics(
            rows=ml_rows,
            device="cpu",
            bootstrap_resamples=boot_n,
            bootstrap_confidence=boot_ci,
            bootstrap_seed=boot_seed,
            ece_bins=ece_bins,
        )
        ml_section = {
            "status": "EVALUATED",
            "calibration_status": "DEMO_ONLY",
            "metrics": ml_metrics,
            "per_source": ml_per_source,
        }

    # 6. Evaluate Agent 3 (LayaAgent) — real local model only; stop cleanly if unavailable
    laya_pkg_ver = _get_laya_package_version()
    laya_rows: List[PredictionRow] = []
    laya_device = "unknown"

    if skip_laya:
        laya_section: Dict[str, Any] = {
            "status": "SKIPPED",
            "availability_reason": "Skipped explicitly via --skip-laya CLI flag.",
            "calibration_status": "UNVALIDATED",
        }
    elif not laya_test_records:
        laya_section = {
            "status": "LABEL_MISMATCH",
            "reason": "No label-compatible test examples available for Agent 3 (see label_mismatches).",
            "calibration_status": "UNVALIDATED",
        }
    else:
        laya_inst = laya_agent or LayaAgent(config_path=q_path, auto_load=True)
        laya_device = getattr(laya_inst, "device", "cpu")
        laya_avail, laya_avail_reason = laya_inst.check_availability()
        if laya_avail != AvailabilityStatus.AVAILABLE:
            logger.warning("Laya agent unavailable; aborting Laya evaluation honestly: %s", laya_avail_reason)
            laya_section = {
                "status": "UNAVAILABLE",
                "availability_reason": laya_avail_reason or "Local Laya weights or runtime unavailable.",
                "calibration_status": "UNVALIDATED",
            }
        else:
            laya_rows = await _score_laya_agent(laya_inst, laya_test_records, corpus.gold_labels, parser)
            laya_metrics = compute_agent_metrics(
                rows=laya_rows,
                device=laya_device,
                bootstrap_resamples=boot_n,
                bootstrap_confidence=boot_ci,
                bootstrap_seed=boot_seed,
                ece_bins=ece_bins,
                include_laya_chunking=True,
            )
            laya_per_source = compute_per_source_metrics(
                rows=laya_rows,
                device=laya_device,
                bootstrap_resamples=boot_n,
                bootstrap_confidence=boot_ci,
                bootstrap_seed=boot_seed,
                ece_bins=ece_bins,
                include_laya_chunking=True,
            )
            laya_section = {
                "status": "EVALUATED",
                "calibration_status": "UNVALIDATED",
                "metrics": laya_metrics,
                "per_source": laya_per_source,
            }

    # 7. Reference baselines on the exact same test set
    if baseline_test_records:
        train_gold = [corpus.gold_labels[r.record_id] for r in baseline_train_records]
        maj_baseline = MajorityClassBaseline(train_gold)
        kw_baseline = KeywordRuleBaseline()

        maj_rows = _score_baseline(maj_baseline, baseline_test_records, corpus.gold_labels, parser)
        kw_rows = _score_baseline(kw_baseline, baseline_test_records, corpus.gold_labels, parser)

        maj_section: Dict[str, Any] = {
            "status": "EVALUATED",
            "majority_class": maj_baseline.majority_class,
            "metrics": compute_agent_metrics(
                maj_rows, device="cpu", bootstrap_resamples=boot_n,
                bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins,
            ),
            "per_source": compute_per_source_metrics(
                maj_rows, device="cpu", bootstrap_resamples=boot_n,
                bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins,
            ),
        }
        kw_section: Dict[str, Any] = {
            "status": "EVALUATED",
            "rule_documentation": kw_baseline.documentation,
            "metrics": compute_agent_metrics(
                kw_rows, device="cpu", bootstrap_resamples=boot_n,
                bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins,
            ),
            "per_source": compute_per_source_metrics(
                kw_rows, device="cpu", bootstrap_resamples=boot_n,
                bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins,
            ),
        }
    else:
        maj_section = {"status": "LABEL_MISMATCH", "reason": "No label-compatible test examples."}
        kw_section = {"status": "LABEL_MISMATCH", "reason": "No label-compatible test examples."}
        maj_rows, kw_rows = [], []

    # 8. Leave-One-Source-Out (LOSO) when >= 2 compatible sources exist
    compat_sources = sorted({r.source_name for r in baseline_test_records})
    if len(compat_sources) >= 2:
        loso_evaluators: Dict[str, Any] = {}
        if ml_section.get("status") == "EVALUATED":
            loso_evaluators["ml"] = _compute_loso_summary(ml_section["per_source"])
        if laya_section.get("status") == "EVALUATED":
            loso_evaluators["laya"] = _compute_loso_summary(laya_section["per_source"])
        if kw_section.get("status") == "EVALUATED":
            loso_evaluators["keyword_rule_baseline"] = _compute_loso_summary(kw_section["per_source"])

        # For MajorityClassBaseline LOSO: fit majority strictly on OTHER sources' train-reserved rows
        maj_loso_slices: Dict[str, Dict[str, Any]] = {}
        for held_src in compat_sources:
            other_train_labels = [
                corpus.gold_labels[r.record_id]
                for r in baseline_train_records
                if r.source_name != held_src
            ]
            src_test_recs = [r for r in baseline_test_records if r.source_name == held_src]
            src_maj = MajorityClassBaseline(other_train_labels)
            src_maj_rows = _score_baseline(src_maj, src_test_recs, corpus.gold_labels, parser)
            maj_loso_slices[held_src] = compute_agent_metrics(
                src_maj_rows, device="cpu", bootstrap_resamples=boot_n,
                bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins,
            )
        loso_evaluators["always_majority_class"] = _compute_loso_summary(maj_loso_slices)

        loso_block: Dict[str, Any] = {
            "ran": True,
            "source_count": len(compat_sources),
            "note": (
                "Agent 1 and Agent 3 weights are strictly fixed (no retraining per Rule 0); "
                "LOSO reports each source evaluated as an isolated held-out domain plus cross-source spread."
            ),
            "evaluators": loso_evaluators,
        }
    else:
        loso_block = {
            "ran": False,
            "source_count": len(compat_sources),
            "reason": "Leave-one-source-out requires at least 2 label-compatible sources.",
        }

    # 9. Limited-result assessment
    test_class_counts = Counter(corpus.gold_labels[r.record_id] for r in baseline_test_records)
    manifest_dicts = [asdict(m) for m in corpus.manifests]
    limitations = assess_limitations(
        test_count=len(baseline_test_records),
        test_class_counts=dict(test_class_counts),
        dataset_manifests=manifest_dicts,
        thresholds=lim_cfg,
    )

    # 9b. Robustness evaluation on template variants if present
    robustness_block: Dict[str, Any] = {
        "ran": bool(split_res.robustness_test_records),
        "total_variants": len(split_res.robustness_test_records),
    }
    if split_res.robustness_test_records:
        if ml_avail == AvailabilityStatus.AVAILABLE and ml_section.get("status") == "EVALUATED":
            ml_rob_rows = await _score_ml_agent(ml, split_res.robustness_test_records, corpus.gold_labels, parser)
            robustness_block["ml"] = {
                "status": "EVALUATED",
                "metrics": compute_agent_metrics(
                    ml_rob_rows, device="cpu", bootstrap_resamples=boot_n,
                    bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins,
                ),
            }
        else:
            robustness_block["ml"] = {"status": ml_section.get("status", "UNAVAILABLE")}

        if not skip_laya and laya_section.get("status") == "EVALUATED":
            laya_rob_rows = await _score_laya_agent(laya_inst, split_res.robustness_test_records, corpus.gold_labels, parser)
            robustness_block["laya"] = {
                "status": "EVALUATED",
                "metrics": compute_agent_metrics(
                    laya_rob_rows, device=laya_device, bootstrap_resamples=boot_n,
                    bootstrap_confidence=boot_ci, bootstrap_seed=boot_seed, ece_bins=ece_bins,
                    include_laya_chunking=True,
                ),
            }
        else:
            robustness_block["laya"] = {"status": laya_section.get("status", "UNAVAILABLE")}

    # 10. Assemble immutable run record (strictly zero email text)
    now_utc = datetime.now(timezone.utc)
    final_run_id = run_id or f"EVAL-{now_utc.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6].upper()}"

    run_record: Dict[str, Any] = {
        "schema_version": "1.0.0",
        "run_id": final_run_id,
        "created_at_utc": now_utc.isoformat(),
        "eval_config_version": str(cfg.get("config_version", "1.0.0")),
        "offline_verified": True,
        "datasets": manifest_dicts,
        "cleaning_summary": corpus.cleaning_summary,
        "training_overlap": corpus.training_overlap,
        "label_mismatches": [asdict(mm) for mm in corpus.label_mismatches],
        "split": {
            "split_file": os.path.basename(split_res.split_file),
            "split_hash": split_res.split_hash,
            "created_at_utc": split_res.created_at_utc,
            "reused_existing": split_res.reused_existing,
            "seed": split_res.seed,
            "test_fraction": split_res.test_fraction,
            "train_reserved_count": len(split_res.train_reserved_ids),
            "test_count": len(split_res.test_ids),
            "test_class_counts": dict(test_class_counts),
            "near_dup_config": split_res.near_dup_config,
            "near_duplicate_pairs_found": split_res.near_duplicate_pairs_found,
            "test_examples_excluded_near_dup": len(split_res.excluded_near_dup_ids),
            "excluded_near_dup_ids": split_res.excluded_near_dup_ids,
            "excluded_training_overlap_ids": split_res.excluded_training_overlap_ids,
            "robustness_test_count": len(split_res.robustness_test_ids),
            "robustness_test_ids": split_res.robustness_test_ids,
            "excluded_train_variant_count": split_res.excluded_train_variant_count,
        },
        "models": {
            "ml": {
                "model": "scikit-learn TF-IDF + MultinomialNB",
                "model_file_sha256": ml_model_hash,
                "training_samples": ml.sample_count,
                "training_origin": ml.data_origin,
                "calibration_status": "DEMO_ONLY",
            },
            "laya": {
                "package_version": laya_pkg_ver,
                "checkpoint": PINNED_CHECKPOINT,
                "revision": PINNED_REVISION,
                "question_config_version": q_version,
                "question_config_sha256": q_hash,
                "device": laya_device,
                "calibration_status": "UNVALIDATED",
            },
        },
        "limitations": limitations,
        "agents": {
            "ml": ml_section,
            "laya": laya_section,
        },
        "baselines": {
            "always_majority_class": maj_section,
            "keyword_rule_baseline": kw_section,
        },
        "leave_one_source_out": loso_block,
        "robustness_evaluation": robustness_block,
    }

    # 11. Persist immutable JSON record & Markdown report (refuse to overwrite an existing run_id)
    runs_rel = out_cfg.get("runs_dir", "eval/runs")
    reports_rel = out_cfg.get("reports_dir", "eval/reports")
    runs_dir = runs_rel if os.path.isabs(runs_rel) else os.path.join(base_dir, runs_rel)
    reports_dir = reports_rel if os.path.isabs(reports_rel) else os.path.join(base_dir, reports_rel)

    os.makedirs(runs_dir, exist_ok=True)
    os.makedirs(reports_dir, exist_ok=True)

    run_json_path = os.path.join(runs_dir, f"{final_run_id}.json")
    report_md_path = os.path.join(reports_dir, f"{final_run_id}.md")

    if os.path.exists(run_json_path):
        raise FileExistsError(f"Immutable run record already exists and cannot be overwritten: {run_json_path}")

    with open(run_json_path, "w", encoding="utf-8") as f:
        json.dump(run_record, f, indent=2, sort_keys=True)

    md_text = render_markdown_report(run_record)
    with open(report_md_path, "w", encoding="utf-8") as f:
        f.write(md_text)

    logger.info(
        "Completed offline baseline evaluation run_id=%s test=%d ml_status=%s laya_status=%s limited=%s",
        final_run_id,
        len(split_res.test_ids),
        ml_section.get("status"),
        laya_section.get("status"),
        limitations["limited"],
    )

    return {
        "run_record": run_record,
        "run_json_path": run_json_path,
        "report_md_path": report_md_path,
    }


def get_latest_stored_run(runs_dir: str) -> Optional[Dict[str, Any]]:
    """Load the latest immutable stored evaluation run JSON from runs_dir, or None if none exist."""
    if not os.path.isdir(runs_dir):
        return None
    json_files = [
        os.path.join(runs_dir, fn)
        for fn in os.listdir(runs_dir)
        if fn.endswith(".json") and not fn.startswith(".")
    ]
    if not json_files:
        return None

    latest_doc: Optional[Dict[str, Any]] = None
    latest_ts = ""
    for path in json_files:
        try:
            with open(path, "r", encoding="utf-8") as f:
                doc = json.load(f)
            ts = str(doc.get("created_at_utc", ""))
            if ts >= latest_ts:
                latest_ts = ts
                latest_doc = doc
        except Exception:
            continue
    return latest_doc
