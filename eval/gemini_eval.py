"""Opt-In Online Evaluation Runner for Agent 2 (Gemini Cloud Adapter).

Strictly opt-in: refuses to execute unless ENABLE_GEMINI=true and GEMINI_API_KEY
is configured. Enforces:
- Label isolation (EvalRecord carries no gold label).
- Mandatory PII redaction (redact=True: [REDACTED_EMAIL], [REDACTED_IP]) + 6,000-char body cap.
- Zero email text and zero API keys in logs, cache, JSON runs, or Markdown reports.
- Resumable per-ID JSONL progress cache under gitignored eval/cache/.
- Polite RPM pacing and fail-fast on non-retryable HTTP 4xx auth/model errors.
- Immutable JSON run record (eval/runs/EVAL-GEMINI-*.json) and Markdown report
  (eval/reports/EVAL-GEMINI-*.md) using the exact same eval/metrics.py formulas as Agents 1 & 3.
"""
import asyncio
from collections import Counter, defaultdict
from dataclasses import asdict
from datetime import datetime, timezone
import json
import os
import random
import time
from typing import Any, Dict, List, Optional, Tuple
import uuid

from dotenv import load_dotenv

from agents.gemini_adapter import GeminiAdapter
from core.models import AvailabilityStatus, Verdict
from core.parser import EmailParser
from eval.loader import EvalRecord, build_agent_input, load_datasets, load_yaml_file
from eval.metrics import (
    BINARY_THREAT_RULE,
    PredictionRow,
    assess_limitations,
    compute_agent_metrics,
    compute_per_source_metrics,
)
from eval.runner import _fmt_ci


def select_stratified_locked_subset(
    test_records: List[EvalRecord],
    gold_labels: Dict[str, str],
    max_examples: int,
    seed: int = 42,
) -> List[EvalRecord]:
    """Deterministically select a source- and class-stratified subset of locked test records."""
    if max_examples <= 0 or max_examples >= len(test_records):
        return list(test_records)

    rng = random.Random(seed)
    by_src: Dict[str, List[EvalRecord]] = defaultdict(list)
    for r in test_records:
        by_src[r.source_name].append(r)

    sources = sorted(by_src.keys())
    per_src_base, rem = divmod(max_examples, len(sources))
    selected: List[EvalRecord] = []

    for idx, src in enumerate(sources):
        quota = per_src_base + (1 if idx < rem else 0)
        pool = by_src[src]
        # Stratify by gold class within source
        by_cls: Dict[str, List[EvalRecord]] = defaultdict(list)
        for r in pool:
            by_cls[gold_labels[r.record_id]].append(r)
        for c in by_cls:
            rng.shuffle(by_cls[c])

        total_src = len(pool)
        picked_src: List[EvalRecord] = []
        cls_keys = sorted(by_cls.keys())
        # Proportional allocation inside each source
        allocs: Dict[str, int] = {}
        for c in cls_keys:
            allocs[c] = max(1, round(quota * len(by_cls[c]) / total_src)) if quota >= len(cls_keys) else 0
        # Adjust sum to exact quota
        while sum(allocs.values()) > quota:
            largest = max(cls_keys, key=lambda c: allocs[c])
            allocs[largest] -= 1
        while sum(allocs.values()) < quota:
            best = max(cls_keys, key=lambda c: len(by_cls[c]) - allocs[c])
            allocs[best] += 1

        for c in cls_keys:
            take = min(allocs[c], len(by_cls[c]))
            picked_src.extend(by_cls[c][:take])
        selected.extend(picked_src)

    rng.shuffle(selected)
    return selected[:max_examples]


def render_gemini_eval_markdown(run_record: Dict[str, Any]) -> str:
    lines: List[str] = []
    rid = run_record["run_id"]
    m = run_record["agent"]["metrics"]
    ci = m["bootstrap_ci_95"]
    lines.append(f"# Agent 2 (Gemini) Evaluation Report: `{rid}`")
    lines.append("")
    lines.append(f"- **Run UTC Time:** {run_record['created_at_utc']}")
    lines.append(f"- **Gemini Model:** `{run_record['agent']['model_name']}` (opt-in cloud API, `redact=True`, 6,000-char body cap)")
    lines.append(f"- **Locked Test Split Hash:** `{run_record['split']['split_hash']}`")
    lines.append(f"- **Evaluated Sample Size:** `N = {run_record['split']['evaluated_count']}` ({run_record['split']['scope_note']})")
    lines.append(f"- **Calibration Status:** `{run_record['agent']['calibration_status']}`")
    lines.append("")
    lines.append("## Limitations & Caveat")
    lines.append("")
    lines.append("> **WARNING: Results are marked LIMITED.** Evaluation uses historical 2000–2008 corpora and (when subsetted) a stratified subset of the locked test split. Agent 2 remains `UNVALIDATED` and is not claimed to be production-grade.")
    for r in run_record["limitations"]["reasons"]:
        lines.append(f"- {r}")
    lines.append("")
    lines.append("## Summary Metrics (95% Bootstrap CIs)")
    lines.append("")
    lines.append(f"*{BINARY_THREAT_RULE}*")
    lines.append("")
    lines.append("| Metric | Value (95% CI) |")
    lines.append("| :--- | :--- |")
    lines.append(f"| Accuracy | {_fmt_ci(ci.get('accuracy'))} |")
    lines.append(f"| Macro-F1 | {_fmt_ci(ci.get('macro_f1'))} |")
    lines.append(f"| Binary Threat F1 | {_fmt_ci(ci.get('binary_f1'))} |")
    lines.append(f"| Phishing FN → Legit | {_fmt_ci(ci.get('phishing_fn_rate_missed_as_legitimate'))} |")
    lines.append(f"| Legitimate FP Rate | {_fmt_ci(ci.get('legitimate_fp_rate'))} |")
    lines.append(f"| Binary Brier (Uncalibrated) | {_fmt_ci(ci.get('brier_score'))} |")
    lines.append(f"| Binary ECE (10-bin, Uncalibrated) | {_fmt_ci(ci.get('ece'))} |")
    lines.append(f"| Answered Coverage | {m['coverage']['answered']}/{m['total_examples']} ({m['coverage']['coverage_rate']*100:.1f}%, Abstain={m['coverage']['abstained']}, Error={m['coverage']['errors']}) |")
    lines.append(f"| API Latency | median `{m['latency']['median_ms']} ms`, p95 `{m['latency']['p95_ms']} ms` |")
    lines.append("")
    lines.append("## Per-Class Metrics")
    lines.append("")
    lines.append("| Class | Precision | Recall | F1 | Support |")
    lines.append("| :--- | ---: | ---: | ---: | ---: |")
    for cls, vals in sorted(m["per_class"].items()):
        lines.append(f"| {cls} | {vals['precision']:.4f} | {vals['recall']:.4f} | {vals['f1']:.4f} | {vals['support']} |")
    lines.append("")
    lines.append("## Confusion Matrix")
    lines.append("")
    cols = m["confusion_matrix"]["columns"]
    lines.append("| Gold \\ Predicted | " + " | ".join(cols) + " |")
    lines.append("| :--- | " + " | ".join(["---:"] * len(cols)) + " |")
    for g_cls, rdict in m["confusion_matrix"]["rows"].items():
        lines.append(f"| {g_cls} | " + " | ".join(str(rdict.get(c, 0)) for c in cols) + " |")
    lines.append("")
    lines.append("## Per-Source Breakdown")
    lines.append("")
    lines.append("| Source | N | Accuracy (95% CI) | Macro-F1 (95% CI) | Binary F1 (95% CI) |")
    lines.append("| :--- | ---: | :--- | :--- | :--- |")
    for src, sm in sorted(run_record["agent"]["per_source"].items()):
        sci = sm["bootstrap_ci_95"]
        lines.append(
            f"| {src} | {sm['total_examples']} | {_fmt_ci(sci.get('accuracy'))} | "
            f"{_fmt_ci(sci.get('macro_f1'))} | {_fmt_ci(sci.get('binary_f1'))} |"
        )
    lines.append("")
    return "\n".join(lines).strip() + "\n"


async def run_gemini_evaluation(
    base_dir: str,
    max_examples: int = 100,
    rpm: float = 15.0,
    body_char_cap: int = 6000,
    seed: int = 42,
    resume: bool = True,
) -> Dict[str, Any]:
    load_dotenv(os.path.join(base_dir, ".env"))
    os.environ["ENABLE_DOMAIN_INTEL"] = "false"

    gemini = GeminiAdapter(timeout_seconds=25.0, max_retries=3)
    avail, reason = gemini.check_availability()
    if avail != AvailabilityStatus.AVAILABLE:
        raise RuntimeError(f"Agent 2 (Gemini) is not available: {reason}")

    ecfg = load_yaml_file(os.path.join(base_dir, "eval", "eval_config.yaml"))
    ds_path = os.path.join(base_dir, "eval", "datasets.yaml")
    lm_path = os.path.join(base_dir, "eval", "label_maps.yaml")
    locked_split_path = os.path.join(base_dir, "eval", "splits", "locked_test_split.json")
    with open(locked_split_path, "r", encoding="utf-8") as f:
        locked_split_doc = json.load(f)

    corpus = load_datasets(ds_path, lm_path, base_dir=base_dir)
    records_by_id = {r.record_id: r for r in corpus.records}
    all_test_records = [
        records_by_id[e["record_id"]]
        for e in locked_split_doc["test_records"]
        if e["record_id"] in records_by_id
    ]
    eval_records = select_stratified_locked_subset(all_test_records, corpus.gold_labels, max_examples=max_examples, seed=seed)
    scope_tag = f"n{len(eval_records)}" if len(eval_records) < len(all_test_records) else "full918"
    scope_note = (
        f"stratified subset ({len(eval_records)}/{len(all_test_records)}, seed={seed}, 20 per source) of locked test split"
        if len(eval_records) < len(all_test_records)
        else f"full locked test split ({len(all_test_records)}/{len(all_test_records)})"
    )

    cache_dir = os.path.join(base_dir, "eval", "cache")
    os.makedirs(cache_dir, exist_ok=True)
    cache_file = os.path.join(cache_dir, f"gemini_eval_{gemini.model_name}_{scope_tag}.jsonl")

    cached_rows: Dict[str, Dict[str, Any]] = {}
    if resume and os.path.isfile(cache_file):
        with open(cache_file, "r", encoding="utf-8") as cf:
            for line in cf:
                if line.strip():
                    obj = json.loads(line)
                    cached_rows[obj["record_id"]] = obj

    print(
        f"[eval-gemini] Model={gemini.model_name}, scope={scope_note}, cached={len(cached_rows)}/{len(eval_records)}, rpm={rpm}",
        flush=True,
    )

    parser = EmailParser(enable_test_subnets=False)
    min_interval = (60.0 / rpm) if rpm > 0 else 0.0
    consecutive_errors = 0
    rows: List[PredictionRow] = []

    for idx, rec in enumerate(eval_records, start=1):
        if rec.record_id in cached_rows:
            c = cached_rows[rec.record_id]
            rows.append(PredictionRow(
                record_id=rec.record_id,
                normalized_text_sha256=rec.normalized_text_sha256,
                source_name=rec.source_name,
                dataset_name=rec.dataset_name,
                gold_label=corpus.gold_labels[rec.record_id],
                predicted_label=c["predicted_label"],
                confidence=c["confidence"],
                latency_ms=c["latency_ms"],
                error_type=c.get("error_type"),
            ))
            continue

        parsed_meta, evidence = build_agent_input(rec, parser=parser)
        if isinstance(parsed_meta.get("body_plain"), str) and len(parsed_meta["body_plain"]) > body_char_cap:
            parsed_meta = {**parsed_meta, "body_plain": parsed_meta["body_plain"][:body_char_cap]}

        t0 = time.perf_counter()
        report = await gemini.analyze_round1(parsed_meta, evidence, redact=True)
        dt_ms = (time.perf_counter() - t0) * 1000.0

        is_err = report.availability != AvailabilityStatus.AVAILABLE
        is_abstain = (report.verdict == Verdict.ABSTAIN) and not is_err
        pred_lbl = "ERROR" if is_err else report.verdict.value

        if is_err:
            consecutive_errors += 1
            reason_str = report.availability_reason or "Unknown Gemini error"
            print(f"[eval-gemini] Error on item {idx}/{len(eval_records)} ({rec.record_id}): {reason_str[:160]}", flush=True)
            if idx == 1 and ("HTTP 404" in reason_str or "HTTP 400" in reason_str or "HTTP 403" in reason_str or "HTTP 401" in reason_str):
                raise RuntimeError(f"Non-retryable Gemini API error on first email: {reason_str}")
            if consecutive_errors >= 5:
                raise RuntimeError(f"Aborted after 5 consecutive Gemini API failures. Last error: {reason_str}")
        else:
            consecutive_errors = 0
            # Persist successful prediction to resumable cache (IDs/hashes/verdict only; ZERO email text)
            cache_entry = {
                "record_id": rec.record_id,
                "normalized_text_sha256": rec.normalized_text_sha256,
                "predicted_label": pred_lbl,
                "confidence": float(report.confidence),
                "latency_ms": round(dt_ms, 2),
                "abstained": is_abstain,
                "error": is_err,
            }
            with open(cache_file, "a", encoding="utf-8") as cf:
                cf.write(json.dumps(cache_entry) + "\n")

        rows.append(PredictionRow(
            record_id=rec.record_id,
            normalized_text_sha256=rec.normalized_text_sha256,
            source_name=rec.source_name,
            dataset_name=rec.dataset_name,
            gold_label=corpus.gold_labels[rec.record_id],
            predicted_label=pred_lbl,
            confidence=None if is_err else float(report.confidence),
            latency_ms=dt_ms,
            error_type=(report.availability_reason[:120] if is_err and report.availability_reason else None),
        ))

        if idx % 10 == 0 or idx == len(eval_records):
            print(f"[eval-gemini] Progress: {idx}/{len(eval_records)} (last={pred_lbl}, {dt_ms:.0f} ms)", flush=True)

        if min_interval > 0 and idx < len(eval_records):
            sleep_s = max(0.0, min_interval - (dt_ms / 1000.0))
            if sleep_s > 0:
                await asyncio.sleep(sleep_s)

    boot_cfg = ecfg.get("bootstrap", {})
    cal_cfg = ecfg.get("calibration", {})
    lim_cfg = ecfg.get("limited_thresholds", {})
    boot_n = int(boot_cfg.get("n_resamples", 1000))
    boot_ci = float(boot_cfg.get("confidence_level", 0.95))
    boot_seed = int(boot_cfg.get("seed", 42))
    ece_bins = int(cal_cfg.get("ece_bins", 10))

    metrics = compute_agent_metrics(
        rows,
        device=f"cloud:{gemini.model_name}",
        bootstrap_resamples=boot_n,
        bootstrap_confidence=boot_ci,
        bootstrap_seed=boot_seed,
        ece_bins=ece_bins,
    )
    per_source = compute_per_source_metrics(
        rows,
        device=f"cloud:{gemini.model_name}",
        bootstrap_resamples=boot_n,
        bootstrap_confidence=boot_ci,
        bootstrap_seed=boot_seed,
        ece_bins=ece_bins,
    )

    test_class_counts = Counter(corpus.gold_labels[r.record_id] for r in eval_records)
    manifest_dicts = [asdict(m) for m in corpus.manifests]
    limitations = assess_limitations(
        test_count=len(eval_records),
        test_class_counts=dict(test_class_counts),
        dataset_manifests=manifest_dicts,
        thresholds=lim_cfg,
    )
    if len(eval_records) < len(all_test_records):
        limitations["limited"] = True
        limitations["reasons"].append(
            f"Stratified subset evaluation ({len(eval_records)}/{len(all_test_records)} locked test emails) to respect cloud API rate limits."
        )

    now_utc = datetime.now(timezone.utc)
    run_id = f"EVAL-GEMINI-{now_utc.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6].upper()}"
    run_record: Dict[str, Any] = {
        "schema_version": "1.0.0",
        "run_type": "gemini_cloud_evaluation",
        "run_id": run_id,
        "created_at_utc": now_utc.isoformat(),
        "offline_verified": False,
        "third_party_api_used": True,
        "redaction_applied": True,
        "body_char_cap": body_char_cap,
        "split": {
            "split_file": os.path.basename(locked_split_path),
            "split_hash": locked_split_doc["split_hash"],
            "full_locked_test_count": len(all_test_records),
            "evaluated_count": len(eval_records),
            "scope_note": scope_note,
            "seed": seed,
            "class_counts": dict(test_class_counts),
        },
        "agent": {
            "agent_id": "gemini",
            "model_name": gemini.model_name,
            "status": "EVALUATED",
            "calibration_status": "UNVALIDATED",
            "metrics": metrics,
            "per_source": per_source,
        },
        "limitations": limitations,
    }

    runs_dir = os.path.join(base_dir, "eval", "runs")
    reports_dir = os.path.join(base_dir, "eval", "reports")
    os.makedirs(runs_dir, exist_ok=True)
    os.makedirs(reports_dir, exist_ok=True)

    json_path = os.path.join(runs_dir, f"{run_id}.json")
    md_path = os.path.join(reports_dir, f"{run_id}.md")
    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump(run_record, jf, indent=2, sort_keys=True)
    with open(md_path, "w", encoding="utf-8") as mf:
        mf.write(render_gemini_eval_markdown(run_record))

    return {
        "run_id": run_id,
        "run_json_path": json_path,
        "report_md_path": md_path,
        "run_record": run_record,
    }
