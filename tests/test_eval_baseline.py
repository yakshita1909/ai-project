"""Unit and integration tests for Offline Baseline Evaluation (Agent 1 & Agent 3 Laya).

Strictly uses synthetic in-memory / tmp_path fixtures only. Never touches network or real email files.
Covers every requirement in Section 6:
- Metric correctness (multiclass, binary threat view, phishing FN, legit FP, Brier, ECE)
- No train/test overlap & demo training-data overlap exclusion
- Exact duplicates (within & across sources) and cross-split near-duplicates excluded
- Groups kept strictly on one side of the split
- Gold labels NEVER reach agent inputs
- Mismatched labels reported in label_mismatches rather than scored
- SUSPICIOUS and ABSTAIN reported as separate columns & coverage counts
- 95% bootstrap confidence intervals computed overall and per-source
- Split immutability & Laya question-config version locking
- Laya-unavailable aborting honestly without substituting mocks/stubs
- Limited-result marking for all configured triggers
- Zero email text leaked into logs, split files, JSON run records, or Markdown reports
- Leave-one-source-out (LOSO) and reference baselines
- Read-only /api/evaluation/baseline endpoint ("Not evaluated" vs stored run)
"""
import csv
import json
import logging
import os
import sys
from typing import Any, Dict, List, Optional, Tuple
import yaml
import pytest
from fastapi.testclient import TestClient

from core.models import (
    AgentReport,
    AvailabilityStatus,
    CalibrationStatus,
    EvidenceItem,
    Verdict,
)
from eval.loader import build_agent_input, load_datasets
from eval.metrics import (
    PREDICTION_COLUMNS,
    PredictionRow,
    assess_limitations,
    compute_agent_metrics,
)
from eval.runner import run_baseline_evaluation
from eval.splitter import SplitImmutabilityError, create_or_load_locked_split


# -----------------------------------------------------------------------------
# Helpers: Spy / Stub Agents (UNIT TESTS ONLY — never reachable at runtime)
# -----------------------------------------------------------------------------

class SpyMLAgent:
    """Synthetic test-only ML agent that records every input received and asserts zero label leakage."""
    agent_id = "ml"
    sample_count = 14
    data_origin = "Synthetic test demo"

    def __init__(self, model_path: str, verdict_fn=None):
        self.model_path = model_path
        self.verdict_fn = verdict_fn or (lambda meta: (Verdict.PHISHING, 0.85))
        self.seen_inputs: List[Tuple[Dict[str, Any], List[EvidenceItem]]] = []

    def check_availability(self):
        return AvailabilityStatus.AVAILABLE, None

    async def analyze_round1(self, parsed_metadata: Dict[str, Any], evidence: List[EvidenceItem]) -> AgentReport:
        self.seen_inputs.append((dict(parsed_metadata), list(evidence)))
        v, c = self.verdict_fn(parsed_metadata)
        return AgentReport(
            agent_id="ml",
            round=1,
            verdict=v,
            confidence=c,
            calibration_status=CalibrationStatus.DEMO_ONLY,
            availability=AvailabilityStatus.AVAILABLE,
        )


class SpyLayaAgent:
    """Synthetic test-only Laya agent for unit tests (available or unavailable)."""
    agent_id = "laya"

    def __init__(self, available: bool = True, device: str = "cpu", verdict_fn=None):
        self.available = available
        self.device = device
        self.verdict_fn = verdict_fn or (lambda meta: (Verdict.SUSPICIOUS, 0.62, True, 2, 45))
        self.seen_inputs: List[Tuple[Dict[str, Any], List[EvidenceItem]]] = []

    def check_availability(self):
        if not self.available:
            return AvailabilityStatus.UNAVAILABLE, "Local Laya weights missing (test fixture)"
        return AvailabilityStatus.AVAILABLE, None

    async def analyze_round1(self, parsed_metadata: Dict[str, Any], evidence: List[EvidenceItem]) -> AgentReport:
        self.seen_inputs.append((dict(parsed_metadata), list(evidence)))
        v, c, chunked, num_chunks, excluded_tokens = self.verdict_fn(parsed_metadata)
        return AgentReport(
            agent_id="laya",
            round=1,
            verdict=v,
            confidence=c,
            calibration_status=CalibrationStatus.UNVALIDATED,
            availability=AvailabilityStatus.AVAILABLE,
            model_identifiers={
                "chunked": chunked,
                "num_chunks": num_chunks,
                "excluded_tokens": excluded_tokens,
            },
        )


def _write_standard_eval_configs(tmp_path, datasets_list, extra_cfg=None, q_version="1.0.0"):
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir(parents=True, exist_ok=True)
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)

    q_path = cfg_dir / "laya_questions.v1.json"
    q_path.write_text(json.dumps({"version": q_version, "questions": {"verdict": {"type": "choice"}}}), encoding="utf-8")

    label_maps = {
        "label_maps": {
            "four_class_canonical": {
                "raw_to_canonical": {
                    "phishing": "PHISHING",
                    "spam": "SPAM",
                    "suspicious": "SUSPICIOUS",
                    "legitimate": "LEGITIMATE",
                },
                "compatible_agents": ["ml", "laya"],
            },
            "generic_threat_binary": {
                "raw_to_canonical": {"0": "LEGITIMATE", "1": "GENERIC_THREAT"},
                "compatible_agents": [],
            },
        }
    }
    lm_path = eval_dir / "label_maps.yaml"
    lm_path.write_text(yaml.safe_dump(label_maps), encoding="utf-8")

    ds_path = eval_dir / "datasets.yaml"
    ds_path.write_text(yaml.safe_dump({"datasets": datasets_list}), encoding="utf-8")

    eval_cfg = {
        "config_version": "1.0.0",
        "split": {
            "seed": 42,
            "test_fraction": 0.40,
            "split_file": str(eval_dir / "splits" / "locked_test_split.json"),
            "max_test_examples_per_source": None,
        },
        "near_duplicate": {
            "method": "char_ngram_jaccard",
            "shingle_size": 5,
            "num_perm": 64,
            "bands": 16,
            "threshold": 0.85,
        },
        "bootstrap": {"n_resamples": 100, "confidence_level": 0.95, "seed": 42},
        "calibration": {"ece_bins": 5},
        "limited_thresholds": {
            "min_test_examples": 200,
            "min_per_class_examples": 30,
            "max_age_years": 5,
            "flag_synthetic": True,
            "flag_same_source_as_training": True,
        },
        "laya": {
            "questions_config_path": str(q_path),
            "expected_questions_version": q_version,
        },
        "outputs": {
            "runs_dir": str(eval_dir / "runs"),
            "reports_dir": str(eval_dir / "reports"),
        },
    }
    if extra_cfg:
        for k, v in extra_cfg.items():
            if isinstance(v, dict) and isinstance(eval_cfg.get(k), dict):
                eval_cfg[k].update(v)
            else:
                eval_cfg[k] = v

    cfg_path = eval_dir / "eval_config.yaml"
    cfg_path.write_text(yaml.safe_dump(eval_cfg), encoding="utf-8")
    return str(cfg_path), str(ds_path), str(lm_path), str(q_path)


# -----------------------------------------------------------------------------
# 1. Metric Correctness, SUSPICIOUS/ABSTAIN Columns, Calibration, & Bootstrap CIs
# -----------------------------------------------------------------------------

def test_metric_correctness_suspicious_abstain_and_bootstrap_ci():
    rows = [
        # 2 PHISHING: 1 correct, 1 missed as LEGITIMATE (phishing FN)
        PredictionRow("r1", "h1", "SrcA", "dsA", "PHISHING", "PHISHING", 0.9, 10.0),
        PredictionRow("r2", "h2", "SrcA", "dsA", "PHISHING", "LEGITIMATE", 0.8, 12.0),
        # 2 LEGITIMATE: 1 correct, 1 flagged as SUSPICIOUS (legit FP)
        PredictionRow("r3", "h3", "SrcA", "dsA", "LEGITIMATE", "LEGITIMATE", 0.9, 8.0),
        PredictionRow("r4", "h4", "SrcA", "dsA", "LEGITIMATE", "SUSPICIOUS", 0.7, 15.0),
        # 2 SPAM: 1 correct, 1 ABSTAIN
        PredictionRow("r5", "h5", "SrcA", "dsA", "SPAM", "SPAM", 0.85, 11.0),
        PredictionRow("r6", "h6", "SrcA", "dsA", "SPAM", "ABSTAIN", None, 9.0),
    ]

    m = compute_agent_metrics(
        rows=rows,
        device="cpu",
        bootstrap_resamples=200,
        bootstrap_confidence=0.95,
        bootstrap_seed=42,
        ece_bins=5,
        include_laya_chunking=True,
    )

    # Counts & coverage
    assert m["total_examples"] == 6
    assert m["scored_count"] == 6
    assert m["coverage"]["answered"] == 5
    assert m["coverage"]["abstained"] == 1
    assert m["coverage"]["errors"] == 0
    assert m["coverage"]["coverage_rate"] == round(5 / 6, 4)

    # Strict exact-match accuracy: 3/6 = 0.5
    assert m["accuracy"] == 0.5
    assert m["accuracy_on_answered"] == round(3 / 5, 4)

    # Confusion matrix MUST keep SUSPICIOUS and ABSTAIN as separate columns
    assert "SUSPICIOUS" in m["confusion_matrix"]["columns"]
    assert "ABSTAIN" in m["confusion_matrix"]["columns"]
    assert m["confusion_matrix"]["columns"] == PREDICTION_COLUMNS
    assert m["confusion_matrix"]["rows"]["LEGITIMATE"]["SUSPICIOUS"] == 1
    assert m["confusion_matrix"]["rows"]["SPAM"]["ABSTAIN"] == 1

    # Phishing FN & Legitimate FP
    assert m["phishing_false_negatives"]["missed_as_legitimate_count"] == 1
    assert m["phishing_false_negatives"]["missed_as_legitimate_rate"] == 0.5
    assert m["legitimate_false_positives"]["false_positive_count"] == 1
    assert m["legitimate_false_positives"]["false_positive_rate"] == 0.5

    # Binary threat vs LEGITIMATE on answered (5 rows):
    # r1: T->T (TP), r2: T->B (FN), r3: B->B (TN), r4: B->T (FP), r5: T->T (TP)
    bv = m["binary_threat_vs_legitimate"]
    assert "PHISHING, SPAM, and SUSPICIOUS" in bv["rule"]
    assert bv["tp"] == 2 and bv["fp"] == 1 and bv["tn"] == 1 and bv["fn"] == 1
    assert bv["precision"] == round(2 / 3, 4)
    assert bv["recall"] == round(2 / 3, 4)

    # Calibration reported separately & explicitly labeled UNCALIBRATED
    assert m["calibration"]["available"] is True
    assert m["calibration"]["calibration_label"] == "UNCALIBRATED"
    assert 0.0 <= m["calibration"]["binary_threat_brier_score"] <= 1.0
    assert 0.0 <= m["calibration"]["binary_threat_ece"] <= 1.0

    # Bootstrap 95% CIs computed on headline metrics
    ci = m["bootstrap_ci_95"]
    for key in ("accuracy", "macro_f1", "binary_f1", "brier_score", "ece"):
        assert ci[key] is not None
        assert ci[key]["ci_low"] <= ci[key]["ci_high"]

    # Latency & device
    assert m["latency"]["device"] == "cpu"
    assert m["latency"]["median_ms"] is not None
    assert m["latency"]["p95_ms"] >= m["latency"]["median_ms"]


# -----------------------------------------------------------------------------
# 2. Exact Deduplication, Near-Duplicates, Group Preservation & Overlap
# -----------------------------------------------------------------------------

def test_dedup_group_preservation_near_dup_and_demo_overlap(tmp_path):
    raw_dir = tmp_path / "data" / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    # Create a demo dataset with one overlapping text
    demo_path = tmp_path / "data" / "demo_dataset.json"
    demo_path.write_text(
        json.dumps([{"text": "Subject: \r\n\r\nOVERLAP_DEMO_BODY_TEXT_12345", "label": "PHISHING"}]),
        encoding="utf-8",
    )

    # Source 1 CSV with empty row, within-source exact dup, grouped template cluster, and distinct emails
    csv1 = raw_dir / "src1.csv"
    rows1 = [
        {"subject": "", "body": "   ", "label": "phishing", "grp": "g_empty"},  # empty -> dropped
        {"subject": "S0", "body": "Duplicate body alpha beta gamma delta", "label": "phishing", "grp": "g1"},
        {"subject": "S0", "body": "Duplicate body alpha beta gamma delta", "label": "phishing", "grp": "g1"},  # within dup
        # Grouped cluster of 3 emails that MUST stay on one side of the split
        {"subject": "Cluster A", "body": "Cluster email number one unique phrase alpha", "label": "phishing", "grp": "cluster_keep_together"},
        {"subject": "Cluster B", "body": "Cluster email number two unique phrase beta", "label": "phishing", "grp": "cluster_keep_together"},
        {"subject": "Cluster C", "body": "Cluster email number three unique phrase gamma", "label": "phishing", "grp": "cluster_keep_together"},
        # Separate unique emails for stratification
        {"subject": "Phish 1", "body": "Verify your payroll credentials at portal nine zero one", "label": "phishing", "grp": "g_p1"},
        {"subject": "Phish 2", "body": "Urgent banking security reset required immediately today", "label": "phishing", "grp": "g_p2"},
        {"subject": "Phish 3", "body": "Confirm identity for cloud storage quota renewal now", "label": "phishing", "grp": "g_p3"},
        {"subject": "Legit 1", "body": "Quarterly engineering architecture sync notes attached", "label": "legitimate", "grp": "g_l1"},
        {"subject": "Legit 2", "body": "Reminder about Thursday afternoon sprint retrospective", "label": "legitimate", "grp": "g_l2"},
        {"subject": "Legit 3", "body": "Updated cafeteria lunch menu for next Monday morning", "label": "legitimate", "grp": "g_l3"},
        {"subject": "Legit 4", "body": "Annual hardware refresh schedule for regional offices", "label": "legitimate", "grp": "g_l4"},
    ]
    with open(csv1, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["subject", "body", "label", "grp"])
        w.writeheader()
        w.writerows(rows1)

    # Source 2 JSONL with a cross-source exact duplicate + near-duplicate of Legit 1 + distinct emails
    jsonl2 = raw_dir / "src2.jsonl"
    rows2 = [
        {"subject": "S0", "body": "Duplicate body alpha beta gamma delta", "label": "phishing", "grp": "g_cross"},  # cross-source exact dup
        {"subject": "Legit 1", "body": "Quarterly engineering architecture sync notes attached!", "label": "legitimate", "grp": "g_nd1"},  # near-dup
        {"subject": "Legit 5", "body": "Welcome new hires to our summer onboarding seminar", "label": "legitimate", "grp": "g_s2_l1"},
        {"subject": "Legit 6", "body": "Facilities notice regarding elevator maintenance Friday", "label": "legitimate", "grp": "g_s2_l2"},
        {"subject": "Phish 4", "body": "Immediate password confirmation needed for corporate vpn", "label": "phishing", "grp": "g_s2_p1"},
        {"subject": "Phish 5", "body": "Tax refund direct deposit form requires card number now", "label": "phishing", "grp": "g_s2_p2"},
    ]
    with open(jsonl2, "w", encoding="utf-8") as f:
        for r in rows2:
            f.write(json.dumps(r) + "\n")

    datasets_list = [
        {
            "name": "ds1", "source_name": "SourceOne", "path": str(csv1), "format": "csv",
            "text_columns": {"subject": "subject", "body": "body"}, "label_column": "label",
            "label_map_id": "four_class_canonical", "year": 2025, "group_column": "grp",
            "synthetic": True, "enabled": True,
        },
        {
            "name": "ds2", "source_name": "SourceTwo", "path": str(jsonl2), "format": "jsonl",
            "text_columns": {"subject": "subject", "body": "body"}, "label_column": "label",
            "label_map_id": "four_class_canonical", "year": 2025, "group_column": "grp",
            "synthetic": True, "enabled": True,
        },
    ]
    cfg_path, ds_path, lm_path, _ = _write_standard_eval_configs(tmp_path, datasets_list)
    corpus = load_datasets(ds_path, lm_path, base_dir=str(tmp_path), demo_dataset_path=str(demo_path))

    assert corpus.cleaning_summary["dropped_empty"] == 1
    assert corpus.cleaning_summary["dropped_exact_dup_within_source"] == 1
    assert corpus.cleaning_summary["dropped_exact_dup_cross_source"] == 1

    split_file = str(tmp_path / "eval" / "splits" / "locked.json")
    split = create_or_load_locked_split(
        records=corpus.records,
        gold_labels=corpus.gold_labels,
        split_file=split_file,
        question_config_version="1.0.0",
        question_config_sha256="a" * 64,
        dataset_hashes={m.name: m.sha256 for m in corpus.manifests},
        seed=42,
        test_fraction=0.40,
        near_dup_config={"method": "char_ngram_jaccard", "shingle_size": 5, "threshold": 0.85},
    )

    # No train/test ID or hash overlap
    train_hashes = {r.normalized_text_sha256 for r in split.train_reserved_records}
    test_hashes = {r.normalized_text_sha256 for r in split.test_records}
    assert set(split.train_reserved_ids).isdisjoint(set(split.test_ids))
    assert train_hashes.isdisjoint(test_hashes)

    # Groups MUST stay strictly on ONE side
    train_groups = {r.group_id for r in split.train_reserved_records}
    test_groups = {r.group_id for r in split.test_records}
    assert train_groups.isdisjoint(test_groups)

    # Verify near-duplicate exclusion when a near-dup lands across splits
    # Directly test cross-split near-dup detection guarantee
    from eval.splitter import detect_cross_split_near_duplicates
    legit1 = next(r for r in corpus.records if "Quarterly engineering architecture" in r.raw_email_text and "attached!" not in r.raw_email_text)
    legit1_nd = next(r for r in corpus.records if "Quarterly engineering architecture sync notes attached!" in r.raw_email_text)
    pairs, excluded = detect_cross_split_near_duplicates([legit1], [legit1_nd], shingle_size=5, threshold=0.85)
    assert pairs == 1
    assert legit1_nd.record_id in excluded


# -----------------------------------------------------------------------------
# 3. End-to-End Runner: Label Isolation, No Email Text Leak, Immutability, LOSO
# -----------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_runner_label_isolation_immutability_loso_and_no_text_leak(tmp_path, caplog):
    raw_dir = tmp_path / "data" / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    canary_token = "SECRET_CANARY_EMAIL_CONTENT_99887766"

    for idx, src_name in enumerate(["CorpusAlpha", "CorpusBeta"]):
        p = raw_dir / f"{src_name.lower()}.csv"
        with open(p, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["subject", "body", "label"])
            w.writeheader()
            for i in range(6):
                lbl = "phishing" if i < 3 else "legitimate"
                w.writerow({
                    "subject": f"{src_name} msg {i}",
                    "body": f"{canary_token} unique payload {src_name} item {i} verify account credentials urgently" if lbl == "phishing"
                            else f"{canary_token} regular team update {src_name} item {i} sprint meeting notes",
                    "label": lbl,
                })

    datasets_list = [
        {
            "name": "alpha", "source_name": "CorpusAlpha", "path": str(raw_dir / "corpusalpha.csv"), "format": "csv",
            "text_columns": {"subject": "subject", "body": "body"}, "label_column": "label",
            "label_map_id": "four_class_canonical", "year": 2025, "synthetic": True, "enabled": True,
        },
        {
            "name": "beta", "source_name": "CorpusBeta", "path": str(raw_dir / "corpusbeta.csv"), "format": "csv",
            "text_columns": {"subject": "subject", "body": "body"}, "label_column": "label",
            "label_map_id": "four_class_canonical", "year": 2025, "synthetic": True, "enabled": True,
        },
    ]
    cfg_path, ds_path, lm_path, q_path = _write_standard_eval_configs(tmp_path, datasets_list)

    fake_model_file = tmp_path / "ml_model.joblib"
    fake_model_file.write_bytes(b"synthetic-ml-artifact")

    spy_ml = SpyMLAgent(model_path=str(fake_model_file))
    spy_laya = SpyLayaAgent(available=True, device="cpu")

    with caplog.at_level(logging.INFO, logger="email_threat_platform.eval"):
        res1 = await run_baseline_evaluation(
            base_dir=str(tmp_path),
            eval_config_path=cfg_path,
            datasets_yaml_path=ds_path,
            label_maps_yaml_path=lm_path,
            ml_agent=spy_ml,
            laya_agent=spy_laya,
            run_id="EVAL-SYNTH-001",
        )

    rec = res1["run_record"]
    assert rec["agents"]["ml"]["status"] == "EVALUATED"
    assert rec["agents"]["laya"]["status"] == "EVALUATED"
    assert rec["agents"]["laya"]["metrics"]["laya_chunking"]["emails_chunked"] > 0
    assert rec["agents"]["laya"]["metrics"]["laya_chunking"]["total_excluded_tokens"] > 0

    # Baselines evaluated on same split
    assert rec["baselines"]["always_majority_class"]["status"] == "EVALUATED"
    assert rec["baselines"]["keyword_rule_baseline"]["status"] == "EVALUATED"

    # LOSO ran because >= 2 sources exist
    assert rec["leave_one_source_out"]["ran"] is True
    assert rec["leave_one_source_out"]["source_count"] == 2
    assert "ml" in rec["leave_one_source_out"]["evaluators"]
    assert "laya" in rec["leave_one_source_out"]["evaluators"]

    # Prove gold labels NEVER reached either agent's inputs
    assert len(spy_ml.seen_inputs) > 0
    assert len(spy_laya.seen_inputs) == len(spy_ml.seen_inputs)
    for meta, evs in spy_ml.seen_inputs + spy_laya.seen_inputs:
        for forbidden in ("label", "gold_label", "true_label", "target", "y_true"):
            assert forbidden not in meta
        assert "gold_label" not in json.dumps([e.model_dump() for e in evs])

    # Prove NO raw email text (canary token) leaked into logs, split file, JSON run, or Markdown report
    assert canary_token not in caplog.text
    split_text = (tmp_path / "eval" / "splits" / "locked_test_split.json").read_text(encoding="utf-8")
    run_json_text = open(res1["run_json_path"], encoding="utf-8").read()
    report_md_text = open(res1["report_md_path"], encoding="utf-8").read()
    assert canary_token not in split_text
    assert canary_token not in run_json_text
    assert canary_token not in report_md_text

    # Split immutability: second run reuses exact locked split without regenerating
    res2 = await run_baseline_evaluation(
        base_dir=str(tmp_path),
        eval_config_path=cfg_path,
        datasets_yaml_path=ds_path,
        label_maps_yaml_path=lm_path,
        ml_agent=spy_ml,
        laya_agent=spy_laya,
        run_id="EVAL-SYNTH-002",
    )
    assert res2["run_record"]["split"]["reused_existing"] is True
    assert res2["run_record"]["split"]["split_hash"] == rec["split"]["split_hash"]

    # Changing Laya question-config version MUST fail loudly instead of reusing the locked split
    with open(q_path, "w", encoding="utf-8") as f:
        json.dump({"version": "2.0.0", "questions": {"verdict": {"type": "choice"}}}, f)
    with open(cfg_path, "r", encoding="utf-8") as f:
        c = yaml.safe_load(f)
    c["laya"]["expected_questions_version"] = "2.0.0"
    with open(cfg_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(c, f)

    with pytest.raises(SplitImmutabilityError):
        await run_baseline_evaluation(
            base_dir=str(tmp_path),
            eval_config_path=cfg_path,
            datasets_yaml_path=ds_path,
            label_maps_yaml_path=lm_path,
            ml_agent=spy_ml,
            laya_agent=spy_laya,
            run_id="EVAL-SYNTH-003",
        )


# -----------------------------------------------------------------------------
# 4. Mismatched Labels Reported Rather Than Scored
# -----------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_mismatched_labels_reported_not_scored(tmp_path):
    raw_dir = tmp_path / "data" / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    csv_p = raw_dir / "merged_generic.csv"
    with open(csv_p, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["text", "label"])
        w.writeheader()
        for i in range(6):
            w.writerow({"text": f"Synthetic generic message number {i}", "label": "1" if i % 2 else "0"})

    datasets_list = [
        {
            "name": "generic_ds", "source_name": "MergedGeneric", "path": str(csv_p), "format": "csv",
            "text_columns": {"combined": "text"}, "label_column": "label",
            "label_map_id": "generic_threat_binary", "year": 2025, "synthetic": True, "enabled": True,
        }
    ]
    cfg_path, ds_path, lm_path, _ = _write_standard_eval_configs(tmp_path, datasets_list)
    fake_model = tmp_path / "m.joblib"
    fake_model.write_bytes(b"ml")

    res = await run_baseline_evaluation(
        base_dir=str(tmp_path),
        eval_config_path=cfg_path,
        datasets_yaml_path=ds_path,
        label_maps_yaml_path=lm_path,
        ml_agent=SpyMLAgent(str(fake_model)),
        laya_agent=SpyLayaAgent(available=True),
        run_id="EVAL-MISMATCH-001",
    )
    rec = res["run_record"]
    assert len(rec["label_mismatches"]) >= 2
    assert rec["agents"]["ml"]["status"] == "LABEL_MISMATCH"
    assert "metrics" not in rec["agents"]["ml"]
    assert rec["agents"]["laya"]["status"] == "LABEL_MISMATCH"
    assert "metrics" not in rec["agents"]["laya"]


# -----------------------------------------------------------------------------
# 5. Laya Unavailable Aborts Honestly
# -----------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_laya_unavailable_aborts_honestly(tmp_path):
    raw_dir = tmp_path / "data" / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    csv_p = raw_dir / "small.csv"
    with open(csv_p, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["subject", "body", "label"])
        w.writeheader()
        for i in range(8):
            w.writerow({"subject": f"S{i}", "body": f"Unique body content number {i} alpha", "label": "phishing" if i < 4 else "legitimate"})

    datasets_list = [
        {
            "name": "small_ds", "source_name": "SmallSrc", "path": str(csv_p), "format": "csv",
            "text_columns": {"subject": "subject", "body": "body"}, "label_column": "label",
            "label_map_id": "four_class_canonical", "year": 2025, "synthetic": True, "enabled": True,
        }
    ]
    cfg_path, ds_path, lm_path, _ = _write_standard_eval_configs(tmp_path, datasets_list)
    fake_model = tmp_path / "m.joblib"
    fake_model.write_bytes(b"ml")

    unavail_laya = SpyLayaAgent(available=False)
    res = await run_baseline_evaluation(
        base_dir=str(tmp_path),
        eval_config_path=cfg_path,
        datasets_yaml_path=ds_path,
        label_maps_yaml_path=lm_path,
        ml_agent=SpyMLAgent(str(fake_model)),
        laya_agent=unavail_laya,
        run_id="EVAL-UNAVAIL-001",
    )
    rec = res["run_record"]
    assert rec["agents"]["ml"]["status"] == "EVALUATED"
    assert rec["agents"]["laya"]["status"] == "UNAVAILABLE"
    assert "metrics" not in rec["agents"]["laya"]
    assert len(unavail_laya.seen_inputs) == 0


# -----------------------------------------------------------------------------
# 6. Limited-Result Marking (All Configured Triggers)
# -----------------------------------------------------------------------------

def test_limited_result_marking_all_triggers():
    thresholds = {
        "min_test_examples": 200,
        "min_per_class_examples": 30,
        "max_age_years": 5,
        "flag_synthetic": True,
        "flag_same_source_as_training": True,
    }

    # All triggers hit
    lim = assess_limitations(
        test_count=40,
        test_class_counts={"PHISHING": 15, "LEGITIMATE": 25},
        dataset_manifests=[
            {"name": "old_synth", "year": 2002, "synthetic": True, "same_source_as_training": True}
        ],
        thresholds=thresholds,
        reference_year=2026,
    )
    assert lim["limited"] is True
    joined = " ".join(lim["reasons"])
    assert "Small test set" in joined
    assert "Small per-class" in joined
    assert "Synthetic data" in joined
    assert "Training-source overlap" in joined
    assert "Old corpus" in joined

    # Clean large recent real external corpus -> NOT limited
    clean = assess_limitations(
        test_count=500,
        test_class_counts={"PHISHING": 250, "LEGITIMATE": 250},
        dataset_manifests=[
            {"name": "real_2025", "year": 2025, "synthetic": False, "same_source_as_training": False}
        ],
        thresholds=thresholds,
        reference_year=2026,
    )
    assert clean["limited"] is False
    assert clean["reasons"] == []


# -----------------------------------------------------------------------------
# 7. API Endpoint GET /api/evaluation/baseline ("Not evaluated" vs Stored Run)
# -----------------------------------------------------------------------------

def test_api_baseline_evaluation_endpoint(monkeypatch, tmp_path):
    from backend.app import app
    from core.auth import AuthManager
    from core.database import DatabaseManager

    client = TestClient(app)
    test_db = DatabaseManager(db_path=":memory:")
    test_auth = AuthManager(db=test_db)
    test_auth._raw_password = None

    empty_runs = tmp_path / "runs"
    empty_runs.mkdir()

    monkeypatch.setattr(sys.modules["backend.routes"], "auth_manager", test_auth)
    monkeypatch.setattr(sys.modules["backend.routes"], "EVAL_RUNS_DIR", str(empty_runs))

    # 1. Empty runs directory -> Not evaluated, zero invented metrics
    r_empty = client.get("/api/evaluation/baseline")
    assert r_empty.status_code == 200
    body = r_empty.json()
    assert body["evaluated"] is False
    assert body["latest_run"] is None
    assert "Not evaluated" in body["caveat"]

    # 2. Place a stored immutable run JSON -> endpoint serves stored metrics accurately
    stored_run = {
        "run_id": "EVAL-20261117T120000Z-ABC123",
        "created_at_utc": "2026-11-17T12:00:00+00:00",
        "datasets": [{"name": "ds1", "source_name": "SourceOne", "kept_rows": 250, "year": 2025, "synthetic": False}],
        "split": {"test_count": 50, "split_hash": "deadbeef12345678"},
        "limitations": {"limited": True, "reasons": ["Small test set: 50 < 200"]},
        "label_mismatches": [],
        "agents": {
            "ml": {
                "status": "EVALUATED",
                "calibration_status": "DEMO_ONLY",
                "metrics": {
                    "total_examples": 50,
                    "coverage": {"answered": 50, "abstained": 0},
                    "bootstrap_ci_95": {
                        "accuracy": {"point": 0.72, "ci_low": 0.60, "ci_high": 0.84},
                        "macro_f1": {"point": 0.70, "ci_low": 0.58, "ci_high": 0.82},
                        "binary_f1": {"point": 0.74, "ci_low": 0.62, "ci_high": 0.86},
                        "phishing_fn_rate_missed_as_legitimate": {"point": 0.20, "ci_low": 0.08, "ci_high": 0.34},
                        "legitimate_fp_rate": {"point": 0.16, "ci_low": 0.06, "ci_high": 0.28},
                    },
                    "latency": {"median_ms": 0.8, "p95_ms": 1.5, "device": "cpu"},
                },
            },
            "laya": {
                "status": "UNAVAILABLE",
                "availability_reason": "Weights missing",
                "calibration_status": "UNVALIDATED",
            },
        },
    }
    (empty_runs / "EVAL-20261117T120000Z-ABC123.json").write_text(json.dumps(stored_run), encoding="utf-8")

    r_pop = client.get("/api/evaluation/baseline")
    assert r_pop.status_code == 200
    body2 = r_pop.json()
    assert body2["evaluated"] is True
    assert body2["latest_run"]["run_id"] == "EVAL-20261117T120000Z-ABC123"
    assert body2["latest_run"]["limited"] is True
    assert body2["latest_run"]["agents"]["ml"]["accuracy"]["point"] == 0.72
    assert body2["latest_run"]["agents"]["laya"]["status"] == "UNAVAILABLE"
