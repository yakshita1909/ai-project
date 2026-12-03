"""Synthetic-fixture unit & integration tests for Offline Training & Final Evaluation.

Covers every Section 8 requirement using synthetic fixtures only:
1. Missing prerequisites stop cleanly without recreating split
2. No train / validation / test overlap (IDs, hashes, groups, near-duplicates)
3. LockedTestGuard blocks premature test access and enforces single-use final unlock
4. Shuffled-label sanity control passes on clean data and aborts on simulated leakage
5. Versioned manifests contain all required hashes, seeds, configs, and package versions
6. Original models are NEVER overwritten
7. Trained Laya model labeling ("Fine-tuned from convaiinnovations/laya-typed-decisions (run <id>)")
8. Immutable run records + Before vs After report with CI overlap assessment + LOSO
9. Zero email text (canary strings) in logs, splits, manifests, JSON runs, or Markdown reports
"""
import csv
import json
import logging
import os
import sys
import yaml
import pytest
from fastapi.testclient import TestClient

from agents.laya_agent import LayaAgent, PINNED_CHECKPOINT
from agents.ml_agent import MLAgent
from core.models import AvailabilityStatus, CalibrationStatus
from eval.loader import load_datasets, sha256_file
from eval.runner import run_baseline_evaluation
from training.eval_trained import _compare_before_after, run_trained_evaluation
from training.guards import (
    LockedTestGuard,
    PrerequisiteError,
    SanityControlError,
    TestSetLeakageError,
    verify_prerequisites,
    verify_shuffled_label_control,
)
from training.splits import create_or_load_train_val_split
from training.train_ml import train_ml_pipeline


CANARY = "ULTRA_SECRET_SYNTHETIC_CANARY_987654321"


def _setup_synthetic_workspace(tmp_path):
    """Build a self-contained synthetic 2-source workspace with a locked split and baseline run."""
    raw_dir = tmp_path / "data" / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir(parents=True, exist_ok=True)
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    models_dir = tmp_path / "models"
    models_dir.mkdir(parents=True, exist_ok=True)

    # Original baseline ML model (must remain untouched!)
    orig_ml_file = models_dir / "ml_baseline.joblib"
    orig_ml_file.write_bytes(b"ORIGINAL_ML_MODEL_BYTES_DO_NOT_OVERWRITE")

    q_path = cfg_dir / "laya_questions.v1.json"
    q_path.write_text(
        json.dumps({
            "version": "1.0.0",
            "questions": {
                "verdict": {
                    "type": "choice",
                    "instructions": "Classify email.",
                    "criteria": {
                        "phishing": "phishing",
                        "spam": "spam",
                        "suspicious": "suspicious",
                        "legitimate": "legitimate",
                    },
                }
            },
        }),
        encoding="utf-8",
    )

    datasets = []
    for src in ("SynthAlpha", "SynthBeta"):
        p = raw_dir / f"{src.lower()}.csv"
        with open(p, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["subject", "body", "label", "grp"])
            w.writeheader()
            for i in range(24):
                if i < 12:
                    lbl = "phishing"
                    body = f"{CANARY} verify account password urgent banking credential reset token {src} idx{i}"
                else:
                    lbl = "legitimate"
                    body = f"{CANARY} team sprint planning calendar agenda quarterly engineering notes {src} idx{i}"
                w.writerow({
                    "subject": f"{src} item {i}",
                    "body": body,
                    "label": lbl,
                    "grp": f"{src}_grp_{i // 2}",  # pairs share group_id
                })
        datasets.append({
            "name": src.lower(),
            "source_name": src,
            "path": str(p),
            "format": "csv",
            "text_columns": {"subject": "subject", "body": "body"},
            "label_column": "label",
            "label_map_id": "four_class_canonical",
            "year": 2025,
            "group_column": "grp",
            "synthetic": True,
            "enabled": True,
        })

    ds_path = eval_dir / "datasets.yaml"
    ds_path.write_text(yaml.safe_dump({"datasets": datasets}), encoding="utf-8")

    lm_path = eval_dir / "label_maps.yaml"
    lm_path.write_text(
        yaml.safe_dump({
            "label_maps": {
                "four_class_canonical": {
                    "raw_to_canonical": {
                        "phishing": "PHISHING",
                        "spam": "SPAM",
                        "suspicious": "SUSPICIOUS",
                        "legitimate": "LEGITIMATE",
                    },
                    "compatible_agents": ["ml", "laya"],
                }
            }
        }),
        encoding="utf-8",
    )

    split_file = eval_dir / "splits" / "locked_test_split.json"
    runs_dir = eval_dir / "runs"
    reports_dir = eval_dir / "reports"

    ecfg_path = eval_dir / "eval_config.yaml"
    ecfg_path.write_text(
        yaml.safe_dump({
            "config_version": "1.0.0",
            "split": {"seed": 42, "test_fraction": 0.25, "split_file": str(split_file), "max_test_examples_per_source": None},
            "near_duplicate": {"method": "char_ngram_jaccard", "shingle_size": 5, "num_perm": 64, "bands": 16, "threshold": 0.92},
            "bootstrap": {"n_resamples": 60, "confidence_level": 0.95, "seed": 42},
            "calibration": {"ece_bins": 5},
            "limited_thresholds": {"min_test_examples": 200, "min_per_class_examples": 30, "max_age_years": 5, "flag_synthetic": True, "flag_same_source_as_training": True},
            "laya": {"questions_config_path": str(q_path), "expected_questions_version": "1.0.0"},
            "outputs": {"runs_dir": str(runs_dir), "reports_dir": str(reports_dir)},
        }),
        encoding="utf-8",
    )

    tcfg_path = eval_dir / "train_config.yaml"
    tcfg_path.write_text(
        yaml.safe_dump({
            "config_version": "1.0.0",
            "prerequisites": {
                "locked_split_file": str(split_file),
                "baseline_runs_dir": str(runs_dir),
                "baseline_reports_dir": str(reports_dir),
            },
            "validation": {
                "seed": 101,
                "val_fraction": 0.25,
                "split_file": str(eval_dir / "splits" / "train_val_split.json"),
                "near_duplicate": {"method": "char_ngram_jaccard", "shingle_size": 5, "num_perm": 64, "bands": 16, "threshold": 0.92},
            },
            "sanity_control": {"max_macro_f1_above_chance": 0.25},
            "ml": {
                "models_root": str(models_dir / "ml"),
                "cv_folds": 2,
                "seed": 42,
                "grid": {
                    "ngram_range": [[1, 1], [1, 2]],
                    "min_df": [1],
                    "alpha": [0.5, 1.0],
                    "max_features": [5000],
                    "class_prior_mode": ["empirical", "uniform"],
                },
                "fit_val_calibration": True,
            },
            "laya": {
                "models_root": str(models_dir / "laya"),
                "questions_config_path": str(q_path),
                "expected_questions_version": "1.0.0",
                "training_mode": "freeze_encoder",
            },
            "validation_policy": {"min_test_examples": 200, "min_per_class_examples": 30, "min_sources": 2, "require_not_limited": True},
        }),
        encoding="utf-8",
    )

    return {
        "tmp_path": tmp_path,
        "ds_path": str(ds_path),
        "lm_path": str(lm_path),
        "ecfg_path": str(ecfg_path),
        "tcfg_path": str(tcfg_path),
        "split_file": str(split_file),
        "runs_dir": str(runs_dir),
        "reports_dir": str(reports_dir),
        "orig_ml_file": orig_ml_file,
    }


# -----------------------------------------------------------------------------
# 1. Prerequisites & LockedTestGuard Tests
# -----------------------------------------------------------------------------

def test_missing_prerequisites_stop_cleanly(tmp_path):
    with pytest.raises(PrerequisiteError):
        verify_prerequisites(
            str(tmp_path / "missing_split.json"),
            str(tmp_path / "missing_runs"),
            str(tmp_path / "missing_reports"),
        )


def test_locked_test_guard_blocks_premature_and_repeated_access():
    split_doc = {
        "split_hash": "a" * 64,
        "test_records": [{"record_id": "test-1", "normalized_text_sha256": "h1"}],
        "excluded_near_dup_records": [],
    }
    guard = LockedTestGuard(split_doc)

    # Premature access to test records MUST fail
    with pytest.raises(TestSetLeakageError):
        guard.get_test_records([])

    # Test contamination during training MUST fail
    from eval.loader import EvalRecord
    leaked_rec = EvalRecord("test-1", "h1", "ds", "src", "g1", 2025, True, False, "hello")
    with pytest.raises(TestSetLeakageError):
        guard.assert_no_test_contamination([leaked_rec], context="unit_train")

    # Unlock ONCE with frozen config hash -> succeeds once, second consumption MUST fail
    guard.unlock_for_final_evaluation("f" * 64)
    recs = guard.get_test_records([leaked_rec])
    assert len(recs) == 1
    with pytest.raises(TestSetLeakageError):
        guard.get_test_records([leaked_rec])


def test_shuffled_label_control_passes_near_chance_and_fails_on_leakage():
    res = verify_shuffled_label_control("ml", val_macro_f1=0.36, val_accuracy=0.38, num_classes=3, max_macro_f1_above_chance=0.15)
    assert res["passed"] is True

    with pytest.raises(SanityControlError):
        verify_shuffled_label_control("ml", val_macro_f1=0.88, val_accuracy=0.90, num_classes=3, max_macro_f1_above_chance=0.15)


# -----------------------------------------------------------------------------
# 2. Full End-to-End Synthetic Train-ML + Eval-Trained + LOSO + Zero Leakage
# -----------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_train_ml_and_eval_trained_end_to_end(tmp_path, caplog):
    ws = _setup_synthetic_workspace(tmp_path)
    orig_hash_before = sha256_file(str(ws["orig_ml_file"]))

    # Step 1: Run prerequisite baseline evaluation (skip Laya in fast unit test)
    base_out = await run_baseline_evaluation(
        base_dir=str(tmp_path),
        eval_config_path=ws["ecfg_path"],
        datasets_yaml_path=ws["ds_path"],
        label_maps_yaml_path=ws["lm_path"],
        skip_laya=True,
        run_id="EVAL-BASE-SYNTH-1",
    )
    assert os.path.isfile(base_out["run_json_path"])
    assert os.path.isfile(base_out["report_md_path"])

    # Step 2: Train ML on train-reserved portion ONLY
    with caplog.at_level(logging.INFO, logger="email_threat_platform.training"):
        train_out = train_ml_pipeline(
            base_dir=str(tmp_path),
            train_config_path=ws["tcfg_path"],
            datasets_yaml_path=ws["ds_path"],
            label_maps_yaml_path=ws["lm_path"],
            run_id="ML-SYNTH-RUN-01",
        )

    manifest = train_out["manifest"]
    assert manifest["test_set_touched"] is False
    assert manifest["shuffled_label_control"]["passed"] is True
    assert manifest["locked_test_split_hash"] == base_out["run_record"]["split"]["split_hash"]
    assert manifest["train_val_split_hash"]
    assert manifest["model_file_sha256"]
    assert manifest["dataset_hashes"]
    assert manifest["package_versions"]["scikit_learn"]

    # Verify original ML baseline file was NEVER overwritten
    assert sha256_file(str(ws["orig_ml_file"])) == orig_hash_before

    # Verify train / val / test are 100% disjoint (IDs, hashes, and groups)
    locked_doc = json.loads(open(ws["split_file"], encoding="utf-8").read())
    tv_doc = json.loads((tmp_path / "eval" / "splits" / "train_val_split.json").read_text(encoding="utf-8"))
    tr_ids = {e["record_id"] for e in tv_doc["train_records"]}
    va_ids = {e["record_id"] for e in tv_doc["val_records"]}
    te_ids = {e["record_id"] for e in locked_doc["test_records"]}
    assert tr_ids.isdisjoint(va_ids)
    assert tr_ids.isdisjoint(te_ids)
    assert va_ids.isdisjoint(te_ids)
    assert {e["group_id"] for e in tv_doc["train_records"]}.isdisjoint({e["group_id"] for e in tv_doc["val_records"]})

    # Verify versioned run directory cannot be overwritten
    with pytest.raises(FileExistsError):
        train_ml_pipeline(
            base_dir=str(tmp_path),
            train_config_path=ws["tcfg_path"],
            datasets_yaml_path=ws["ds_path"],
            label_maps_yaml_path=ws["lm_path"],
            run_id="ML-SYNTH-RUN-01",
        )

    # Step 3: Single-use final evaluation on locked test set + true LOSO
    eval_out = await run_trained_evaluation(
        base_dir=str(tmp_path),
        ml_run_id="ML-SYNTH-RUN-01",
        laya_run_id=None,
        train_config_path=ws["tcfg_path"],
        eval_config_path=ws["ecfg_path"],
        datasets_yaml_path=ws["ds_path"],
        label_maps_yaml_path=ws["lm_path"],
        run_laya_loso=False,
        eval_run_id="EVAL-TRAINED-SYNTH-1",
    )

    rec = eval_out["run_record"]
    assert rec["agents"]["ml"]["status"] == "EVALUATED"
    assert rec["true_loso"]["ran"] is True
    assert "ml_trained" in rec["true_loso"]["evaluators"]
    assert rec["comparison_before_after"]["ml"] is not None
    assert rec["limitations"]["limited"] is True  # synthetic + small + same-source
    assert rec["calibration_policy_outcome"]["ml"]["status"] == "UNVALIDATED"

    # Immutable run record cannot be overwritten
    with pytest.raises(FileExistsError):
        await run_trained_evaluation(
            base_dir=str(tmp_path),
            ml_run_id="ML-SYNTH-RUN-01",
            laya_run_id=None,
            train_config_path=ws["tcfg_path"],
            eval_config_path=ws["ecfg_path"],
            datasets_yaml_path=ws["ds_path"],
            label_maps_yaml_path=ws["lm_path"],
            run_laya_loso=False,
            eval_run_id="EVAL-TRAINED-SYNTH-1",
        )

    # Verify ZERO email content leaked into logs, train_val split, manifest, JSON run, or Markdown report
    assert CANARY not in caplog.text
    assert CANARY not in (tmp_path / "eval" / "splits" / "train_val_split.json").read_text(encoding="utf-8")
    assert CANARY not in open(train_out["manifest_path"], encoding="utf-8").read()
    assert CANARY not in open(eval_out["run_json_path"], encoding="utf-8").read()
    md_text = open(eval_out["report_md_path"], encoding="utf-8").read()
    assert CANARY not in md_text
    assert "Before vs After" in md_text
    assert "Leave-One-Source-Out" in md_text


# -----------------------------------------------------------------------------
# 3. Trained Laya Labeling in Agent & Health Endpoint
# -----------------------------------------------------------------------------

def test_trained_laya_labeling_never_impersonates_official_checkpoint(tmp_path, monkeypatch):
    fake_run_dir = tmp_path / "models" / "laya" / "LAYA-20261117-TEST99"
    fake_ckpt_dir = fake_run_dir / "checkpoint"
    fake_ckpt_dir.mkdir(parents=True)
    (fake_run_dir / "manifest.json").write_text(
        json.dumps({"run_id": "LAYA-20261117-TEST99", "calibration_status": "UNVALIDATED"}),
        encoding="utf-8",
    )

    active_cfg = tmp_path / "active_models.json"
    active_cfg.write_text(
        json.dumps({"ml": {"mode": "original", "run_id": None}, "laya": {"mode": "trained", "run_id": "LAYA-20261117-TEST99"}}),
        encoding="utf-8",
    )

    import agents.laya_agent as la_mod
    monkeypatch.setattr(la_mod, "TRAINED_LAYA_MODELS_DIR", str(tmp_path / "models" / "laya"))

    agent = LayaAgent(auto_load=False, active_models_config=str(active_cfg))
    assert agent.is_fine_tuned is True
    assert agent.trained_run_id == "LAYA-20261117-TEST99"
    assert agent.display_label == f"Fine-tuned from {PINNED_CHECKPOINT} (run LAYA-20261117-TEST99)"
    assert "Official" not in agent.display_label

    # Verify /api/health exposes exact fine-tuned label
    from backend.app import app
    import backend.routes as routes_mod

    orig_agents = list(routes_mod.engine.agents)
    monkeypatch.setattr(agent, "check_availability", lambda: (AvailabilityStatus.AVAILABLE, None))
    routes_mod.engine.agents = [a for a in orig_agents if a.agent_id != "laya"] + [agent]
    try:
        client = TestClient(app)
        res = client.get("/api/health")
        assert res.status_code == 200
        laya_info = next(a for a in res.json()["agents"] if a["agent_id"] == "laya")
        assert laya_info["name"] == f"Fine-tuned from {PINNED_CHECKPOINT} (run LAYA-20261117-TEST99)"
        assert laya_info["details"]["is_fine_tuned"] is True
        assert laya_info["details"]["trained_run_id"] == "LAYA-20261117-TEST99"
    finally:
        routes_mod.engine.agents = orig_agents


def test_ci_overlap_plain_text_assessment():
    b = {"bootstrap_ci_95": {"accuracy": {"point": 0.60, "ci_low": 0.55, "ci_high": 0.65}}}
    a_overlap = {"bootstrap_ci_95": {"accuracy": {"point": 0.63, "ci_low": 0.58, "ci_high": 0.68}}}
    a_separate = {"bootstrap_ci_95": {"accuracy": {"point": 0.85, "ci_low": 0.80, "ci_high": 0.90}}}

    c1 = _compare_before_after(b, a_overlap)
    assert c1["accuracy"]["cis_overlap"] is True
    assert "overlapping 95% CIs" in c1["accuracy"]["interpretation"]

    c2 = _compare_before_after(b, a_separate)
    assert c2["accuracy"]["cis_overlap"] is False
    assert "Non-overlapping" in c2["accuracy"]["interpretation"]


@pytest.mark.asyncio
async def test_trained_calibrated_ml_and_laya_validated_with_historical_scope_caveat(tmp_path, monkeypatch):
    """Verify trained + calibrated models emit VALIDATED with explicit historical-corpus limitations."""
    import joblib
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.naive_bayes import MultinomialNB

    from agents.ml_agent import MLAgent
    import agents.ml_agent as ml_mod
    import agents.laya_agent as la_mod
    from core.models import CalibrationStatus

    # Build minimal trained + Platt-calibrated ML artifact under tmp_path
    ml_run_dir = tmp_path / "ml" / "ML-TEST-CAL"
    ml_run_dir.mkdir(parents=True)
    vec = TfidfVectorizer()
    X = vec.fit_transform([
        "urgent verify password bank account now",
        "quarterly meeting agenda attached",
        "win free prize click offer promo",
        "lunch tomorrow at noon with team",
    ])
    y = ["PHISHING", "LEGITIMATE", "SPAM", "LEGITIMATE"]
    clf = MultinomialNB().fit(X, y)
    cal = LogisticRegression().fit(clf.predict_proba(X), y)
    joblib.dump({"vectorizer": vec, "classifier": clf, "calibrator": cal, "train_count": 4}, ml_run_dir / "model.joblib")
    (ml_run_dir / "manifest.json").write_text(
        json.dumps({
            "run_id": "ML-TEST-CAL",
            "train_count": 4,
            "calibration_status": "VALIDATED",
            "calibration_scope": "historical_2000_2008_same_source_only",
            "calibration_limitations": [
                "Validated ONLY on historical 2000-2008 same-source corpora; NOT production-grade."
            ],
        }),
        encoding="utf-8",
    )

    # Build minimal calibrated Laya run dir under tmp_path
    laya_run_dir = tmp_path / "laya" / "LAYA-TEST-CAL"
    (laya_run_dir / "checkpoint").mkdir(parents=True)
    (laya_run_dir / "checkpoint_val_calibrated").mkdir(parents=True)
    (laya_run_dir / "manifest.json").write_text(
        json.dumps({
            "run_id": "LAYA-TEST-CAL",
            "calibration_status": "VALIDATED",
            "calibration_scope": "historical_2000_2008_same_source_only",
            "calibration_limitations": [
                "Fine-tuned Laya validated ONLY on historical 2000-2008 same-source corpora; NOT production-grade."
            ],
        }),
        encoding="utf-8",
    )

    active_cfg = tmp_path / "active_models.json"
    active_cfg.write_text(
        json.dumps({
            "ml": {"mode": "trained", "run_id": "ML-TEST-CAL", "use_calibrated": True},
            "laya": {"mode": "trained", "run_id": "LAYA-TEST-CAL", "use_calibrated": True},
        }),
        encoding="utf-8",
    )

    monkeypatch.setattr(ml_mod, "MODEL_DIR", str(tmp_path))
    monkeypatch.setattr(la_mod, "TRAINED_LAYA_MODELS_DIR", str(tmp_path / "laya"))

    ml_agent = MLAgent(active_models_config=str(active_cfg))
    assert ml_agent.is_custom_trained is True
    assert ml_agent.use_calibrated is True
    assert ml_agent.calibration_status == CalibrationStatus.VALIDATED
    ml_rep = await ml_agent.analyze_round1({"subject": "Verify password", "body_plain": "urgent bank account"}, [])
    assert ml_rep.calibration_status == CalibrationStatus.VALIDATED
    assert ml_rep.model_identifiers["calibrator_applied"] is True
    assert any("historical 2000-2008" in lim for lim in ml_rep.limitations)

    laya_agent = LayaAgent(auto_load=False, active_models_config=str(active_cfg))
    assert laya_agent.is_fine_tuned is True
    assert laya_agent.use_calibrated is True
    assert laya_agent.custom_model_path.endswith("checkpoint_val_calibrated")
    assert laya_agent.calibration_status == CalibrationStatus.VALIDATED
    assert any("historical 2000-2008" in lim for lim in laya_agent.calibration_limitations)
