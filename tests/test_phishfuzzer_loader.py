"""Synthetic-only tests for PhishFuzzer loader, schema validation, provenance, and grouped splits.

Zero network calls, zero LLMs, zero real email content.
Uses synthetic in-memory/tmp fixtures only.
"""
from collections import Counter
import json
import logging
import os
from typing import Any, Dict, List
import pytest
import yaml

from eval.loader import (
    DatasetManifestEntry,
    EvalRecord,
    deduplicate_cross_source_near_duplicates,
    load_datasets,
    load_yaml_file,
)
from eval.phishfuzzer import (
    PHISHFUZZER_EXPECTED_FIELDS,
    PhishFuzzerSchemaError,
    apply_phishfuzzer_filters,
    compose_phishfuzzer_text,
    inspect_phishfuzzer_directory,
    read_phishfuzzer_files,
    validate_phishfuzzer_schema,
)
from eval.runner import render_markdown_report
from eval.splitter import create_or_load_locked_split
from training.guards import LockedTestGuard
from training.splits import create_or_load_train_val_split


def _make_phishfuzzer_row(
    no: int = 1,
    original_id: str = "PF-TMPL-001",
    subject: str = "Synthetic Subject Notice",
    body: str = "Synthetic body content for testing.",
    sender: str = "synthetic-sender@example.test",
    url: str = "http://synthetic-link.test/login",
    file_name: str = "invoice.pdf",
    threat_type: str = "Phishing",
    motivation: str = "Credential Harvesting",
    created_by: str = "human",
    source: str = "Manual",
    year: Any = 2019,
    entity_type: str = "Financial",
    length_type: str = "Short",
) -> Dict[str, Any]:
    return {
        "No.": no,
        "Original_ID": original_id,
        "Subject": subject,
        "Body": body,
        "Sender": sender,
        "URL": url,
        "File": file_name,
        "Type": threat_type,
        "Motivation": motivation,
        "Created by": created_by,
        "Source": source,
        "Year": year,
        "Entity_Type": entity_type,
        "Length_Type": length_type,
    }


def test_schema_validation_success():
    """Verify that rows containing the exact 14 expected fields pass validation."""
    rows = [_make_phishfuzzer_row(no=i) for i in range(1, 10)]
    validate_phishfuzzer_schema(rows, "PhishFuzzer_emails_original_seed_v1.json")
    assert len(PHISHFUZZER_EXPECTED_FIELDS) == 14


def test_schema_validation_missing_and_extra_fields():
    """Verify PhishFuzzerSchemaError is raised with exact key diffs and zero email text."""
    canary_body = "CANARY_SECRET_BODY_NEVER_LOG_992211"
    row = _make_phishfuzzer_row(body=canary_body)
    del row["Length_Type"]
    row["Unexpected_Field"] = "extra_value"

    with pytest.raises(PhishFuzzerSchemaError) as exc_info:
        validate_phishfuzzer_schema([row], "test_file.json")

    err_msg = str(exc_info.value)
    assert "missing_fields=['Length_Type']" in err_msg
    assert "extra_fields=['Unexpected_Field']" in err_msg
    # Ensure confidential text never leaks in schema error messages
    assert canary_body not in err_msg


def test_two_file_enforcement_and_extra_file_ignored(tmp_path):
    """Verify read_phishfuzzer_files reads ONLY the 2 allowed files and ignores others."""
    seed_file = tmp_path / "PhishFuzzer_emails_original_seed_v1.json"
    rephrased_file = tmp_path / "PhishFuzzer_emails_entity_rephrased_v1.json"
    unrelated_file = tmp_path / "unrelated_dataset.json"

    seeds = [_make_phishfuzzer_row(no=1, original_id="T1")]
    variants = [_make_phishfuzzer_row(no=2, original_id="T1")]

    seed_file.write_text(json.dumps(seeds), encoding="utf-8")
    rephrased_file.write_text(json.dumps(variants), encoding="utf-8")
    unrelated_file.write_text(json.dumps([{"ignored": True}]), encoding="utf-8")

    rows, hashes, combined_hash = read_phishfuzzer_files(str(tmp_path))
    assert len(rows) == 2
    assert rows[0]["_is_seed"] is True
    assert rows[0]["_variant_role"] == "seed"
    assert rows[1]["_is_seed"] is False
    assert rows[1]["_variant_role"] == "entity_rephrased"
    assert "PhishFuzzer_emails_original_seed_v1.json" in hashes
    assert "PhishFuzzer_emails_entity_rephrased_v1.json" in hashes
    assert "unrelated_dataset.json" not in hashes
    assert len(combined_hash) == 64


def test_missing_allowed_file_raises_not_found(tmp_path):
    """Verify that if one of the 2 allowed files is missing, FileNotFoundError is raised."""
    seed_file = tmp_path / "PhishFuzzer_emails_original_seed_v1.json"
    seed_file.write_text(json.dumps([_make_phishfuzzer_row()]), encoding="utf-8")
    # rephrased_file is omitted

    with pytest.raises(FileNotFoundError) as exc_info:
        read_phishfuzzer_files(str(tmp_path))
    assert "PhishFuzzer_emails_entity_rephrased_v1.json" in str(exc_info.value)


def test_filters_human_and_year_handling():
    """Verify human_only, max_year, and year_unknown binning."""
    # 1. Non-human created row
    row_llm = _make_phishfuzzer_row(created_by="gpt-4")
    f_llm = apply_phishfuzzer_filters(row_llm, human_only=True, max_year=2020)
    assert f_llm.keep is False
    assert f_llm.drop_reason == "non_human"

    # 2. Year > 2020
    row_future = _make_phishfuzzer_row(year=2022)
    f_future = apply_phishfuzzer_filters(row_future, human_only=True, max_year=2020)
    assert f_future.keep is False
    assert f_future.drop_reason == "year_gt_max"

    # 3. Year unknown (empty string or None)
    row_unk = _make_phishfuzzer_row(year="")
    f_unk = apply_phishfuzzer_filters(row_unk, human_only=True, max_year=2020)
    assert f_unk.keep is False
    assert f_unk.drop_reason == "year_unknown"
    assert f_unk.is_year_unknown is True

    # 4. Valid human year <= 2020
    row_valid = _make_phishfuzzer_row(year=2018, created_by="human")
    f_valid = apply_phishfuzzer_filters(row_valid, human_only=True, max_year=2020)
    assert f_valid.keep is True
    assert f_valid.parsed_year == 2018


def test_provenance_and_synthetic_fields_isolation():
    """Verify private vs public provenance and that URL/File do NOT enter composed text."""
    canary_url = "http://canary-malicious-url.test"
    canary_file = "canary_payload.exe"
    subject = "Security Verification Notice"
    body = "Please review your synthetic account statement."

    row_priv = _make_phishfuzzer_row(source="Manual", url=canary_url, file_name=canary_file)
    f_priv = apply_phishfuzzer_filters(row_priv)
    assert f_priv.provenance_tier == "private"
    assert f_priv.source_name == "PhishFuzzer_Private"
    assert f_priv.synthetic_fields == ()

    row_pub = _make_phishfuzzer_row(source="SpamAssassin", url=canary_url, file_name=canary_file)
    f_pub = apply_phishfuzzer_filters(row_pub)
    assert f_pub.provenance_tier == "public"
    assert f_pub.source_name == "PhishFuzzer_Public"
    assert f_pub.synthetic_fields == ("URL", "File")

    # Text composition excludes URL and File
    composed = compose_phishfuzzer_text(subject, body)
    assert subject in composed
    assert body in composed
    assert canary_url not in composed
    assert canary_file not in composed


def test_grouped_split_keeps_variants_together(tmp_path):
    """Verify group splitting keeps all template variants on one side; seeds in test, variants in robustness."""
    split_file = tmp_path / "locked_test_split.json"

    # Create 6 synthetic templates: T1..T6 with 1 seed and 2 variants each
    records: List[EvalRecord] = []
    gold_labels: Dict[str, str] = {}

    for t_idx in range(1, 7):
        tmpl_id = f"TMPL-{t_idx:03d}"
        grp_id = f"PhishFuzzer::grp::{tmpl_id}"
        # 1 seed
        seed_rec = EvalRecord(
            record_id=f"PF-seed-{t_idx}",
            normalized_text_sha256=f"hash_seed_{t_idx}",
            dataset_name="phishfuzzer_v1",
            source_name="PhishFuzzer_Private",
            group_id=grp_id,
            year=2019,
            synthetic=False,
            same_source_as_training=False,
            raw_email_text=f"Subject: Seed {t_idx}\n\nSeed body content {t_idx}",
            is_seed=True,
            variant_role="seed",
            text_only_no_headers=True,
        )
        records.append(seed_rec)
        gold_labels[seed_rec.record_id] = "PHISHING" if t_idx % 2 == 0 else "LEGITIMATE"

        # 2 variants
        for v_idx in (1, 2):
            var_rec = EvalRecord(
                record_id=f"PF-var-{t_idx}-{v_idx}",
                normalized_text_sha256=f"hash_var_{t_idx}_{v_idx}",
                dataset_name="phishfuzzer_v1",
                source_name="PhishFuzzer_Private",
                group_id=grp_id,
                year=2019,
                synthetic=False,
                same_source_as_training=False,
                raw_email_text=f"Subject: Variant {t_idx}.{v_idx}\n\nVariant body content {t_idx} {v_idx}",
                is_seed=False,
                variant_role="entity_rephrased",
                text_only_no_headers=True,
            )
            records.append(var_rec)
            gold_labels[var_rec.record_id] = gold_labels[seed_rec.record_id]

    res = create_or_load_locked_split(
        records=records,
        gold_labels=gold_labels,
        split_file=str(split_file),
        question_config_version="1.0.0",
        question_config_sha256="dummy_hash_32chars_abcdef123456",
        dataset_hashes={"phishfuzzer_v1": "dummy_ds_hash"},
        seed=42,
        test_fraction=0.33,
        seeds_only_for_training=True,
    )

    test_groups = {r.group_id for r in res.test_records}
    train_groups = {r.group_id for r in res.train_reserved_records}
    robust_groups = {r.group_id for r in res.robustness_test_records}

    # 1. Zero group leakage across train and test
    assert test_groups.isdisjoint(train_groups)
    assert robust_groups.isdisjoint(train_groups)

    # 2. Robustness variants come strictly from templates assigned to test
    assert robust_groups <= test_groups

    # 3. Test set contains ONLY seeds
    for r in res.test_records:
        assert r.is_seed is True
        assert r.variant_role == "seed"

    # 4. Robustness set contains ONLY variants
    for r in res.robustness_test_records:
        assert r.is_seed is False
        assert r.variant_role == "entity_rephrased"

    # 5. Train variants were excluded when seeds_only_for_training=True
    assert res.excluded_train_variant_count > 0
    for r in res.train_reserved_records:
        assert r.is_seed is True

    # 6. Verify train_val_split respects seeds_only and preserves groups
    with open(str(split_file), "r", encoding="utf-8") as f:
        locked_doc = json.load(f)

    guard = LockedTestGuard(locked_split_doc=locked_doc)

    tv_file = tmp_path / "train_val_split.json"
    tv_res = create_or_load_train_val_split(
        all_records=records,
        gold_labels=gold_labels,
        locked_split_doc=locked_doc,
        guard=guard,
        split_file=str(tv_file),
        seeds_only=True,
    )
    for r in tv_res.train_records + tv_res.val_records:
        assert r.is_seed is True
        assert r.group_id in train_groups


def test_cross_source_near_duplicate_deduplication():
    """Verify deduplication removes cross-source duplicates but preserves within-template variants."""
    records: List[EvalRecord] = []
    gold_labels: Dict[str, str] = {}

    shared_text = "Important security alert: verify your account credentials immediately."

    # Dataset 1: SpamAssassin (loaded first)
    r_sa = EvalRecord(
        record_id="SA-001",
        normalized_text_sha256="hash_sa_1",
        dataset_name="spamassassin_2002",
        source_name="SpamAssassin",
        group_id="SA::grp::1",
        year=2002,
        synthetic=False,
        same_source_as_training=False,
        raw_email_text=shared_text,
    )
    records.append(r_sa)
    gold_labels[r_sa.record_id] = "SPAM"

    # Dataset 2: PhishFuzzer email nearly identical to SpamAssassin email (cross-source duplicate)
    r_pf_dup = EvalRecord(
        record_id="PF-dup-001",
        normalized_text_sha256="hash_pf_dup",
        dataset_name="phishfuzzer_v1",
        source_name="PhishFuzzer_Public",
        group_id="PhishFuzzer::grp::t1",
        year=2019,
        synthetic=False,
        same_source_as_training=False,
        raw_email_text="Important security alert: verify your account credentials immediately now.",
        is_seed=True,
    )
    records.append(r_pf_dup)
    gold_labels[r_pf_dup.record_id] = "PHISHING"

    # Dataset 2: PhishFuzzer template seed and rephrased variant (within-source, must NOT be dropped!)
    seed_text = "Your package delivery notice: please confirm your home delivery address."
    r_pf_seed = EvalRecord(
        record_id="PF-seed-002",
        normalized_text_sha256="hash_pf_seed",
        dataset_name="phishfuzzer_v1",
        source_name="PhishFuzzer_Private",
        group_id="PhishFuzzer::grp::t2",
        year=2019,
        synthetic=False,
        same_source_as_training=False,
        raw_email_text=seed_text,
        is_seed=True,
    )
    r_pf_var = EvalRecord(
        record_id="PF-var-002-1",
        normalized_text_sha256="hash_pf_var",
        dataset_name="phishfuzzer_v1",
        source_name="PhishFuzzer_Private",
        group_id="PhishFuzzer::grp::t2",
        year=2019,
        synthetic=False,
        same_source_as_training=False,
        raw_email_text="Your package shipment notice: please confirm your home shipment address.",
        is_seed=False,
    )
    records.extend([r_pf_seed, r_pf_var])
    gold_labels[r_pf_seed.record_id] = "PHISHING"
    gold_labels[r_pf_var.record_id] = "PHISHING"

    manifests = {
        "spamassassin_2002": DatasetManifestEntry(
            name="spamassassin_2002",
            source_name="SpamAssassin",
            path="sa.csv",
            format="csv",
            sha256="hash_sa",
            year=2002,
            synthetic=False,
            same_source_as_training=False,
            label_map_id="binary_spam_vs_legitimate",
            kept_rows=1,
        ),
        "phishfuzzer_v1": DatasetManifestEntry(
            name="phishfuzzer_v1",
            source_name="PhishFuzzer",
            path="data/raw/phishfuzzer",
            format="phishfuzzer_json",
            sha256="hash_pf",
            year=2020,
            synthetic=False,
            same_source_as_training=False,
            label_map_id="phishfuzzer_three_class",
            kept_rows=3,
        ),
    }

    kept = deduplicate_cross_source_near_duplicates(
        records=records,
        gold_labels=gold_labels,
        manifests_by_name=manifests,
        threshold=0.75,
    )

    kept_ids = {r.record_id for r in kept}
    # 1. SpamAssassin kept
    assert "SA-001" in kept_ids
    # 2. PhishFuzzer cross-source near-duplicate dropped
    assert "PF-dup-001" not in kept_ids
    assert manifests["phishfuzzer_v1"].dropped_near_dup_cross_source == 1
    # 3. PhishFuzzer seed and variant within the same template are BOTH kept
    assert "PF-seed-002" in kept_ids
    assert "PF-var-002-1" in kept_ids


def test_canary_zero_email_text_in_logs_and_reports(tmp_path, caplog):
    """Verify canary confidential email text never appears in logs, manifests, or Markdown reports."""
    canary_subj = "CANARY_SUBJECT_CONFIDENTIAL_883311"
    canary_body = "CANARY_BODY_CONFIDENTIAL_449922"
    canary_sender = "canary_sender_990011@secret.example.test"
    canary_url = "http://canary-secret-host.test/auth"
    canary_file = "canary_confidential_contract.docx"

    dir_path = tmp_path / "phishfuzzer"
    dir_path.mkdir()

    seed_row = _make_phishfuzzer_row(
        no=1,
        original_id="CANARY-01",
        subject=canary_subj,
        body=canary_body,
        sender=canary_sender,
        url=canary_url,
        file_name=canary_file,
    )
    var_row = _make_phishfuzzer_row(
        no=2,
        original_id="CANARY-01",
        subject=canary_subj + " variant",
        body=canary_body + " variant",
        sender=canary_sender,
        url=canary_url,
        file_name=canary_file,
    )

    (dir_path / "PhishFuzzer_emails_original_seed_v1.json").write_text(
        json.dumps([seed_row]), encoding="utf-8"
    )
    (dir_path / "PhishFuzzer_emails_entity_rephrased_v1.json").write_text(
        json.dumps([var_row]), encoding="utf-8"
    )

    with caplog.at_level(logging.DEBUG):
        res = inspect_phishfuzzer_directory(str(dir_path))

    assert res["status"] == "OK"
    assert res["raw_counts"]["seeds"] == 1
    assert res["raw_counts"]["variants"] == 1

    # Verify canary text never leaked to caplog
    for canary in (canary_subj, canary_body, canary_sender, canary_url, canary_file):
        assert canary not in caplog.text
        assert canary not in str(res)

    # Render a sample report record and verify text isolation
    sample_run_record = {
        "run_id": "EVAL-TEST-RUN-01",
        "created_at_utc": "2026-11-20T12:00:00Z",
        "split": {
            "split_hash": "dummy_split_hash",
            "reused_existing": False,
            "seed": 42,
            "test_fraction": 0.20,
            "train_reserved_count": 10,
            "test_count": 2,
            "near_dup_config": {"method": "char_ngram_jaccard", "shingle_size": 5, "threshold": 0.85},
            "near_duplicate_pairs_found": 0,
            "test_examples_excluded_near_dup": 0,
            "robustness_test_count": 1,
            "excluded_train_variant_count": 1,
        },
        "models": {
            "ml": {"model_file_sha256": "dummy_ml_sha", "calibration_status": "DEMO_ONLY"},
            "laya": {
                "package_version": "1.0.0",
                "checkpoint": "chk",
                "revision": "rev",
                "question_config_version": "1.0.0",
                "question_config_sha256": "dummy_q_sha_123456",
                "device": "cpu",
                "calibration_status": "UNVALIDATED",
            },
        },
        "limitations": {"limited": False, "reasons": []},
        "datasets": [
            {
                "name": "phishfuzzer_v1",
                "source_name": "PhishFuzzer",
                "format": "phishfuzzer_json",
                "year": 2020,
                "raw_rows": 2,
                "kept_rows": 2,
                "dropped_empty": 0,
                "dropped_unmapped_label": 0,
                "dropped_exact_dup_within_source": 0,
                "dropped_exact_dup_cross_source": 0,
                "dropped_near_dup_cross_source": 0,
                "sha256": "dummy_sha_phishfuzzer",
                "text_only_no_headers": True,
                "synthetic_fields_flagged": ["URL", "File"],
                "filter_counts": {"non_human": 0},
                "year_unknown_count": 0,
                "provenance_counts": {"private": 1, "public": 1},
            }
        ],
        "training_overlap": {"exact_overlap_count": 0, "unverified": []},
        "label_mismatches": [],
        "agents": {
            "ml": {"status": "UNAVAILABLE", "reason": "Test dummy"},
            "laya": {"status": "UNAVAILABLE", "reason": "Test dummy"},
        },
        "baselines": {
            "always_majority_class": {"status": "LABEL_MISMATCH", "reason": "Test dummy"},
            "keyword_rule_baseline": {"status": "LABEL_MISMATCH", "reason": "Test dummy"},
        },
        "robustness_evaluation": {"ran": False},
    }

    report_md = render_markdown_report(sample_run_record)
    assert "Header-based checks" in report_md
    assert "not testable on this dataset" in report_md
    assert "LLM-filled synthetic placeholders" in report_md
    assert "- **Robustness Set Count (Test-Template Variants):** 1" in report_md

    for canary in (canary_subj, canary_body, canary_sender, canary_url, canary_file):
        assert canary not in report_md


def test_load_datasets_with_synthetic_phishfuzzer(tmp_path):
    """Verify load_datasets cleanly loads and maps phishfuzzer_json using label_maps.yaml."""
    phish_dir = tmp_path / "phishfuzzer"
    phish_dir.mkdir()

    seed_row = _make_phishfuzzer_row(
        no=1,
        original_id="E2E-TMPL-1",
        subject="Payment Pending",
        body="Invoice attached for review.",
        threat_type="Phishing",
        source="Manual",
        year=2018,
    )
    var_row = _make_phishfuzzer_row(
        no=2,
        original_id="E2E-TMPL-1",
        subject="Payment Due",
        body="Invoice rephrased review.",
        threat_type="Valid",
        source="Kaggle",
        year=2019,
    )
    dropped_row = _make_phishfuzzer_row(
        no=3,
        original_id="E2E-TMPL-2",
        subject="Old email",
        body="Old text",
        threat_type="Spam",
        source="Manual",
        year=2024,  # > 2020, dropped by max_year
    )

    (phish_dir / "PhishFuzzer_emails_original_seed_v1.json").write_text(
        json.dumps([seed_row, dropped_row]), encoding="utf-8"
    )
    (phish_dir / "PhishFuzzer_emails_entity_rephrased_v1.json").write_text(
        json.dumps([var_row]), encoding="utf-8"
    )

    ds_cfg = {
        "datasets": [
            {
                "name": "phishfuzzer_test",
                "source_name": "PhishFuzzer",
                "path": str(phish_dir),
                "format": "phishfuzzer_json",
                "text_columns": {"subject": "Subject", "body": "Body"},
                "label_column": "Type",
                "label_map_id": "phishfuzzer_three_class",
                "group_column": "Original_ID",
                "template_column": "Original_ID",
                "text_only_no_headers": True,
                "filters": {"human_only": True, "max_year": 2020, "seeds_only": True},
                "provenance": {"private_source_values": ["Manual"], "public_synthetic_fields": ["URL", "File"]},
                "synthetic": False,
                "same_source_as_training": False,
                "enabled": True,
            }
        ]
    }
    ds_yaml = tmp_path / "test_datasets.yaml"
    ds_yaml.write_text(yaml.dump(ds_cfg), encoding="utf-8")

    corpus = load_datasets(
        datasets_yaml_path=str(ds_yaml),
        label_maps_yaml_path=os.path.join(os.getcwd(), "eval", "label_maps.yaml"),
        base_dir=str(tmp_path),
    )

    assert len(corpus.manifests) == 1
    m = corpus.manifests[0]
    assert m.raw_rows == 3
    assert m.kept_rows == 2
    assert m.filter_counts.get("year_gt_max") == 1
    assert m.text_only_no_headers is True
    assert m.provenance_counts == {"private": 1, "public": 1}
    assert "URL" in m.synthetic_fields_flagged
    assert "File" in m.synthetic_fields_flagged

    # Gold label checks: Phishing -> PHISHING, Valid -> LEGITIMATE
    labels = set(corpus.gold_labels.values())
    assert "PHISHING" in labels
    assert "LEGITIMATE" in labels

    # Records checks
    assert len(corpus.records) == 2
    rec_by_role = {r.variant_role: r for r in corpus.records}
    assert rec_by_role["seed"].is_seed is True
    assert rec_by_role["seed"].source_name == "PhishFuzzer_Private"
    assert rec_by_role["entity_rephrased"].is_seed is False
    assert rec_by_role["entity_rephrased"].source_name == "PhishFuzzer_Public"
    # Both share identical group_id from Original_ID
    assert rec_by_role["seed"].group_id == rec_by_role["entity_rephrased"].group_id

