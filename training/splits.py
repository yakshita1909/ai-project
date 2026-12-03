"""Train / Validation split builder derived strictly from train_reserved records.

Hard guarantees:
- NEVER touches locked test records (enforced by LockedTestGuard).
- Group-aware and stratified by (source_name, gold_label) using fixed seed.
- Detects and excludes cross-split near-duplicates between train and validation.
- Re-verifies zero exact or near-duplicate overlap between (train + validation) and locked test.
- Stores ONLY IDs and hashes in eval/splits/train_val_split.json — zero email text.
"""
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
import random
from typing import Any, Dict, List, Optional, Set, Tuple

from eval.loader import EvalRecord
from eval.splitter import detect_cross_split_near_duplicates
from training.guards import LockedTestGuard, TestSetLeakageError

logger = logging.getLogger("email_threat_platform.training.splits")


@dataclass
class TrainValSplit:
    split_file: str
    split_hash: str
    parent_locked_split_hash: str
    created_at_utc: str
    seed: int
    val_fraction: float
    train_records: List[EvalRecord]
    val_records: List[EvalRecord]
    excluded_train_val_near_dup_ids: List[str]
    train_val_near_dup_pairs: int
    reused_existing: bool


def _compute_hash(payload: Dict[str, Any]) -> str:
    clean = {k: v for k, v in payload.items() if k != "split_hash"}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def create_or_load_train_val_split(
    all_records: List[EvalRecord],
    gold_labels: Dict[str, str],
    locked_split_doc: Dict[str, Any],
    guard: LockedTestGuard,
    split_file: str,
    seed: int = 101,
    val_fraction: float = 0.15,
    near_dup_config: Optional[Dict[str, Any]] = None,
    regenerate: bool = False,
    seeds_only: bool = True,
) -> TrainValSplit:
    """Create or load a group-aware train/val split strictly inside train_reserved_records."""
    nd_cfg = {
        "method": "char_ngram_jaccard",
        "shingle_size": 5,
        "num_perm": 64,
        "bands": 16,
        "threshold": 0.85,
        **(near_dup_config or {}),
    }

    parent_hash = str(locked_split_doc["split_hash"])
    train_reserved_id_set = {
        e["record_id"] for e in locked_split_doc.get("train_reserved_records", [])
    }
    records_by_id = {r.record_id: r for r in all_records}
    records_by_hash = {r.normalized_text_sha256: r for r in all_records}

    # Resolve train-reserved records ONLY (never test records), respecting seeds_only filter
    reserved_records = [
        records_by_id[rid]
        for rid in sorted(train_reserved_id_set)
        if rid in records_by_id and (not seeds_only or getattr(records_by_id[rid], "is_seed", True))
    ]
    guard.assert_no_test_contamination(reserved_records, context="train_reserved_pool")

    # 1. Reuse existing train/val split if valid and matching parent locked split
    if os.path.isfile(split_file) and not regenerate:
        with open(split_file, "r", encoding="utf-8") as f:
            stored = json.load(f)
        expected = _compute_hash(stored)
        if stored.get("split_hash") == expected and stored.get("parent_locked_split_hash") == parent_hash:
            train_recs = [
                records_by_id.get(e["record_id"]) or records_by_hash.get(e["normalized_text_sha256"])
                for e in stored.get("train_records", [])
            ]
            val_recs = [
                records_by_id.get(e["record_id"]) or records_by_hash.get(e["normalized_text_sha256"])
                for e in stored.get("val_records", [])
            ]
            train_recs = [r for r in train_recs if r is not None]
            val_recs = [r for r in val_recs if r is not None]
            guard.assert_no_test_contamination(train_recs, context="loaded_train_split")
            guard.assert_no_test_contamination(val_recs, context="loaded_val_split")

            return TrainValSplit(
                split_file=split_file,
                split_hash=expected,
                parent_locked_split_hash=parent_hash,
                created_at_utc=stored["created_at_utc"],
                seed=int(stored["seed"]),
                val_fraction=float(stored["val_fraction"]),
                train_records=train_recs,
                val_records=val_recs,
                excluded_train_val_near_dup_ids=[
                    e["record_id"] for e in stored.get("excluded_near_dup_records", [])
                ],
                train_val_near_dup_pairs=int(stored.get("near_duplicate_pairs_found", 0)),
                reused_existing=True,
            )

    # 2. Build deterministic group-aware stratified train/val split from train_reserved ONLY
    groups_map: Dict[str, List[EvalRecord]] = defaultdict(list)
    for r in reserved_records:
        groups_map[r.group_id].append(r)

    strata_groups: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    for gid in sorted(groups_map.keys()):
        g_recs = groups_map[gid]
        src = g_recs[0].source_name
        lbl_counts: Dict[str, int] = defaultdict(int)
        for gr in g_recs:
            lbl_counts[gold_labels[gr.record_id]] += 1
        primary = sorted(lbl_counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        strata_groups[(src, primary)].append(gid)

    rng = random.Random(seed)
    val_group_ids: Set[str] = set()
    train_group_ids: Set[str] = set()

    for stratum_key in sorted(strata_groups.keys()):
        gids = list(strata_groups[stratum_key])
        rng.shuffle(gids)
        total_in_stratum = sum(len(groups_map[g]) for g in gids)
        target_val = max(1, int(round(total_in_stratum * val_fraction))) if len(gids) >= 2 else 0
        picked_val = 0
        for idx, gid in enumerate(gids):
            remaining = len(gids) - idx
            if picked_val < target_val and remaining > 1:
                val_group_ids.add(gid)
                picked_val += len(groups_map[gid])
            else:
                train_group_ids.add(gid)

    assert val_group_ids.isdisjoint(train_group_ids), "Group leakage across train and validation splits"

    raw_train = [r for gid in sorted(train_group_ids) for r in groups_map[gid]]
    raw_val = [r for gid in sorted(val_group_ids) for r in groups_map[gid]]

    # Exclude near-duplicates from validation relative to train
    nd_pairs, excluded_nd_set = detect_cross_split_near_duplicates(
        train_records=raw_train,
        test_records=raw_val,
        shingle_size=int(nd_cfg["shingle_size"]),
        threshold=float(nd_cfg["threshold"]),
        num_perm=int(nd_cfg["num_perm"]),
        bands=int(nd_cfg["bands"]),
    )

    final_val = [r for r in raw_val if r.record_id not in excluded_nd_set]
    excluded_nd_recs = [r for r in raw_val if r.record_id in excluded_nd_set]

    # Strict leakage guard check
    guard.assert_no_test_contamination(raw_train, context="new_train_split")
    guard.assert_no_test_contamination(final_val, context="new_val_split")
    if not {r.normalized_text_sha256 for r in raw_train}.isdisjoint({r.normalized_text_sha256 for r in final_val}):
        raise TestSetLeakageError("Exact hash overlap detected between train and validation splits.")

    created_at = datetime.now(timezone.utc).isoformat()
    payload: Dict[str, Any] = {
        "split_schema_version": "1.0.0",
        "created_at_utc": created_at,
        "parent_locked_split_hash": parent_hash,
        "seed": seed,
        "val_fraction": val_fraction,
        "near_dup_config": nd_cfg,
        "near_duplicate_pairs_found": nd_pairs,
        "excluded_near_dup_records": [
            {
                "record_id": r.record_id,
                "normalized_text_sha256": r.normalized_text_sha256,
                "source_name": r.source_name,
            }
            for r in sorted(excluded_nd_recs, key=lambda x: x.record_id)
        ],
        "train_records": [
            {
                "record_id": r.record_id,
                "normalized_text_sha256": r.normalized_text_sha256,
                "dataset_name": r.dataset_name,
                "source_name": r.source_name,
                "group_id": r.group_id,
            }
            for r in sorted(raw_train, key=lambda x: x.record_id)
        ],
        "val_records": [
            {
                "record_id": r.record_id,
                "normalized_text_sha256": r.normalized_text_sha256,
                "dataset_name": r.dataset_name,
                "source_name": r.source_name,
                "group_id": r.group_id,
            }
            for r in sorted(final_val, key=lambda x: x.record_id)
        ],
    }
    split_hash = _compute_hash(payload)
    payload["split_hash"] = split_hash

    os.makedirs(os.path.dirname(os.path.abspath(split_file)), exist_ok=True)
    with open(split_file, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)

    logger.info(
        "Created train/val split file=%s hash=%s train=%d val=%d near_dup_pairs=%d near_dup_excluded=%d",
        os.path.basename(split_file),
        split_hash[:12],
        len(raw_train),
        len(final_val),
        nd_pairs,
        len(excluded_nd_recs),
    )

    return TrainValSplit(
        split_file=split_file,
        split_hash=split_hash,
        parent_locked_split_hash=parent_hash,
        created_at_utc=created_at,
        seed=seed,
        val_fraction=val_fraction,
        train_records=raw_train,
        val_records=final_val,
        excluded_train_val_near_dup_ids=[r.record_id for r in excluded_nd_recs],
        train_val_near_dup_pairs=nd_pairs,
        reused_existing=False,
    )
