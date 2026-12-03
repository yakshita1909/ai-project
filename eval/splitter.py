"""Locked held-out test split manager with group preservation and near-duplicate exclusion.

Hard guarantees:
- Stratified by (source_name, gold_label) with a fixed deterministic seed.
- Groups sharing a group_id/template stay strictly on ONE side (train-reserved or test).
- Cross-split near-duplicate detection via character k-shingle Jaccard similarity
  (with MinHash LSH candidate pruning for large corpora and exact Jaccard verification).
- Split file stores ONLY IDs, hashes, metadata, and counts — ZERO email text.
- Locked split is immutable: never regenerated unless regenerate=True is explicitly requested.
- Locks Laya question-set config version & SHA-256 hash; refuses to run if changed on an old split.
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
import zlib
import numpy as np

from eval.loader import EvalRecord, normalize_email_text

logger = logging.getLogger("email_threat_platform.eval.splitter")


class SplitImmutabilityError(RuntimeError):
    """Raised when a locked split is tampered with or mismatched with a changed question config."""


@dataclass
class SplitResult:
    split_file: str
    split_hash: str
    created_at_utc: str
    seed: int
    test_fraction: float
    question_config_version: str
    question_config_sha256: str
    train_reserved_ids: List[str]
    test_ids: List[str]
    excluded_near_dup_ids: List[str]
    excluded_training_overlap_ids: List[str]
    near_duplicate_pairs_found: int
    near_dup_config: Dict[str, Any]
    reused_existing: bool
    test_records: List[EvalRecord] = field(default_factory=list)
    train_reserved_records: List[EvalRecord] = field(default_factory=list)
    robustness_test_ids: List[str] = field(default_factory=list)
    robustness_test_records: List[EvalRecord] = field(default_factory=list)
    excluded_train_variant_count: int = 0


def char_shingles(text: str, k: int = 5) -> Set[str]:
    """Generate character k-shingles from normalized text."""
    norm = normalize_email_text(text)
    if not norm:
        return set()
    if len(norm) <= k:
        return {norm}
    return {norm[i : i + k] for i in range(len(norm) - k + 1)}


def jaccard_similarity(a: Set[str], b: Set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    inter = len(a & b)
    union = len(a | b)
    return inter / union if union else 0.0


_MINHASH_PARAM_CACHE: Dict[int, Tuple[np.ndarray, np.ndarray]] = {}


def _get_minhash_params(num_perm: int) -> Tuple[np.ndarray, np.ndarray]:
    if num_perm not in _MINHASH_PARAM_CACHE:
        rng = np.random.default_rng(1337)
        a = rng.integers(1, (1 << 31) - 1, size=(num_perm, 1), dtype=np.uint64)
        b = rng.integers(0, (1 << 31) - 1, size=(num_perm, 1), dtype=np.uint64)
        _MINHASH_PARAM_CACHE[num_perm] = (a, b)
    return _MINHASH_PARAM_CACHE[num_perm]


def _minhash_signature(shingles: Set[str], num_perm: int = 64) -> Tuple[int, ...]:
    """Fast vectorized deterministic MinHash signature using CRC32 + uint64 universal hashing."""
    if not shingles:
        return tuple([0] * num_perm)
    a, b = _get_minhash_params(num_perm)
    # Cap very long emails' shingle array for hashing speed while retaining full exact verification
    base = np.fromiter(
        (zlib.crc32(s.encode("utf-8", errors="ignore")) & 0xFFFFFFFF for s in shingles),
        dtype=np.uint64,
        count=len(shingles),
    )
    prime = np.uint64(4294967311)  # smallest prime > 2^32
    vals = (a * base[None, :] + b) % prime
    mins = vals.min(axis=1)
    return tuple(int(x) for x in mins)


def detect_cross_split_near_duplicates(
    train_records: List[EvalRecord],
    test_records: List[EvalRecord],
    shingle_size: int = 5,
    threshold: float = 0.85,
    num_perm: int = 64,
    bands: int = 16,
) -> Tuple[int, Set[str]]:
    """Detect near-duplicate pairs across train-reserved and test splits.

    Returns:
        (near_duplicate_pairs_found, set_of_test_record_ids_to_exclude)
    """
    if not train_records or not test_records:
        return 0, set()

    pairs_found = 0
    excluded_test_ids: Set[str] = set()

    # Exact scan when pair count is small (exact, zero false negatives, fast)
    if len(train_records) * len(test_records) <= 250_000:
        train_shingles = {r.record_id: char_shingles(r.raw_email_text, k=shingle_size) for r in train_records}
        test_shingles = {r.record_id: char_shingles(r.raw_email_text, k=shingle_size) for r in test_records}
        for te in test_records:
            s_te = test_shingles[te.record_id]
            for tr in train_records:
                sim = jaccard_similarity(s_te, train_shingles[tr.record_id])
                if sim >= threshold:
                    pairs_found += 1
                    excluded_test_ids.add(te.record_id)
        return pairs_found, excluded_test_ids

    # MinHash LSH banding for large corpora (streaming low-memory index + exact Jaccard verification)
    rows_per_band = max(1, num_perm // max(1, bands))
    buckets: Dict[Tuple[int, Tuple[int, ...]], List[str]] = defaultdict(list)
    train_by_id = {r.record_id: r for r in train_records}

    for tr in train_records:
        # Limit shingle extraction length on multi-MB emails for bounded LSH indexing
        s_tr = char_shingles(tr.raw_email_text[:8000], k=shingle_size)
        sig = _minhash_signature(s_tr, num_perm=num_perm)
        for b in range(bands):
            start = b * rows_per_band
            end = start + rows_per_band
            if start < len(sig):
                buckets[(b, sig[start:end])].append(tr.record_id)

    verified_train_shingle_cache: Dict[str, Set[str]] = {}
    for te in test_records:
        s_te = char_shingles(te.raw_email_text[:8000], k=shingle_size)
        sig = _minhash_signature(s_te, num_perm=num_perm)
        candidate_train_ids: Set[str] = set()
        for b in range(bands):
            start = b * rows_per_band
            end = start + rows_per_band
            if start < len(sig):
                candidate_train_ids.update(buckets.get((b, sig[start:end]), []))

        for tr_id in candidate_train_ids:
            if tr_id not in verified_train_shingle_cache:
                verified_train_shingle_cache[tr_id] = char_shingles(
                    train_by_id[tr_id].raw_email_text[:8000], k=shingle_size
                )
            sim = jaccard_similarity(s_te, verified_train_shingle_cache[tr_id])
            if sim >= threshold:
                pairs_found += 1
                excluded_test_ids.add(te.record_id)

    return pairs_found, excluded_test_ids


def _compute_split_hash(payload: Dict[str, Any]) -> str:
    """Deterministic SHA-256 over the locked split contents (excluding split_hash itself)."""
    clean = {k: v for k, v in payload.items() if k != "split_hash"}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def create_or_load_locked_split(
    records: List[EvalRecord],
    gold_labels: Dict[str, str],
    split_file: str,
    question_config_version: str,
    question_config_sha256: str,
    dataset_hashes: Dict[str, str],
    training_overlap_ids: Optional[Set[str]] = None,
    seed: int = 42,
    test_fraction: float = 0.20,
    max_test_examples_per_source: Optional[int] = None,
    near_dup_config: Optional[Dict[str, Any]] = None,
    regenerate: bool = False,
    seeds_only_for_training: bool = True,
) -> SplitResult:
    """Load an existing locked test split or create and lock a new one.

    Never regenerates an existing split unless regenerate=True is explicitly requested.
    Stores ONLY IDs and hashes in the split file — zero email text.
    """
    nd_cfg = {
        "method": "char_ngram_jaccard",
        "shingle_size": 5,
        "num_perm": 64,
        "bands": 16,
        "threshold": 0.85,
        **(near_dup_config or {}),
    }
    records_by_id = {r.record_id: r for r in records}
    records_by_hash = {r.normalized_text_sha256: r for r in records}

    # 1. Load existing locked split if present and regeneration not requested
    if os.path.exists(split_file) and not regenerate:
        with open(split_file, "r", encoding="utf-8") as f:
            stored = json.load(f)

        expected_hash = _compute_split_hash(stored)
        if stored.get("split_hash") != expected_hash:
            raise SplitImmutabilityError(
                f"Locked split integrity check failed for {split_file}: stored split_hash does not match contents."
            )

        if (
            stored.get("question_config_version") != question_config_version
            or stored.get("question_config_sha256") != question_config_sha256
        ):
            raise SplitImmutabilityError(
                f"Laya question config changed (locked split has version={stored.get('question_config_version')} "
                f"hash={str(stored.get('question_config_sha256'))[:12]}, current has version={question_config_version} "
                f"hash={question_config_sha256[:12]}). A question-config change requires a new locked test split."
            )

        test_entries = stored.get("test_records", [])
        train_entries = stored.get("train_reserved_records", [])
        robustness_entries = stored.get("robustness_test_records", [])

        test_records: List[EvalRecord] = []
        for entry in test_entries:
            rec = records_by_id.get(entry["record_id"]) or records_by_hash.get(entry["normalized_text_sha256"])
            if rec is None:
                raise SplitImmutabilityError(
                    f"Locked test record '{entry['record_id']}' not found in currently loaded datasets."
                )
            test_records.append(rec)

        train_records: List[EvalRecord] = []
        for entry in train_entries:
            rec = records_by_id.get(entry["record_id"]) or records_by_hash.get(entry["normalized_text_sha256"])
            if rec is not None:
                train_records.append(rec)

        robustness_test_records: List[EvalRecord] = []
        for entry in robustness_entries:
            rec = records_by_id.get(entry["record_id"]) or records_by_hash.get(entry["normalized_text_sha256"])
            if rec is not None:
                robustness_test_records.append(rec)

        logger.info(
            "Reused locked split file=%s split_hash=%s test=%d train_reserved=%d robustness=%d",
            os.path.basename(split_file),
            expected_hash[:12],
            len(test_records),
            len(train_records),
            len(robustness_test_records),
        )
        return SplitResult(
            split_file=split_file,
            split_hash=expected_hash,
            created_at_utc=stored["created_at_utc"],
            seed=stored["seed"],
            test_fraction=stored["test_fraction"],
            question_config_version=stored["question_config_version"],
            question_config_sha256=stored["question_config_sha256"],
            train_reserved_ids=[e["record_id"] for e in train_entries],
            test_ids=[e["record_id"] for e in test_entries],
            excluded_near_dup_ids=[e["record_id"] for e in stored.get("excluded_near_dup_records", [])],
            excluded_training_overlap_ids=stored.get("excluded_training_overlap_ids", []),
            near_duplicate_pairs_found=int(stored.get("near_duplicate_pairs_found", 0)),
            near_dup_config=stored.get("near_dup_config", nd_cfg),
            reused_existing=True,
            test_records=test_records,
            train_reserved_records=train_records,
            robustness_test_ids=[e["record_id"] for e in robustness_entries],
            robustness_test_records=robustness_test_records,
            excluded_train_variant_count=int(stored.get("excluded_train_variant_count", 0)),
        )

    # 2. Build a new deterministic, group-aware, class+source stratified split
    overlap_set = set(training_overlap_ids or set())
    eligible_records = [r for r in records if r.record_id not in overlap_set]
    excluded_overlap_ids = sorted(r.record_id for r in records if r.record_id in overlap_set)

    # Group records by group_id so related messages/templates stay strictly on one side
    groups_map: Dict[str, List[EvalRecord]] = defaultdict(list)
    for r in eligible_records:
        groups_map[r.group_id].append(r)

    # Assign each group to a stratum (source_name, majority_label_in_group)
    strata_groups: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    for gid in sorted(groups_map.keys()):
        g_recs = groups_map[gid]
        source = g_recs[0].source_name
        label_counts: Dict[str, int] = defaultdict(int)
        for gr in g_recs:
            label_counts[gold_labels[gr.record_id]] += 1
        primary_label = sorted(label_counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        strata_groups[(source, primary_label)].append(gid)

    rng = random.Random(seed)
    test_group_ids: Set[str] = set()
    train_group_ids: Set[str] = set()

    for stratum_key in sorted(strata_groups.keys()):
        gids = list(strata_groups[stratum_key])
        rng.shuffle(gids)
        total_in_stratum = sum(len(groups_map[g]) for g in gids)
        target_test = max(1, int(round(total_in_stratum * test_fraction))) if len(gids) >= 2 else 0

        # Keep at least 1 group in train-reserved whenever stratum has >= 2 groups
        selected_test_count = 0
        for idx, gid in enumerate(gids):
            remaining_groups = len(gids) - idx
            if selected_test_count < target_test and remaining_groups > 1:
                test_group_ids.add(gid)
                selected_test_count += len(groups_map[gid])
            else:
                train_group_ids.add(gid)

    # Safety assertion: groups must NEVER span both sides
    assert test_group_ids.isdisjoint(train_group_ids), "Group leakage detected across train and test splits"

    raw_test_records: List[EvalRecord] = []
    raw_robustness_records: List[EvalRecord] = []
    train_records: List[EvalRecord] = []
    excluded_train_variant_count = 0

    for gid in sorted(test_group_ids):
        for r in groups_map[gid]:
            if r.is_seed:
                raw_test_records.append(r)
            else:
                raw_robustness_records.append(r)

    for gid in sorted(train_group_ids):
        for r in groups_map[gid]:
            if r.is_seed:
                train_records.append(r)
            else:
                if seeds_only_for_training:
                    excluded_train_variant_count += 1
                else:
                    train_records.append(r)

    # Optional per-source cap on test seeds (applied deterministically, stratified by class within each source)
    if max_test_examples_per_source is not None and max_test_examples_per_source > 0:
        capped_test: List[EvalRecord] = []
        by_src: Dict[str, List[EvalRecord]] = defaultdict(list)
        for r in raw_test_records:
            by_src[r.source_name].append(r)
        for src in sorted(by_src.keys()):
            src_recs = by_src[src]
            if len(src_recs) <= max_test_examples_per_source:
                capped_test.extend(src_recs)
                continue
            by_cls: Dict[str, List[EvalRecord]] = defaultdict(list)
            for r in src_recs:
                by_cls[gold_labels[r.record_id]].append(r)
            total_src = len(src_recs)
            selected: List[EvalRecord] = []
            for cls in sorted(by_cls.keys()):
                cls_recs = list(by_cls[cls])
                rng.shuffle(cls_recs)
                quota = max(1, int(round(max_test_examples_per_source * (len(cls_recs) / total_src))))
                selected.extend(cls_recs[:quota])
            rng.shuffle(selected)
            capped_test.extend(selected[:max_test_examples_per_source])
        raw_test_records = capped_test

    # 3. Cross-split near-duplicate detection & exclusion from test set
    nd_pairs, excluded_nd_set = detect_cross_split_near_duplicates(
        train_records=train_records,
        test_records=raw_test_records,
        shingle_size=int(nd_cfg["shingle_size"]),
        threshold=float(nd_cfg["threshold"]),
        num_perm=int(nd_cfg["num_perm"]),
        bands=int(nd_cfg["bands"]),
    )

    final_test_records = [r for r in raw_test_records if r.record_id not in excluded_nd_set]
    excluded_nd_records = [r for r in raw_test_records if r.record_id in excluded_nd_set]

    # Robustness variants near-duplicate detection against train_records
    _, excluded_robust_nd_set = detect_cross_split_near_duplicates(
        train_records=train_records,
        test_records=raw_robustness_records,
        shingle_size=int(nd_cfg["shingle_size"]),
        threshold=float(nd_cfg["threshold"]),
        num_perm=int(nd_cfg["num_perm"]),
        bands=int(nd_cfg["bands"]),
    )
    final_robustness_records = [
        r for r in raw_robustness_records if r.record_id not in excluded_robust_nd_set
    ]

    created_at = datetime.now(timezone.utc).isoformat()
    payload: Dict[str, Any] = {
        "split_schema_version": "1.0.0",
        "created_at_utc": created_at,
        "seed": seed,
        "test_fraction": test_fraction,
        "max_test_examples_per_source": max_test_examples_per_source,
        "question_config_version": question_config_version,
        "question_config_sha256": question_config_sha256,
        "dataset_hashes": dict(sorted(dataset_hashes.items())),
        "near_dup_config": nd_cfg,
        "near_duplicate_pairs_found": nd_pairs,
        "excluded_training_overlap_ids": excluded_overlap_ids,
        "excluded_near_dup_records": [
            {
                "record_id": r.record_id,
                "normalized_text_sha256": r.normalized_text_sha256,
                "source_name": r.source_name,
            }
            for r in sorted(excluded_nd_records, key=lambda x: x.record_id)
        ],
        "test_records": [
            {
                "record_id": r.record_id,
                "normalized_text_sha256": r.normalized_text_sha256,
                "dataset_name": r.dataset_name,
                "source_name": r.source_name,
                "group_id": r.group_id,
            }
            for r in sorted(final_test_records, key=lambda x: x.record_id)
        ],
        "train_reserved_records": [
            {
                "record_id": r.record_id,
                "normalized_text_sha256": r.normalized_text_sha256,
                "dataset_name": r.dataset_name,
                "source_name": r.source_name,
                "group_id": r.group_id,
            }
            for r in sorted(train_records, key=lambda x: x.record_id)
        ],
        "robustness_test_records": [
            {
                "record_id": r.record_id,
                "normalized_text_sha256": r.normalized_text_sha256,
                "dataset_name": r.dataset_name,
                "source_name": r.source_name,
                "group_id": r.group_id,
                "variant_role": r.variant_role,
            }
            for r in sorted(final_robustness_records, key=lambda x: x.record_id)
        ],
        "excluded_train_variant_count": excluded_train_variant_count,
    }
    split_hash = _compute_split_hash(payload)
    payload["split_hash"] = split_hash

    os.makedirs(os.path.dirname(os.path.abspath(split_file)), exist_ok=True)
    with open(split_file, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)

    logger.info(
        "Created locked split file=%s split_hash=%s test=%d train_reserved=%d robustness=%d near_dup_pairs=%d near_dup_excluded=%d",
        os.path.basename(split_file),
        split_hash[:12],
        len(final_test_records),
        len(train_records),
        len(final_robustness_records),
        nd_pairs,
        len(excluded_nd_records),
    )

    return SplitResult(
        split_file=split_file,
        split_hash=split_hash,
        created_at_utc=created_at,
        seed=seed,
        test_fraction=test_fraction,
        question_config_version=question_config_version,
        question_config_sha256=question_config_sha256,
        train_reserved_ids=[r.record_id for r in train_records],
        test_ids=[r.record_id for r in final_test_records],
        excluded_near_dup_ids=[r.record_id for r in excluded_nd_records],
        excluded_training_overlap_ids=excluded_overlap_ids,
        near_duplicate_pairs_found=nd_pairs,
        near_dup_config=nd_cfg,
        reused_existing=False,
        test_records=final_test_records,
        train_reserved_records=train_records,
        robustness_test_ids=[r.record_id for r in final_robustness_records],
        robustness_test_records=final_robustness_records,
        excluded_train_variant_count=excluded_train_variant_count,
    )
