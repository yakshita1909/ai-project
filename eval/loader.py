"""Safe offline dataset loader, cleaner, exact deduplicator, and label isolator.

Hard safety guarantees:
- Reads local files only (CSV, JSONL, or folders of .eml). Zero network calls.
- Text-only processing: never opens URLs, never executes attachments.
- True labels are kept strictly isolated in a separate dict keyed by record_id.
  EvalRecord contains NO label attribute and labels never enter EmailParser or agent inputs.
- Never silently converts SPAM labels into PHISHING labels or guesses unmapped labels.
- Logs contain IDs, counts, and hashes ONLY — never raw email content.
"""
from collections import Counter, defaultdict
import csv
from dataclasses import dataclass, field
import hashlib
import json
import logging
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple
import yaml
import zlib
import numpy as np

from core.models import EvidenceItem
from core.parser import EmailParser

logger = logging.getLogger("email_threat_platform.eval.loader")

CANONICAL_AGENT_CLASSES = ("PHISHING", "SPAM", "SUSPICIOUS", "LEGITIMATE")

# Safely raise CSV field limit for large real-world emails
try:
    csv.field_size_limit(10_000_000)
except OverflowError:
    csv.field_size_limit(2_147_483_647)


@dataclass(frozen=True)
class EvalRecord:
    """Label-free evaluation record passed into the parsing/agent pipeline.

    Deliberately has NO label field so gold labels cannot accidentally leak into agents.
    """
    record_id: str
    normalized_text_sha256: str
    dataset_name: str
    source_name: str
    group_id: str
    year: Optional[int]
    synthetic: bool
    same_source_as_training: bool
    raw_email_text: str
    is_eml: bool = False
    is_seed: bool = True
    variant_role: str = "seed"
    provenance_tier: Optional[str] = None
    synthetic_fields: Tuple[str, ...] = ()
    text_only_no_headers: bool = False


@dataclass
class DatasetManifestEntry:
    name: str
    source_name: str
    path: str
    format: str
    sha256: str
    year: Optional[int]
    synthetic: bool
    same_source_as_training: bool
    label_map_id: str
    raw_rows: int = 0
    kept_rows: int = 0
    dropped_empty: int = 0
    dropped_unmapped_label: int = 0
    dropped_exact_dup_within_source: int = 0
    dropped_exact_dup_cross_source: int = 0
    dropped_near_dup_cross_source: int = 0
    canonical_class_counts: Dict[str, int] = field(default_factory=dict)
    compatible_agents: List[str] = field(default_factory=list)
    file_hashes: Dict[str, str] = field(default_factory=dict)
    filter_counts: Dict[str, int] = field(default_factory=dict)
    year_unknown_count: int = 0
    provenance_counts: Dict[str, int] = field(default_factory=dict)
    synthetic_fields_flagged: List[str] = field(default_factory=list)
    text_only_no_headers: bool = False


@dataclass
class LabelMismatchEntry:
    dataset_name: str
    source_name: str
    agent_id: str
    reason: str
    observed_raw_labels: List[str] = field(default_factory=list)
    observed_canonical_labels: List[str] = field(default_factory=list)


@dataclass
class LoadedCorpus:
    records: List[EvalRecord]
    gold_labels: Dict[str, str]
    manifests: List[DatasetManifestEntry]
    label_mismatches: List[LabelMismatchEntry]
    cleaning_summary: Dict[str, int]
    training_overlap: Dict[str, Any]
    compatible_agents_by_dataset: Dict[str, Set[str]]


def normalize_email_text(text: str) -> str:
    """Normalize text deterministically for exact deduplication and overlap hashing."""
    if not text:
        return ""
    return re.sub(r"\s+", " ", text.strip().lower())


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_directory(dir_path: str) -> str:
    """Compute a deterministic hash over all .eml files inside a directory tree."""
    h = hashlib.sha256()
    entries = []
    for root, _, files in os.walk(dir_path):
        for fname in sorted(files):
            if fname.lower().endswith(".eml"):
                full = os.path.join(root, fname)
                rel = os.path.relpath(full, dir_path).replace("\\", "/")
                entries.append((rel, sha256_file(full)))
    for rel, fhash in sorted(entries):
        h.update(f"{rel}:{fhash}\n".encode("utf-8"))
    return h.hexdigest()


def load_yaml_file(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Expected YAML mapping in {path}")
    return data


def _compose_rfc5322_text(
    subject: str = "",
    body: str = "",
    sender: str = "",
    date_str: str = "",
    combined: str = "",
) -> str:
    """Build safe plain-text RFC 5322 message for EmailParser without label metadata."""
    if combined and not body:
        # Combined text column (e.g., subject + body merged)
        clean_combined = combined.strip()
        if re.match(r"^(?:From|Subject|Date|Received):", clean_combined, flags=re.IGNORECASE):
            return clean_combined
        return f"Subject: \r\n\r\n{clean_combined}"

    headers = []
    if sender and sender.strip():
        headers.append(f"From: {sender.strip()}")
    if date_str and date_str.strip():
        headers.append(f"Date: {date_str.strip()}")
    clean_subj = re.sub(r"[\r\n]+", " ", (subject or "").strip())
    headers.append(f"Subject: {clean_subj}")
    return "\r\n".join(headers) + "\r\n\r\n" + (body or "").strip()


def _extract_group_id(
    row: Dict[str, Any],
    source_name: str,
    group_col: Optional[str],
    template_col: Optional[str],
    record_id: str,
) -> str:
    """Determine group identifier so related emails/templates remain on one side of the split."""
    for col in (group_col, template_col):
        if col and col in row and str(row.get(col) or "").strip():
            val = str(row[col]).strip()
            prefix = "PhishFuzzer" if (col == "Original_ID" or "phishfuzzer" in source_name.lower()) else source_name
            return f"{prefix}::grp::{sha256_text(val)[:16]}"
    # Default: unique per record so unrelated messages stay independent
    return f"{source_name}::rec::{record_id}"


def _read_source_rows(
    ds_cfg: Dict[str, Any],
    base_dir: str,
) -> Tuple[List[Dict[str, Any]], str, Dict[str, Any]]:
    """Read raw rows from CSV, JSONL, eml_dir, or phishfuzzer_json without touching network or executing anything."""
    fmt = str(ds_cfg.get("format", "")).strip().lower()
    raw_path = str(ds_cfg.get("path", "")).strip()
    full_path = raw_path if os.path.isabs(raw_path) else os.path.join(base_dir, raw_path)

    if not os.path.exists(full_path):
        raise FileNotFoundError(f"Configured dataset path does not exist: {raw_path}")

    rows: List[Dict[str, Any]] = []
    if fmt == "csv":
        ds_hash = sha256_file(full_path)
        with open(full_path, "r", encoding="utf-8", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            if not reader.fieldnames:
                raise ValueError(f"CSV dataset has no header row: {raw_path}")
            for row in reader:
                rows.append(dict(row))
        return rows, ds_hash, {}

    elif fmt == "jsonl":
        ds_hash = sha256_file(full_path)
        with open(full_path, "r", encoding="utf-8", errors="replace") as f:
            for line_no, line in enumerate(f, start=1):
                s = line.strip()
                if not s:
                    continue
                obj = json.loads(s)
                if not isinstance(obj, dict):
                    raise ValueError(f"JSONL line {line_no} in {raw_path} is not a JSON object")
                rows.append(obj)
        return rows, ds_hash, {}

    elif fmt == "eml_dir":
        if not os.path.isdir(full_path):
            raise ValueError(f"Expected directory for eml_dir format: {raw_path}")
        ds_hash = sha256_directory(full_path)
        for root, _, files in os.walk(full_path):
            for fname in sorted(files):
                if not fname.lower().endswith(".eml"):
                    continue
                fpath = os.path.join(root, fname)
                rel = os.path.relpath(fpath, full_path).replace("\\", "/")
                parts = rel.split("/")
                folder_label = parts[0] if len(parts) > 1 else ""
                with open(fpath, "r", encoding="utf-8", errors="replace") as ef:
                    raw_text = ef.read()
                rows.append({
                    "_eml_raw": raw_text,
                    "_folder": folder_label,
                    "_rel_path": rel,
                })
        return rows, ds_hash, {}

    elif fmt == "phishfuzzer_json":
        from eval.phishfuzzer import read_phishfuzzer_files
        allowed = ds_cfg.get("allowed_files")
        rows, file_hashes, ds_hash = read_phishfuzzer_files(full_path, allowed_files=allowed)
        return rows, ds_hash, {"file_hashes": file_hashes}

    else:
        raise ValueError(f"Unsupported dataset format '{fmt}'. Expected one of: csv, jsonl, eml_dir, phishfuzzer_json.")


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
    base = np.fromiter(
        (zlib.crc32(s.encode("utf-8", errors="ignore")) & 0xFFFFFFFF for s in shingles),
        dtype=np.uint64,
        count=len(shingles),
    )
    prime = np.uint64(4294967311)
    vals = (a * base[None, :] + b) % prime
    mins = vals.min(axis=1)
    return tuple(int(x) for x in mins)


def deduplicate_cross_source_near_duplicates(
    records: List[EvalRecord],
    gold_labels: Dict[str, str],
    manifests_by_name: Dict[str, DatasetManifestEntry],
    shingle_size: int = 5,
    threshold: float = 0.85,
    num_perm: int = 64,
    bands: int = 16,
) -> List[EvalRecord]:
    """Detect and remove near-duplicate emails across different dataset sources.

    Guarantees:
    - Only checks pairs across DIFFERENT datasets (e.g. PhishFuzzer vs SpamAssassin/Kaggle).
    - NEVER collapses a template's rephrased variants against its own seed (same dataset)!
    - Deterministic order: the dataset loaded earlier retains the record; later dataset drops it.
    - Updates manifests_by_name[rec.dataset_name].dropped_near_dup_cross_source.
    - Zero email content logged or leaked.
    """
    if len(records) <= 1:
        return records

    kept_records: List[EvalRecord] = []
    records_by_ds: Dict[str, List[EvalRecord]] = defaultdict(list)
    shingle_cache: Dict[str, Set[str]] = {}
    rows_per_band = max(1, num_perm // max(1, bands))
    lsh_buckets: Dict[Tuple[str, int, Tuple[int, ...]], List[str]] = defaultdict(list)
    accepted_by_id: Dict[str, EvalRecord] = {}

    for rec in records:
        rec_shingles = char_shingles(rec.raw_email_text[:8000], k=shingle_size)
        rec_sig = _minhash_signature(rec_shingles, num_perm=num_perm)

        # Check candidate near-duplicates from OTHER datasets ONLY
        candidate_ids: Set[str] = set()
        for b in range(bands):
            start = b * rows_per_band
            end = start + rows_per_band
            if start < len(rec_sig):
                band_key = rec_sig[start:end]
                for ds_name in records_by_ds.keys():
                    if ds_name != rec.dataset_name:
                        matched = lsh_buckets.get((ds_name, b, band_key), [])
                        candidate_ids.update(matched)

        # Exact Jaccard verification on candidates
        is_cross_dup = False
        for cid in candidate_ids:
            c_shingles = shingle_cache.get(cid)
            if c_shingles is None:
                c_rec = accepted_by_id[cid]
                c_shingles = char_shingles(c_rec.raw_email_text[:8000], k=shingle_size)
                shingle_cache[cid] = c_shingles
            sim = jaccard_similarity(rec_shingles, c_shingles)
            if sim >= threshold:
                is_cross_dup = True
                break

        if is_cross_dup:
            if rec.dataset_name in manifests_by_name:
                m = manifests_by_name[rec.dataset_name]
                m.dropped_near_dup_cross_source += 1
                m.kept_rows = max(0, m.kept_rows - 1)
            gold_labels.pop(rec.record_id, None)
            continue

        kept_records.append(rec)
        accepted_by_id[rec.record_id] = rec
        records_by_ds[rec.dataset_name].append(rec)
        shingle_cache[rec.record_id] = rec_shingles

        for b in range(bands):
            start = b * rows_per_band
            end = start + rows_per_band
            if start < len(rec_sig):
                band_key = rec_sig[start:end]
                lsh_buckets[(rec.dataset_name, b, band_key)].append(rec.record_id)

    return kept_records


def check_demo_training_overlap(
    records: List[EvalRecord],
    demo_dataset_path: str,
) -> Dict[str, Any]:
    """Verify evaluation records against Agent 1's demo training dataset hashes."""
    unverified_notes = [
        "Origin and external provenance of data/demo_dataset.json synthetic examples could not be independently audited.",
        "Pretraining and fine-tuning data of convaiinnovations/laya-typed-decisions is not locally inspectable; overlap with Laya's upstream training corpus cannot be verified.",
    ]

    if not os.path.exists(demo_dataset_path):
        return {
            "demo_dataset_checked": False,
            "demo_dataset_sha256": None,
            "demo_dataset_count": 0,
            "exact_overlap_count": 0,
            "overlapping_record_ids": [],
            "unverified": ["data/demo_dataset.json not found on disk."] + unverified_notes,
        }

    demo_hash = sha256_file(demo_dataset_path)
    with open(demo_dataset_path, "r", encoding="utf-8") as f:
        demo_items = json.load(f)

    demo_text_hashes = {
        sha256_text(normalize_email_text(str(item.get("text", ""))))
        for item in demo_items
        if str(item.get("text", "")).strip()
    }

    overlapping_ids = [
        r.record_id for r in records if r.normalized_text_sha256 in demo_text_hashes
    ]
    return {
        "demo_dataset_checked": True,
        "demo_dataset_sha256": demo_hash,
        "demo_dataset_count": len(demo_items),
        "exact_overlap_count": len(overlapping_ids),
        "overlapping_record_ids": overlapping_ids,
        "unverified": unverified_notes,
    }


def load_datasets(
    datasets_yaml_path: str,
    label_maps_yaml_path: str,
    base_dir: str,
    demo_dataset_path: Optional[str] = None,
) -> LoadedCorpus:
    """Load, validate, clean, and exact-deduplicate all enabled evaluation datasets."""
    ds_doc = load_yaml_file(datasets_yaml_path)
    lm_doc = load_yaml_file(label_maps_yaml_path)
    label_maps = lm_doc.get("label_maps", {})
    dataset_entries = ds_doc.get("datasets", []) or []

    all_records: List[EvalRecord] = []
    gold_labels: Dict[str, str] = {}
    manifests: List[DatasetManifestEntry] = []
    label_mismatches: List[LabelMismatchEntry] = []
    compatible_agents_by_dataset: Dict[str, Set[str]] = {}

    global_seen_hashes: Dict[str, str] = {}  # normalized_sha256 -> first dataset_name
    prev_shingle_cache: Dict[str, Set[str]] = {}
    total_raw = 0
    total_empty = 0
    total_unmapped = 0
    total_dup_within = 0
    total_dup_cross = 0

    for ds_cfg in dataset_entries:
        if not ds_cfg.get("enabled", True):
            continue

        name = str(ds_cfg["name"]).strip()
        source_name = str(ds_cfg.get("source_name") or name).strip()
        fmt = str(ds_cfg["format"]).strip().lower()
        path_str = str(ds_cfg["path"]).strip()
        label_col = str(ds_cfg.get("label_column", "label")).strip()
        label_map_id = str(ds_cfg.get("label_map_id", "")).strip()
        text_cols = ds_cfg.get("text_columns") or {}
        year = ds_cfg.get("year")
        group_col = ds_cfg.get("group_column")
        template_col = ds_cfg.get("template_column")
        synthetic = bool(ds_cfg.get("synthetic", False))
        same_source = bool(ds_cfg.get("same_source_as_training", False))

        if label_map_id not in label_maps:
            raise ValueError(
                f"Dataset '{name}' references unknown label_map_id '{label_map_id}'. "
                f"Available maps: {sorted(label_maps.keys())}"
            )

        lm_cfg = label_maps[label_map_id]
        raw_to_canonical = {
            str(k).strip().lower(): str(v).strip().upper()
            for k, v in (lm_cfg.get("raw_to_canonical") or {}).items()
        }
        declared_compatible = set(lm_cfg.get("compatible_agents") or [])

        raw_rows, ds_hash, extra_meta = _read_source_rows(ds_cfg, base_dir=base_dir)
        manifest = DatasetManifestEntry(
            name=name,
            source_name=source_name,
            path=path_str,
            format=fmt,
            sha256=ds_hash,
            year=int(year) if year is not None else None,
            synthetic=synthetic,
            same_source_as_training=same_source,
            label_map_id=label_map_id,
            raw_rows=len(raw_rows),
            file_hashes=extra_meta.get("file_hashes", {}),
            text_only_no_headers=bool(ds_cfg.get("text_only_no_headers", False)),
        )

        # Validate configured text and label columns exist for tabular formats
        if fmt in ("csv", "jsonl") and raw_rows:
            sample_keys = set(raw_rows[0].keys())
            if label_col not in sample_keys:
                raise ValueError(
                    f"Dataset '{name}' missing configured label_column '{label_col}'. "
                    f"Found columns: {sorted(sample_keys)}"
                )
            for role, col_name in text_cols.items():
                if col_name and col_name not in sample_keys:
                    raise ValueError(
                        f"Dataset '{name}' missing configured text column '{col_name}' (role={role}). "
                        f"Found columns: {sorted(sample_keys)}"
                    )

        source_seen_hashes: Set[str] = set()
        observed_raw_labels: Set[str] = set()
        observed_unmapped: Set[str] = set()
        observed_canonical: Counter = Counter()
        dataset_records: List[Tuple[EvalRecord, str]] = []

        for idx, row in enumerate(raw_rows):
            total_raw += 1
            if fmt == "eml_dir":
                raw_text = str(row.get("_eml_raw") or "")
                raw_label = str(row.get(label_col) or "").strip()
                row_source_name = source_name
                row_year = manifest.year
                row_prov_tier = None
                row_synth_fields: Tuple[str, ...] = ()
                row_is_seed = True
                row_variant_role = "seed"
            elif fmt == "phishfuzzer_json":
                from eval.phishfuzzer import apply_phishfuzzer_filters, compose_phishfuzzer_text
                filters_cfg = ds_cfg.get("filters") or {}
                prov_cfg = ds_cfg.get("provenance") or {}
                fres = apply_phishfuzzer_filters(
                    row,
                    human_only=bool(filters_cfg.get("human_only", True)),
                    max_year=filters_cfg.get("max_year", 2020),
                    seeds_only=False,  # Retain template variants for robustness evaluation
                    private_source_values=prov_cfg.get("private_source_values"),
                    public_synthetic_fields=prov_cfg.get("public_synthetic_fields"),
                )
                if fres.is_year_unknown:
                    manifest.year_unknown_count += 1
                if not fres.keep:
                    manifest.filter_counts[fres.drop_reason or "unknown"] = (
                        manifest.filter_counts.get(fres.drop_reason or "unknown", 0) + 1
                    )
                    continue

                subj = str(row.get(text_cols.get("subject", "Subject"), "") or "")
                body = str(row.get(text_cols.get("body", "Body"), "") or "")
                if not (subj.strip() or body.strip()):
                    manifest.dropped_empty += 1
                    total_empty += 1
                    continue

                raw_text = compose_phishfuzzer_text(subject=subj, body=body)
                raw_label = str(row.get(label_col, "") or "").strip()
                row_source_name = fres.source_name
                row_year = fres.parsed_year
                row_prov_tier = fres.provenance_tier
                row_synth_fields = fres.synthetic_fields
                row_is_seed = bool(row.get("_is_seed", True))
                row_variant_role = str(row.get("_variant_role", "seed"))
            else:
                subj = str(row.get(text_cols.get("subject", ""), "") or "") if text_cols.get("subject") else ""
                body = str(row.get(text_cols.get("body", ""), "") or "") if text_cols.get("body") else ""
                sender = str(row.get(text_cols.get("from", ""), "") or "") if text_cols.get("from") else ""
                date_str = str(row.get(text_cols.get("date", ""), "") or "") if text_cols.get("date") else ""
                combined = str(row.get(text_cols.get("combined", ""), "") or "") if text_cols.get("combined") else ""

                if not (subj.strip() or body.strip() or combined.strip()):
                    manifest.dropped_empty += 1
                    total_empty += 1
                    continue

                raw_text = _compose_rfc5322_text(
                    subject=subj,
                    body=body,
                    sender=sender,
                    date_str=date_str,
                    combined=combined,
                )
                raw_label = str(row.get(label_col, "") or "").strip()
                row_source_name = source_name
                row_year = manifest.year
                row_prov_tier = None
                row_synth_fields = ()
                row_is_seed = True
                row_variant_role = "seed"

            norm_text = normalize_email_text(raw_text)
            if not norm_text:
                manifest.dropped_empty += 1
                total_empty += 1
                continue

            observed_raw_labels.add(raw_label)
            canonical = raw_to_canonical.get(raw_label.lower())
            if canonical is None:
                observed_unmapped.add(raw_label)
                manifest.dropped_unmapped_label += 1
                total_unmapped += 1
                continue

            norm_hash = sha256_text(norm_text)

            # Exact duplicate check: within source first, then cross-source
            if norm_hash in source_seen_hashes:
                manifest.dropped_exact_dup_within_source += 1
                total_dup_within += 1
                continue
            if norm_hash in global_seen_hashes:
                manifest.dropped_exact_dup_cross_source += 1
                total_dup_cross += 1
                continue

            # Cross-source near-duplicate check for datasets that overlap with external corpora
            if fmt == "phishfuzzer_json" or ds_cfg.get("cross_source_near_dup"):
                rec_shingles = char_shingles(raw_text[:8000], k=5)
                is_near_dup = False
                for prev_rec in all_records:
                    if prev_rec.dataset_name != name:
                        prev_shingles = prev_shingle_cache.get(prev_rec.record_id)
                        if prev_shingles is None:
                            prev_shingles = char_shingles(prev_rec.raw_email_text[:8000], k=5)
                            prev_shingle_cache[prev_rec.record_id] = prev_shingles
                        if jaccard_similarity(rec_shingles, prev_shingles) >= 0.85:
                            is_near_dup = True
                            break
                if is_near_dup:
                    manifest.dropped_near_dup_cross_source += 1
                    continue

            source_seen_hashes.add(norm_hash)
            global_seen_hashes[norm_hash] = name
            observed_canonical[canonical] += 1

            rec_id = f"{name}-{idx:06d}-{norm_hash[:8]}"
            grp_id = _extract_group_id(row, source_name, group_col, template_col, rec_id)

            rec = EvalRecord(
                record_id=rec_id,
                normalized_text_sha256=norm_hash,
                dataset_name=name,
                source_name=row_source_name,
                group_id=grp_id,
                year=row_year,
                synthetic=synthetic,
                same_source_as_training=same_source,
                raw_email_text=raw_text,
                is_eml=(fmt == "eml_dir"),
                is_seed=row_is_seed,
                variant_role=row_variant_role,
                provenance_tier=row_prov_tier,
                synthetic_fields=row_synth_fields,
                text_only_no_headers=(fmt == "phishfuzzer_json") or bool(ds_cfg.get("text_only_no_headers", False)),
            )
            dataset_records.append((rec, canonical))
            if fmt == "phishfuzzer_json" and row_prov_tier:
                manifest.provenance_counts[row_prov_tier] = (
                    manifest.provenance_counts.get(row_prov_tier, 0) + 1
                )
                if row_synth_fields:
                    manifest.synthetic_fields_flagged = sorted(
                        set(manifest.synthetic_fields_flagged) | set(row_synth_fields)
                    )

        # Assess task/label compatibility per agent (strict: never guess or remap silently)
        non_canonical = sorted(set(observed_canonical.keys()) - set(CANONICAL_AGENT_CLASSES))
        effective_agents: Set[str] = set()

        for agent_id in ("ml", "laya"):
            if observed_unmapped:
                label_mismatches.append(LabelMismatchEntry(
                    dataset_name=name,
                    source_name=source_name,
                    agent_id=agent_id,
                    reason=(
                        f"Unmapped raw label value(s) encountered under label_map '{label_map_id}': "
                        f"{sorted(observed_unmapped)}. Refusing to guess; update eval/label_maps.yaml."
                    ),
                    observed_raw_labels=sorted(observed_raw_labels),
                    observed_canonical_labels=sorted(observed_canonical.keys()),
                ))
            elif non_canonical:
                label_mismatches.append(LabelMismatchEntry(
                    dataset_name=name,
                    source_name=source_name,
                    agent_id=agent_id,
                    reason=(
                        f"Dataset labels {non_canonical} do not match agent '{agent_id}' canonical task space "
                        f"{list(CANONICAL_AGENT_CLASSES)}. Refusing to silently convert labels or compute accuracy."
                    ),
                    observed_raw_labels=sorted(observed_raw_labels),
                    observed_canonical_labels=sorted(observed_canonical.keys()),
                ))
            elif agent_id not in declared_compatible:
                label_mismatches.append(LabelMismatchEntry(
                    dataset_name=name,
                    source_name=source_name,
                    agent_id=agent_id,
                    reason=(
                        f"Label map '{label_map_id}' is not declared compatible with agent '{agent_id}'. "
                        "Reporting mismatch instead of scoring."
                    ),
                    observed_raw_labels=sorted(observed_raw_labels),
                    observed_canonical_labels=sorted(observed_canonical.keys()),
                ))
            else:
                effective_agents.add(agent_id)

        manifest.kept_rows = len(dataset_records)
        manifest.canonical_class_counts = dict(observed_canonical)
        manifest.compatible_agents = sorted(effective_agents)
        manifests.append(manifest)
        compatible_agents_by_dataset[name] = effective_agents

        for rec, canonical_lbl in dataset_records:
            all_records.append(rec)
            gold_labels[rec.record_id] = canonical_lbl
            prev_shingle_cache[rec.record_id] = char_shingles(rec.raw_email_text[:8000], k=5)

        logger.info(
            "Loaded dataset=%s source=%s raw=%d kept=%d empty=%d unmapped=%d dup_within=%d dup_cross=%d sha256=%s",
            name,
            source_name,
            manifest.raw_rows,
            manifest.kept_rows,
            manifest.dropped_empty,
            manifest.dropped_unmapped_label,
            manifest.dropped_exact_dup_within_source,
            manifest.dropped_exact_dup_cross_source,
            ds_hash[:12],
        )

    total_near_dup_cross = sum(m.dropped_near_dup_cross_source for m in manifests)

    demo_path = demo_dataset_path or os.path.join(base_dir, "data", "demo_dataset.json")
    training_overlap = check_demo_training_overlap(all_records, demo_path)

    cleaning_summary = {
        "total_raw_rows": total_raw,
        "total_kept_rows": len(all_records),
        "dropped_empty": total_empty,
        "dropped_unmapped_label": total_unmapped,
        "dropped_exact_dup_within_source": total_dup_within,
        "dropped_exact_dup_cross_source": total_dup_cross,
        "dropped_near_dup_cross_source": total_near_dup_cross,
    }

    return LoadedCorpus(
        records=all_records,
        gold_labels=gold_labels,
        manifests=manifests,
        label_mismatches=label_mismatches,
        cleaning_summary=cleaning_summary,
        training_overlap=training_overlap,
        compatible_agents_by_dataset=compatible_agents_by_dataset,
    )


def build_agent_input(
    record: EvalRecord,
    parser: Optional[EmailParser] = None,
) -> Tuple[Dict[str, Any], List[EvidenceItem]]:
    """Parse an EvalRecord through the app's own EmailParser pipeline with strict label isolation.

    Gold labels are never accepted by this function and can never appear in parsed_metadata or evidence.
    """
    p = parser or EmailParser(enable_test_subnets=False)
    parsed_meta, evidence_items = p.parse(record.raw_email_text)
    # Defensive scrub: ensure no label-like keys ever exist in parsed_metadata
    for forbidden_key in ("label", "gold_label", "true_label", "target", "y_true"):
        parsed_meta.pop(forbidden_key, None)
    return parsed_meta, evidence_items
