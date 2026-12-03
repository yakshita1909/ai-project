"""PhishFuzzer dataset loader, schema validator, provenance tracker, and offline inspector.

Strict project constraints enforced:
- Zero network calls, zero downloads, zero LLMs.
- Reads ONLY the two permitted JSON files under data/raw/phishfuzzer/:
    1. PhishFuzzer_emails_original_seed_v1.json (seeds)
    2. PhishFuzzer_emails_entity_rephrased_v1.json (entity-rephrased variants)
- Validates the exact 14-field schema. If schema differs, raises PhishFuzzerSchemaError
  reporting exact missing/extra keys with ZERO email content.
- Configurable filters:
    - human_only: true (Created by == 'human', case-insensitive)
    - max_year: 2020 (date-filtered runs exclude year > 2020 and rows with unknown year)
    - seeds_only: true (seeds only for training; variants isolated for robustness)
- Missing/unknown year rows are placed in a separate 'year unknown' group and reported by count.
- Provenance flags:
    - Source == 'Manual' -> private collection (PhishFuzzer_Private)
    - Other Source -> public collection (PhishFuzzer_Public); URL and File are marked 'synthetic'
- Text-only: Subject and Body compose raw text; URL and File are NEVER injected into composed text.
  Header checks are marked 'not testable on this dataset'.
- Logs and reports contain IDs, hashes, and counts ONLY — NEVER email content.
"""
from collections import Counter
from dataclasses import dataclass, field
import hashlib
import json
import logging
import os
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("email_threat_platform.eval.phishfuzzer")

# The exact 14 expected fields per PhishFuzzer record
PHISHFUZZER_EXPECTED_FIELDS: Tuple[str, ...] = (
    "No.",
    "Original_ID",
    "Subject",
    "Body",
    "Sender",
    "URL",
    "File",
    "Type",
    "Motivation",
    "Created by",
    "Source",
    "Year",
    "Entity_Type",
    "Length_Type",
)

PHISHFUZZER_DEFAULT_ALLOWED_FILES: Dict[str, str] = {
    "seed": "PhishFuzzer_emails_original_seed_v1.json",
    "entity_rephrased": "PhishFuzzer_emails_entity_rephrased_v1.json",
}


class PhishFuzzerSchemaError(ValueError):
    """Raised when a PhishFuzzer JSON file deviates from the 14-field specification.

    Never contains email text in the error message; lists field differences only.
    """


def sha256_file(filepath: str) -> str:
    """Compute deterministic SHA-256 of a local file in 64 KB blocks."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate_phishfuzzer_schema(rows: Any, filename: str) -> None:
    """Validate that the JSON structure is a list of dicts with all 14 expected fields.

    Raises PhishFuzzerSchemaError on mismatch without disclosing email content.
    """
    if not isinstance(rows, list):
        raise PhishFuzzerSchemaError(
            f"PhishFuzzer file '{filename}' top-level structure must be a JSON array, got {type(rows).__name__}."
        )

    if not rows:
        return

    expected_set = set(PHISHFUZZER_EXPECTED_FIELDS)

    # Check first row
    first_row = rows[0]
    if not isinstance(first_row, dict):
        raise PhishFuzzerSchemaError(
            f"PhishFuzzer file '{filename}' contains non-object row at index 0 (type: {type(first_row).__name__})."
        )

    first_keys = set(first_row.keys())
    missing = expected_set - first_keys
    extra = first_keys - expected_set

    if missing or extra:
        raise PhishFuzzerSchemaError(
            f"PhishFuzzer schema mismatch in '{filename}': "
            f"missing_fields={sorted(missing)}, extra_fields={sorted(extra)}. "
            f"Expected exact 14 fields: {list(PHISHFUZZER_EXPECTED_FIELDS)}."
        )

    # Spot check sample of remaining rows
    sample_indices = set(range(0, min(len(rows), 100))) | {len(rows) - 1}
    for idx in sample_indices:
        r = rows[idx]
        if not isinstance(r, dict):
            raise PhishFuzzerSchemaError(
                f"PhishFuzzer file '{filename}' contains non-object row at index {idx}."
            )
        r_keys = set(r.keys())
        diff_missing = expected_set - r_keys
        diff_extra = r_keys - expected_set
        if diff_missing or diff_extra:
            raise PhishFuzzerSchemaError(
                f"PhishFuzzer schema mismatch in '{filename}' at row {idx}: "
                f"missing_fields={sorted(diff_missing)}, extra_fields={sorted(diff_extra)}."
            )


def read_phishfuzzer_files(
    dir_path: str,
    allowed_files: Optional[Dict[str, str]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, str], str]:
    """Read ONLY the two allowed PhishFuzzer JSON files and tag seed vs variant records.

    Returns:
        (tagged_rows, file_hashes, combined_sha256)
    """
    if not os.path.isdir(dir_path):
        raise FileNotFoundError(f"PhishFuzzer directory not found: {dir_path}")

    files_map = allowed_files or PHISHFUZZER_DEFAULT_ALLOWED_FILES
    seed_filename = files_map.get("seed", PHISHFUZZER_DEFAULT_ALLOWED_FILES["seed"])
    rephrased_filename = files_map.get(
        "entity_rephrased", PHISHFUZZER_DEFAULT_ALLOWED_FILES["entity_rephrased"]
    )

    seed_path = os.path.join(dir_path, seed_filename)
    rephrased_path = os.path.join(dir_path, rephrased_filename)

    if not os.path.isfile(seed_path):
        raise FileNotFoundError(
            f"Required PhishFuzzer seed file '{seed_filename}' not found in {dir_path}. "
            "Place PhishFuzzer_emails_original_seed_v1.json into data/raw/phishfuzzer/."
        )

    if not os.path.isfile(rephrased_path):
        raise FileNotFoundError(
            f"Required PhishFuzzer entity-rephrased file '{rephrased_filename}' not found in {dir_path}. "
            "Place PhishFuzzer_emails_entity_rephrased_v1.json into data/raw/phishfuzzer/."
        )

    file_hashes: Dict[str, str] = {
        seed_filename: sha256_file(seed_path),
        rephrased_filename: sha256_file(rephrased_path),
    }

    # Deterministic combined hash over the two files
    combined_hash = hashlib.sha256(
        f"{seed_filename}:{file_hashes[seed_filename]}||{rephrased_filename}:{file_hashes[rephrased_filename]}".encode(
            "utf-8"
        )
    ).hexdigest()

    all_rows: List[Dict[str, Any]] = []

    # 1. Read seed file
    with open(seed_path, "r", encoding="utf-8", errors="replace") as f:
        seed_data = json.load(f)
    validate_phishfuzzer_schema(seed_data, seed_filename)

    for item in seed_data:
        tagged = dict(item)
        tagged["_is_seed"] = True
        tagged["_variant_role"] = "seed"
        tagged["_source_file"] = seed_filename
        all_rows.append(tagged)

    # 2. Read entity-rephrased variant file
    with open(rephrased_path, "r", encoding="utf-8", errors="replace") as f:
        rephrased_data = json.load(f)
    validate_phishfuzzer_schema(rephrased_data, rephrased_filename)

    for item in rephrased_data:
        tagged = dict(item)
        tagged["_is_seed"] = False
        tagged["_variant_role"] = "entity_rephrased"
        tagged["_source_file"] = rephrased_filename
        all_rows.append(tagged)

    logger.info(
        "Read PhishFuzzer files from %s: seeds=%d, variants=%d, combined_sha256=%s",
        os.path.basename(dir_path),
        len(seed_data),
        len(rephrased_data),
        combined_hash[:12],
    )

    return all_rows, file_hashes, combined_hash


@dataclass
class FilterResult:
    keep: bool
    drop_reason: Optional[str]
    is_year_unknown: bool
    parsed_year: Optional[int]
    provenance_tier: str
    source_name: str
    synthetic_fields: Tuple[str, ...]


def apply_phishfuzzer_filters(
    row: Dict[str, Any],
    human_only: bool = True,
    max_year: Optional[int] = 2020,
    seeds_only: bool = False,
    private_source_values: Optional[List[str]] = None,
    public_synthetic_fields: Optional[List[str]] = None,
) -> FilterResult:
    """Filter, validate year, and assign provenance tier for a single PhishFuzzer row.

    Never logs or inspects email body/subject text.
    """
    private_vals = {str(v).strip().lower() for v in (private_source_values or ["Manual"])}
    synth_fields = tuple(public_synthetic_fields or ["URL", "File"])

    # 1. human_only filter
    created_by = str(row.get("Created by") or "").strip().lower()
    if human_only and created_by != "human":
        return FilterResult(
            keep=False,
            drop_reason="non_human",
            is_year_unknown=False,
            parsed_year=None,
            provenance_tier="unknown",
            source_name="PhishFuzzer",
            synthetic_fields=(),
        )

    # 2. Parse year
    raw_year = row.get("Year")
    parsed_year: Optional[int] = None
    is_year_unknown = False

    if raw_year is None or str(raw_year).strip() == "":
        is_year_unknown = True
    else:
        try:
            # Handle float strings like '2019.0' or normal integers '2019'
            parsed_year = int(float(str(raw_year).strip()))
        except (ValueError, TypeError):
            is_year_unknown = True

    # When date filtering is active (max_year is specified):
    # Year-unknown rows go into a separate group and are excluded from date-filtered runs
    if max_year is not None:
        if is_year_unknown:
            return FilterResult(
                keep=False,
                drop_reason="year_unknown",
                is_year_unknown=True,
                parsed_year=None,
                provenance_tier="unknown",
                source_name="PhishFuzzer",
                synthetic_fields=(),
            )
        if parsed_year is not None and parsed_year > int(max_year):
            return FilterResult(
                keep=False,
                drop_reason="year_gt_max",
                is_year_unknown=False,
                parsed_year=parsed_year,
                provenance_tier="unknown",
                source_name="PhishFuzzer",
                synthetic_fields=(),
            )

    # 3. seeds_only filter (for training)
    is_seed = bool(row.get("_is_seed", True))
    if seeds_only and not is_seed:
        return FilterResult(
            keep=False,
            drop_reason="non_seed",
            is_year_unknown=is_year_unknown,
            parsed_year=parsed_year,
            provenance_tier="unknown",
            source_name="PhishFuzzer",
            synthetic_fields=(),
        )

    # 4. Provenance determination
    raw_source = str(row.get("Source") or "").strip()
    if raw_source.lower() in private_vals:
        prov_tier = "private"
        src_name = "PhishFuzzer_Private"
        effective_synth_fields: Tuple[str, ...] = ()
    else:
        prov_tier = "public"
        src_name = "PhishFuzzer_Public"
        effective_synth_fields = synth_fields

    return FilterResult(
        keep=True,
        drop_reason=None,
        is_year_unknown=is_year_unknown,
        parsed_year=parsed_year,
        provenance_tier=prov_tier,
        source_name=src_name,
        synthetic_fields=effective_synth_fields,
    )


def compose_phishfuzzer_text(subject: str, body: str) -> str:
    """Compose text strictly from Subject and Body.

    Excludes URL and File fields (which are synthetic on public rows).
    """
    parts: List[str] = []
    subj = (subject or "").strip()
    if subj:
        parts.append(f"Subject: {subj}")
    b = (body or "").strip()
    if b:
        parts.append(b)
    return "\n\n".join(parts).strip()


def inspect_phishfuzzer_directory(
    dir_path: str,
    human_only: bool = True,
    max_year: Optional[int] = 2020,
    seeds_only: bool = False,
) -> Dict[str, Any]:
    """Offline inspection helper for scripts/manage.py inspect-phishfuzzer.

    Computes file hashes, schema status, and per-filter row counts.
    Strictly ZERO email content is included in the returned dictionary.
    """
    if not os.path.isdir(dir_path):
        return {
            "status": "NOT_FOUND",
            "dir_path": dir_path,
            "message": f"Directory not found: {dir_path}",
        }

    try:
        raw_rows, file_hashes, combined_hash = read_phishfuzzer_files(dir_path)
    except (PhishFuzzerSchemaError, FileNotFoundError, json.JSONDecodeError) as exc:
        return {
            "status": "ERROR",
            "dir_path": dir_path,
            "error_type": type(exc).__name__,
            "error_message": str(exc),
        }

    raw_count = len(raw_rows)
    kept_count = 0
    drop_counts: Counter = Counter()
    year_unknown_count = 0
    prov_counts: Counter = Counter()
    label_counts: Counter = Counter()
    seed_count = sum(1 for r in raw_rows if r.get("_is_seed"))
    variant_count = raw_count - seed_count
    unique_original_ids: Set[str] = set()

    for r in raw_rows:
        orig_id = str(r.get("Original_ID") or "").strip()
        if orig_id:
            unique_original_ids.add(orig_id)

        # Check raw year unknown count regardless of filter
        ry = r.get("Year")
        if ry is None or str(ry).strip() == "":
            year_unknown_count += 1
        else:
            try:
                int(float(str(ry).strip()))
            except (ValueError, TypeError):
                year_unknown_count += 1

        fres = apply_phishfuzzer_filters(
            r,
            human_only=human_only,
            max_year=max_year,
            seeds_only=seeds_only,
        )

        if not fres.keep:
            drop_counts[fres.drop_reason or "unknown"] += 1
        else:
            kept_count += 1
            prov_counts[fres.provenance_tier] += 1
            raw_label = str(r.get("Type") or "").strip()
            label_counts[raw_label] += 1

    return {
        "status": "OK",
        "dir_path": dir_path,
        "file_hashes": file_hashes,
        "combined_sha256": combined_hash,
        "raw_counts": {
            "total": raw_count,
            "seeds": seed_count,
            "variants": variant_count,
            "unique_original_ids": len(unique_original_ids),
        },
        "filters_applied": {
            "human_only": human_only,
            "max_year": max_year,
            "seeds_only": seeds_only,
        },
        "year_unknown_total": year_unknown_count,
        "filter_drop_counts": dict(drop_counts),
        "kept_counts": {
            "total_kept": kept_count,
            "provenance": dict(prov_counts),
            "labels": dict(label_counts),
        },
    }
