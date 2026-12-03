"""Leakage guards, prerequisite verification, and shuffled-label sanity controls.

Hard guarantees:
- LockedTestGuard loads the locked test split IDs and normalized hashes and blocks
  any access to test records during training, CV, validation, calibration, or sanity controls.
- The locked test set can ONLY be unlocked once via unlock_for_final_evaluation(frozen_config_hash).
- Prerequisite verification fails loudly if a stored baseline run or locked test split is missing.
"""
import hashlib
import json
import logging
import os
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from eval.loader import EvalRecord
from eval.runner import get_latest_stored_run

logger = logging.getLogger("email_threat_platform.training.guards")


class PrerequisiteError(RuntimeError):
    """Raised when a required baseline evaluation run or locked split is missing."""


class TestSetLeakageError(RuntimeError):
    """Raised when a locked test example is accessed prematurely or overlaps train/val."""


class SanityControlError(RuntimeError):
    """Raised when a shuffled-label control exceeds chance bounds (indicating leakage or bug)."""


def verify_prerequisites(
    locked_split_file: str,
    baseline_runs_dir: str,
    baseline_reports_dir: str,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Verify that BOTH a locked test split and a stored baseline evaluation run + report exist.

    Returns (locked_split_doc, latest_baseline_run_doc).
    Never recreates a missing split.
    """
    if not os.path.isfile(locked_split_file):
        raise PrerequisiteError(
            f"Locked test split missing at '{locked_split_file}'. "
            "Run 'python scripts/manage.py eval-baseline' first. Refusing to recreate split."
        )

    with open(locked_split_file, "r", encoding="utf-8") as f:
        split_doc = json.load(f)

    if not split_doc.get("split_hash") or not split_doc.get("test_records"):
        raise PrerequisiteError(f"Locked test split '{locked_split_file}' is invalid or empty.")

    # Find latest baseline run (prefer runs without run_type=='trained_eval', else any stored run)
    if not os.path.isdir(baseline_runs_dir):
        raise PrerequisiteError(
            f"Baseline evaluation runs directory missing at '{baseline_runs_dir}'. "
            "Run 'python scripts/manage.py eval-baseline' first."
        )

    baseline_run: Optional[Dict[str, Any]] = None
    best_ts = ""
    for fn in sorted(os.listdir(baseline_runs_dir)):
        if not fn.endswith(".json"):
            continue
        p = os.path.join(baseline_runs_dir, fn)
        try:
            with open(p, "r", encoding="utf-8") as f:
                doc = json.load(f)
            if doc.get("run_type") == "trained_evaluation":
                continue
            ts = str(doc.get("created_at_utc", ""))
            if ts >= best_ts:
                best_ts = ts
                baseline_run = doc
        except Exception:
            continue

    if baseline_run is None:
        baseline_run = get_latest_stored_run(baseline_runs_dir)

    if baseline_run is None:
        raise PrerequisiteError(
            f"No stored baseline evaluation run found in '{baseline_runs_dir}'. "
            "Run 'python scripts/manage.py eval-baseline' first."
        )

    run_id = baseline_run.get("run_id", "")
    expected_report = os.path.join(baseline_reports_dir, f"{run_id}.md")
    if not os.path.isfile(expected_report):
        raise PrerequisiteError(
            f"Baseline evaluation Markdown report missing at '{expected_report}'. "
            "Run 'python scripts/manage.py eval-baseline' first."
        )

    return split_doc, baseline_run


class LockedTestGuard:
    """Code-level guard preventing any training/tuning code from touching the locked test set.

    Test records remain inaccessible until `unlock_for_final_evaluation(frozen_config_hash)`
    is called exactly once at the end of the pipeline.
    """

    def __init__(self, locked_split_doc: Dict[str, Any]):
        self.split_hash: str = str(locked_split_doc["split_hash"])
        self._test_ids: Set[str] = {
            e["record_id"] for e in locked_split_doc.get("test_records", [])
        }
        self._test_hashes: Set[str] = {
            e["normalized_text_sha256"] for e in locked_split_doc.get("test_records", [])
        }
        self._excluded_near_dup_ids: Set[str] = {
            e["record_id"] for e in locked_split_doc.get("excluded_near_dup_records", [])
        }
        self._unlocked: bool = False
        self._consumed: bool = False
        self._frozen_config_hash: Optional[str] = None
        self.access_log: List[str] = []

    @property
    def is_unlocked(self) -> bool:
        return self._unlocked

    @property
    def test_count(self) -> int:
        return len(self._test_ids)

    def assert_no_test_contamination(
        self,
        records: Iterable[EvalRecord],
        context: str = "training",
    ) -> None:
        """Fail immediately if ANY record ID or normalized text hash belongs to the locked test set."""
        leaked_ids = []
        leaked_hashes = []
        for r in records:
            if r.record_id in self._test_ids:
                leaked_ids.append(r.record_id)
            if r.normalized_text_sha256 in self._test_hashes:
                leaked_hashes.append(r.normalized_text_sha256[:12])
        if leaked_ids or leaked_hashes:
            raise TestSetLeakageError(
                f"Test set contamination detected during '{context}': "
                f"{len(leaked_ids)} overlapping ID(s), {len(leaked_hashes)} overlapping hash(es)."
            )
        self.access_log.append(f"verified_clean:{context}")

    def get_test_records(self, all_records: Iterable[EvalRecord]) -> List[EvalRecord]:
        """Return locked test records ONLY after unlock_for_final_evaluation() has been called once."""
        if not self._unlocked or not self._frozen_config_hash:
            raise TestSetLeakageError(
                "Attempted to read locked test records before final evaluation unlock! "
                "Freeze all configs and call unlock_for_final_evaluation(frozen_config_hash) first."
            )
        if self._consumed:
            raise TestSetLeakageError(
                "Locked test set has already been consumed in this session. "
                "The test set may be touched only once."
            )
        self._consumed = True
        self.access_log.append(f"consumed_final_eval:{self._frozen_config_hash[:12]}")
        by_id = {r.record_id: r for r in all_records}
        by_hash = {r.normalized_text_sha256: r for r in all_records}
        out: List[EvalRecord] = []
        for tid in sorted(self._test_ids):
            rec = by_id.get(tid)
            if rec is not None:
                out.append(rec)
        if len(out) < len(self._test_ids):
            found_ids = {r.record_id for r in out}
            for th in sorted(self._test_hashes):
                rec = by_hash.get(th)
                if rec is not None and rec.record_id not in found_ids:
                    out.append(rec)
                    found_ids.add(rec.record_id)
        return out

    def unlock_for_final_evaluation(self, frozen_config_hash: str) -> None:
        if not frozen_config_hash or len(frozen_config_hash) < 12:
            raise ValueError("A valid frozen_config_hash is required before unlocking the locked test set.")
        if self._unlocked:
            raise TestSetLeakageError("Locked test set was already unlocked once.")
        self._frozen_config_hash = frozen_config_hash
        self._unlocked = True
        self.access_log.append(f"unlocked:{frozen_config_hash[:12]}")


def compute_config_hash(config_dict: Dict[str, Any]) -> str:
    raw = json.dumps(config_dict, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def verify_shuffled_label_control(
    agent_name: str,
    val_macro_f1: float,
    val_accuracy: float,
    num_classes: int,
    max_macro_f1_above_chance: float = 0.15,
) -> Dict[str, Any]:
    """Check that training on shuffled labels yields near-chance validation performance.

    If macro-F1 exceeds (1/K + max_macro_f1_above_chance), raises SanityControlError.
    """
    chance_f1 = 1.0 / max(1, num_classes)
    ceiling = chance_f1 + max_macro_f1_above_chance
    passed = val_macro_f1 <= ceiling
    result = {
        "agent": agent_name,
        "num_classes": num_classes,
        "chance_macro_f1": round(chance_f1, 4),
        "allowed_ceiling": round(ceiling, 4),
        "observed_val_macro_f1": round(val_macro_f1, 4),
        "observed_val_accuracy": round(val_accuracy, 4),
        "passed": passed,
    }
    if not passed:
        raise SanityControlError(
            f"Shuffled-label sanity control FAILED for {agent_name}: "
            f"val_macro_f1={val_macro_f1:.4f} exceeded ceiling {ceiling:.4f} "
            f"(chance={chance_f1:.4f} + margin={max_macro_f1_above_chance:.4f}). "
            "Possible data leakage or pipeline bug — stopping immediately."
        )
    logger.info(
        "Shuffled-label control PASSED for %s: val_macro_f1=%.4f <= ceiling=%.4f",
        agent_name,
        val_macro_f1,
        ceiling,
    )
    return result
