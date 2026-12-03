"""Per-agent metrics, confusion matrices, calibration, 95% bootstrap CIs, and limitation flags.

Hard rules:
- Agents may output PHISHING, SPAM, SUSPICIOUS, LEGITIMATE, ABSTAIN (or ERROR on failure).
- Never silently remap SUSPICIOUS or ABSTAIN into other classes.
- Calibration (Brier score, ECE) is reported strictly separately from classification accuracy
  and labeled uncalibrated unless proven otherwise.
- No raw email text is accepted or emitted anywhere in metrics or error analysis.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple
import numpy as np

PREDICTION_COLUMNS = ["PHISHING", "SPAM", "SUSPICIOUS", "LEGITIMATE", "ABSTAIN", "ERROR"]
ANSWERED_VERDICTS = {"PHISHING", "SPAM", "SUSPICIOUS", "LEGITIMATE"}
THREAT_CLASSES = {"PHISHING", "SPAM", "SUSPICIOUS"}

BINARY_THREAT_RULE = (
    "Binary Threat vs LEGITIMATE view: PHISHING, SPAM, and SUSPICIOUS count as Threat (flagged); "
    "LEGITIMATE counts as Benign. ABSTAIN and ERROR are tracked separately in coverage and excluded "
    "from answered binary precision/recall."
)


@dataclass(frozen=True)
class PredictionRow:
    """Single scored example (IDs & hashes only — zero email content)."""
    record_id: str
    normalized_text_sha256: str
    source_name: str
    dataset_name: str
    gold_label: str
    predicted_label: str
    confidence: Optional[float]
    latency_ms: float
    error_type: Optional[str] = None
    chunked: bool = False
    num_chunks: int = 1
    excluded_tokens: int = 0


def _compute_brier_and_ece(
    y_true: np.ndarray,
    probs: np.ndarray,
    n_bins: int = 10,
) -> Tuple[Optional[float], Optional[float]]:
    """Compute Brier score and Expected Calibration Error (ECE)."""
    if len(y_true) == 0:
        return None, None
    p = np.clip(probs.astype(float), 0.0, 1.0)
    y = y_true.astype(float)
    brier = float(np.mean((p - y) ** 2))

    bin_edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y)
    for i in range(n_bins):
        low, high = bin_edges[i], bin_edges[i + 1]
        if i == n_bins - 1:
            mask = (p >= low) & (p <= high)
        else:
            mask = (p >= low) & (p < high)
        count = int(np.sum(mask))
        if count > 0:
            avg_conf = float(np.mean(p[mask]))
            avg_acc = float(np.mean(y[mask]))
            ece += (count / n) * abs(avg_acc - avg_conf)
    return round(brier, 4), round(float(ece), 4)


def _scalar_metrics(rows: List[PredictionRow], ece_bins: int = 10) -> Dict[str, Optional[float]]:
    """Compute scalar headline metrics on a list of PredictionRow items (used for point & bootstrap)."""
    n = len(rows)
    if n == 0:
        return {
            "accuracy": None,
            "macro_f1": None,
            "binary_accuracy": None,
            "binary_f1": None,
            "phishing_fn_rate_missed_as_legitimate": None,
            "legitimate_fp_rate": None,
            "brier_score": None,
            "ece": None,
        }

    gold_classes = sorted({r.gold_label for r in rows})
    correct = sum(1 for r in rows if r.predicted_label == r.gold_label)
    accuracy = correct / n

    f1s = []
    for c in gold_classes:
        tp = sum(1 for r in rows if r.gold_label == c and r.predicted_label == c)
        fp = sum(1 for r in rows if r.gold_label != c and r.predicted_label == c)
        fn = sum(1 for r in rows if r.gold_label == c and r.predicted_label != c)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        f1s.append(f1)
    macro_f1 = float(np.mean(f1s)) if f1s else 0.0

    # Phishing FN (missed as LEGITIMATE) and LEGITIMATE FP (flagged as threat)
    phish_rows = [r for r in rows if r.gold_label == "PHISHING"]
    phish_fn_rate = (
        sum(1 for r in phish_rows if r.predicted_label == "LEGITIMATE") / len(phish_rows)
        if phish_rows else None
    )
    legit_rows = [r for r in rows if r.gold_label == "LEGITIMATE"]
    legit_fp_rate = (
        sum(1 for r in legit_rows if r.predicted_label in THREAT_CLASSES) / len(legit_rows)
        if legit_rows else None
    )

    # Binary threat vs LEGITIMATE (on answered rows)
    ans_rows = [r for r in rows if r.predicted_label in ANSWERED_VERDICTS]
    if ans_rows:
        btp = sum(1 for r in ans_rows if r.gold_label in THREAT_CLASSES and r.predicted_label in THREAT_CLASSES)
        bfp = sum(1 for r in ans_rows if r.gold_label == "LEGITIMATE" and r.predicted_label in THREAT_CLASSES)
        btn = sum(1 for r in ans_rows if r.gold_label == "LEGITIMATE" and r.predicted_label == "LEGITIMATE")
        bfn = sum(1 for r in ans_rows if r.gold_label in THREAT_CLASSES and r.predicted_label == "LEGITIMATE")
        bin_acc = (btp + btn) / len(ans_rows)
        bprec = btp / (btp + bfp) if (btp + bfp) > 0 else 0.0
        brec = btp / (btp + bfn) if (btp + bfn) > 0 else 0.0
        bin_f1 = (2 * bprec * brec / (bprec + brec)) if (bprec + brec) > 0 else 0.0
    else:
        bin_acc, bin_f1 = None, None

    # Calibration on answered rows with numeric confidence (binary threat probability)
    cal_rows = [r for r in ans_rows if r.confidence is not None]
    if cal_rows:
        y_bin = np.array([1.0 if r.gold_label in THREAT_CLASSES else 0.0 for r in cal_rows])
        p_bin = np.array([
            float(r.confidence) if r.predicted_label in THREAT_CLASSES else (1.0 - float(r.confidence))
            for r in cal_rows
        ])
        brier, ece = _compute_brier_and_ece(y_bin, p_bin, n_bins=ece_bins)
    else:
        brier, ece = None, None

    return {
        "accuracy": round(accuracy, 4),
        "macro_f1": round(macro_f1, 4),
        "binary_accuracy": round(bin_acc, 4) if bin_acc is not None else None,
        "binary_f1": round(bin_f1, 4) if bin_f1 is not None else None,
        "phishing_fn_rate_missed_as_legitimate": round(phish_fn_rate, 4) if phish_fn_rate is not None else None,
        "legitimate_fp_rate": round(legit_fp_rate, 4) if legit_fp_rate is not None else None,
        "brier_score": brier,
        "ece": ece,
    }


def compute_bootstrap_cis(
    rows: List[PredictionRow],
    n_resamples: int = 1000,
    confidence_level: float = 0.95,
    seed: int = 42,
    ece_bins: int = 10,
) -> Dict[str, Optional[Dict[str, float]]]:
    """Compute percentile bootstrap confidence intervals on all headline metrics."""
    metric_keys = [
        "accuracy",
        "macro_f1",
        "binary_accuracy",
        "binary_f1",
        "phishing_fn_rate_missed_as_legitimate",
        "legitimate_fp_rate",
        "brier_score",
        "ece",
    ]
    n = len(rows)
    if n == 0:
        return {k: None for k in metric_keys}

    point = _scalar_metrics(rows, ece_bins=ece_bins)
    if n == 1 or n_resamples <= 0:
        return {
            k: ({"point": point[k], "ci_low": point[k], "ci_high": point[k]} if point[k] is not None else None)
            for k in metric_keys
        }

    rng = np.random.default_rng(seed)
    samples: Dict[str, List[float]] = {k: [] for k in metric_keys}

    indices_matrix = rng.integers(0, n, size=(n_resamples, n))
    for i in range(n_resamples):
        boot_rows = [rows[idx] for idx in indices_matrix[i]]
        m = _scalar_metrics(boot_rows, ece_bins=ece_bins)
        for k in metric_keys:
            if m[k] is not None:
                samples[k].append(float(m[k]))

    alpha = (1.0 - confidence_level) / 2.0
    low_pct = alpha * 100.0
    high_pct = (1.0 - alpha) * 100.0

    out: Dict[str, Optional[Dict[str, float]]] = {}
    for k in metric_keys:
        if point[k] is None or not samples[k]:
            out[k] = None
        else:
            arr = np.array(samples[k], dtype=float)
            out[k] = {
                "point": point[k],
                "ci_low": round(float(np.percentile(arr, low_pct)), 4),
                "ci_high": round(float(np.percentile(arr, high_pct)), 4),
            }
    return out


def compute_agent_metrics(
    rows: List[PredictionRow],
    device: str = "cpu",
    bootstrap_resamples: int = 1000,
    bootstrap_confidence: float = 0.95,
    bootstrap_seed: int = 42,
    ece_bins: int = 10,
    include_laya_chunking: bool = False,
) -> Dict[str, Any]:
    """Compute complete metrics package for one agent/baseline on a slice of PredictionRow."""
    n = len(rows)
    answered_rows = [r for r in rows if r.predicted_label in ANSWERED_VERDICTS]
    abstained_rows = [r for r in rows if r.predicted_label == "ABSTAIN"]
    error_rows = [r for r in rows if r.predicted_label == "ERROR"]
    scored_count = len(answered_rows) + len(abstained_rows)

    gold_classes = sorted({r.gold_label for r in rows})

    # Per-class precision, recall, F1
    per_class: Dict[str, Dict[str, Any]] = {}
    f1_values = []
    for c in gold_classes:
        tp = sum(1 for r in rows if r.gold_label == c and r.predicted_label == c)
        fp = sum(1 for r in rows if r.gold_label != c and r.predicted_label == c)
        fn = sum(1 for r in rows if r.gold_label == c and r.predicted_label != c)
        support = sum(1 for r in rows if r.gold_label == c)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        f1_values.append(f1)
        per_class[c] = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "support": support,
            "tp": tp,
            "fp": fp,
            "fn": fn,
        }

    accuracy = round(sum(1 for r in rows if r.predicted_label == r.gold_label) / n, 4) if n > 0 else None
    accuracy_on_answered = (
        round(sum(1 for r in answered_rows if r.predicted_label == r.gold_label) / len(answered_rows), 4)
        if answered_rows else None
    )
    macro_f1 = round(float(np.mean(f1_values)), 4) if f1_values else None

    # Confusion matrix with SUSPICIOUS and ABSTAIN as explicit separate columns
    confusion_matrix: Dict[str, Dict[str, int]] = {}
    for g in gold_classes:
        confusion_matrix[g] = {col: 0 for col in PREDICTION_COLUMNS}
    for r in rows:
        col = r.predicted_label if r.predicted_label in PREDICTION_COLUMNS else "ERROR"
        confusion_matrix[r.gold_label][col] += 1

    # Phishing false negatives & LEGITIMATE false positives
    phish_rows = [r for r in rows if r.gold_label == "PHISHING"]
    phish_fn_breakdown = Counter(r.predicted_label for r in phish_rows if r.predicted_label != "PHISHING")
    phishing_fn_info = {
        "phishing_support": len(phish_rows),
        "missed_as_legitimate_count": sum(1 for r in phish_rows if r.predicted_label == "LEGITIMATE"),
        "missed_as_legitimate_rate": (
            round(sum(1 for r in phish_rows if r.predicted_label == "LEGITIMATE") / len(phish_rows), 4)
            if phish_rows else None
        ),
        "not_predicted_phishing_count": sum(1 for r in phish_rows if r.predicted_label != "PHISHING"),
        "not_predicted_phishing_rate": (
            round(sum(1 for r in phish_rows if r.predicted_label != "PHISHING") / len(phish_rows), 4)
            if phish_rows else None
        ),
        "predicted_instead_breakdown": dict(phish_fn_breakdown),
        "missed_as_legitimate_ids": [
            r.record_id for r in phish_rows if r.predicted_label == "LEGITIMATE"
        ][:50],
    }

    legit_rows = [r for r in rows if r.gold_label == "LEGITIMATE"]
    legit_fp_breakdown = Counter(r.predicted_label for r in legit_rows if r.predicted_label in THREAT_CLASSES)
    legitimate_fp_info = {
        "legitimate_support": len(legit_rows),
        "false_positive_count": sum(1 for r in legit_rows if r.predicted_label in THREAT_CLASSES),
        "false_positive_rate": (
            round(sum(1 for r in legit_rows if r.predicted_label in THREAT_CLASSES) / len(legit_rows), 4)
            if legit_rows else None
        ),
        "flagged_as_breakdown": dict(legit_fp_breakdown),
        "false_positive_ids": [
            r.record_id for r in legit_rows if r.predicted_label in THREAT_CLASSES
        ][:50],
    }

    # Binary threat vs LEGITIMATE view
    if answered_rows:
        btp = sum(1 for r in answered_rows if r.gold_label in THREAT_CLASSES and r.predicted_label in THREAT_CLASSES)
        bfp = sum(1 for r in answered_rows if r.gold_label == "LEGITIMATE" and r.predicted_label in THREAT_CLASSES)
        btn = sum(1 for r in answered_rows if r.gold_label == "LEGITIMATE" and r.predicted_label == "LEGITIMATE")
        bfn = sum(1 for r in answered_rows if r.gold_label in THREAT_CLASSES and r.predicted_label == "LEGITIMATE")
        bprec = btp / (btp + bfp) if (btp + bfp) > 0 else 0.0
        brec = btp / (btp + bfn) if (btp + bfn) > 0 else 0.0
        bf1 = (2 * bprec * brec / (bprec + brec)) if (bprec + brec) > 0 else 0.0
        bacc = (btp + btn) / len(answered_rows)
        bfpr = bfp / (bfp + btn) if (bfp + btn) > 0 else None
        bfnr = bfn / (bfn + btp) if (bfn + btp) > 0 else None
        binary_view = {
            "rule": BINARY_THREAT_RULE,
            "answered_evaluated": len(answered_rows),
            "tp": btp,
            "fp": bfp,
            "tn": btn,
            "fn": bfn,
            "accuracy": round(bacc, 4),
            "precision": round(bprec, 4),
            "recall": round(brec, 4),
            "f1": round(bf1, 4),
            "fpr": round(bfpr, 4) if bfpr is not None else None,
            "fnr": round(bfnr, 4) if bfnr is not None else None,
        }
    else:
        binary_view = {
            "rule": BINARY_THREAT_RULE,
            "answered_evaluated": 0,
            "tp": 0, "fp": 0, "tn": 0, "fn": 0,
            "accuracy": None, "precision": None, "recall": None, "f1": None,
            "fpr": None, "fnr": None,
        }

    # Calibration (reported separately from classification accuracy; always labeled uncalibrated)
    cal_rows = [r for r in answered_rows if r.confidence is not None]
    if cal_rows:
        y_bin = np.array([1.0 if r.gold_label in THREAT_CLASSES else 0.0 for r in cal_rows])
        p_bin = np.array([
            float(r.confidence) if r.predicted_label in THREAT_CLASSES else (1.0 - float(r.confidence))
            for r in cal_rows
        ])
        brier_bin, ece_bin = _compute_brier_and_ece(y_bin, p_bin, n_bins=ece_bins)

        y_top = np.array([1.0 if r.predicted_label == r.gold_label else 0.0 for r in cal_rows])
        p_top = np.array([float(r.confidence) for r in cal_rows])
        brier_top, ece_top = _compute_brier_and_ece(y_top, p_top, n_bins=ece_bins)

        calibration = {
            "available": True,
            "calibration_label": "UNCALIBRATED",
            "note": "Reported separately from classification accuracy. Scores are uncalibrated unless independently validated.",
            "evaluated_count": len(cal_rows),
            "ece_bins": ece_bins,
            "binary_threat_brier_score": brier_bin,
            "binary_threat_ece": ece_bin,
            "predicted_class_brier_score": brier_top,
            "predicted_class_ece": ece_top,
        }
    else:
        calibration = {
            "available": False,
            "calibration_label": "NOT_APPLICABLE",
            "note": "No confidence scores produced by this model/baseline.",
            "evaluated_count": 0,
            "ece_bins": ece_bins,
            "binary_threat_brier_score": None,
            "binary_threat_ece": None,
            "predicted_class_brier_score": None,
            "predicted_class_ece": None,
        }

    # Latency stats
    latencies = [r.latency_ms for r in rows if r.latency_ms >= 0]
    latency = {
        "median_ms": round(float(np.median(latencies)), 3) if latencies else None,
        "p95_ms": round(float(np.percentile(latencies, 95)), 3) if latencies else None,
        "device": device,
    }

    # Bootstrap 95% CIs
    bootstrap_cis = compute_bootstrap_cis(
        rows=rows,
        n_resamples=bootstrap_resamples,
        confidence_level=bootstrap_confidence,
        seed=bootstrap_seed,
        ece_bins=ece_bins,
    )

    result: Dict[str, Any] = {
        "total_examples": n,
        "scored_count": scored_count,
        "coverage": {
            "answered": len(answered_rows),
            "abstained": len(abstained_rows),
            "errors": len(error_rows),
            "coverage_rate": round(len(answered_rows) / n, 4) if n > 0 else 0.0,
            "abstained_ids": [r.record_id for r in abstained_rows][:50],
            "error_ids": [r.record_id for r in error_rows][:50],
        },
        "accuracy": accuracy,
        "accuracy_on_answered": accuracy_on_answered,
        "macro_f1": macro_f1,
        "per_class": per_class,
        "confusion_matrix": {
            "columns": list(PREDICTION_COLUMNS),
            "rows": confusion_matrix,
        },
        "phishing_false_negatives": phishing_fn_info,
        "legitimate_false_positives": legitimate_fp_info,
        "binary_threat_vs_legitimate": binary_view,
        "calibration": calibration,
        "bootstrap_ci_95": bootstrap_cis,
        "latency": latency,
    }

    if include_laya_chunking:
        chunked_count = sum(1 for r in rows if r.chunked)
        total_chunks = sum(r.num_chunks for r in rows)
        excluded_list = [r.excluded_tokens for r in rows]
        result["laya_chunking"] = {
            "emails_chunked": chunked_count,
            "total_chunks": total_chunks,
            "total_excluded_tokens": int(sum(excluded_list)),
            "median_excluded_tokens": round(float(np.median(excluded_list)), 1) if excluded_list else 0.0,
        }

    return result


def compute_per_source_metrics(
    rows: List[PredictionRow],
    device: str = "cpu",
    bootstrap_resamples: int = 1000,
    bootstrap_confidence: float = 0.95,
    bootstrap_seed: int = 42,
    ece_bins: int = 10,
    include_laya_chunking: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """Compute metrics and 95% bootstrap CIs broken down by source_name."""
    by_source: Dict[str, List[PredictionRow]] = defaultdict(list)
    for r in rows:
        by_source[r.source_name].append(r)

    out: Dict[str, Dict[str, Any]] = {}
    for src in sorted(by_source.keys()):
        out[src] = compute_agent_metrics(
            rows=by_source[src],
            device=device,
            bootstrap_resamples=bootstrap_resamples,
            bootstrap_confidence=bootstrap_confidence,
            bootstrap_seed=bootstrap_seed,
            ece_bins=ece_bins,
            include_laya_chunking=include_laya_chunking,
        )
    return out


def assess_limitations(
    test_count: int,
    test_class_counts: Dict[str, int],
    dataset_manifests: List[Dict[str, Any]],
    thresholds: Dict[str, Any],
    reference_year: Optional[int] = None,
) -> Dict[str, Any]:
    """Mark evaluation results as LIMITED when configured thresholds are breached."""
    reasons: List[str] = []
    min_test = int(thresholds.get("min_test_examples", 200))
    min_per_class = int(thresholds.get("min_per_class_examples", 30))
    max_age_years = int(thresholds.get("max_age_years", 5))
    flag_synthetic = bool(thresholds.get("flag_synthetic", True))
    flag_same_source = bool(thresholds.get("flag_same_source_as_training", True))

    cur_year = reference_year if reference_year is not None else datetime.now(timezone.utc).year

    if test_count < min_test:
        reasons.append(
            f"Small test set: {test_count} evaluated examples is below configured threshold ({min_test})."
        )

    small_classes = {c: cnt for c, cnt in sorted(test_class_counts.items()) if cnt < min_per_class}
    if small_classes:
        summary = ", ".join(f"{c}={cnt}" for c, cnt in small_classes.items())
        reasons.append(
            f"Small per-class sample size (< {min_per_class}): {summary}."
        )

    for m in dataset_manifests:
        name = m.get("name", "unknown")
        if flag_synthetic and m.get("synthetic"):
            reasons.append(f"Synthetic data: dataset '{name}' is marked synthetic.")
        if flag_same_source and m.get("same_source_as_training"):
            reasons.append(f"Training-source overlap risk: dataset '{name}' comes from the same source as training data.")
        ds_year = m.get("year")
        if ds_year is not None and (cur_year - int(ds_year)) > max_age_years:
            reasons.append(
                f"Old corpus: dataset '{name}' is from {ds_year} (age {cur_year - int(ds_year)} years > {max_age_years}-year threshold)."
            )

    return {
        "limited": len(reasons) > 0,
        "reasons": reasons,
        "thresholds_applied": {
            "min_test_examples": min_test,
            "min_per_class_examples": min_per_class,
            "max_age_years": max_age_years,
            "flag_synthetic": flag_synthetic,
            "flag_same_source_as_training": flag_same_source,
        },
    }
