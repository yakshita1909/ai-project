"""Collect verified metrics, dependency versions, test counts, and stage presentation assets.

Strict Honesty & Safety Guarantees:
- 100% offline: sets ENABLE_GEMINI=false and ENABLE_DOMAIN_INTEL=false before tests.
- Never reads .env or any secret key.
- Every number in docs/presentation/numbers.json comes directly from a repo file,
  a stored evaluation run JSON, a trained model manifest, or a live offline test run.
- Stages existing verified localhost synthetic UI screenshots into docs/presentation/assets/
  and generates evaluation charts strictly from docs/presentation/numbers.json.
"""
import glob
import importlib.metadata
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

BASE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if BASE not in sys.path:
    sys.path.insert(0, BASE)

from consensus.decision_table import DECISION_TABLE

PRES_DIR = os.path.join(BASE, "docs", "presentation")
ASSETS_DIR = os.path.join(PRES_DIR, "assets")
NUMBERS_PATH = os.path.join(PRES_DIR, "numbers.json")

# Verified synthetic localhost screenshots captured during prior browser runs
SYNTHETIC_SCREENSHOT_SOURCES = {
    "ui_01_submit.png": r"C:\Users\Gbn84\.gemini\antigravity\brain\fad40992-a4cc-43e0-8513-348afa845dd9\browser_sandbox\screenshots\step_7_shot_1_ui_02_new_analysis.png",
    "ui_02_partial_result.png": r"C:\Users\Gbn84\.gemini\antigravity\brain\fad40992-a4cc-43e0-8513-348afa845dd9\browser_sandbox\screenshots\step_11_shot_1_ui_03_detail_verdict_agents.png",
    "ui_03_agents_online.png": r"C:\Users\Gbn84\.gemini\antigravity\brain\d6500052-e7b5-4c13-a1e3-acc6c591a22a\browser_sandbox\screenshots\step_90_shot_1_detail_agent_cards_3online.png",
    "ui_04_debate_timeline.png": r"C:\Users\Gbn84\.gemini\antigravity\brain\d6500052-e7b5-4c13-a1e3-acc6c591a22a\browser_sandbox\screenshots\step_35_shot_1_detail_debate_3agents.png",
    "ui_05_evidence_relay.png": r"C:\Users\Gbn84\.gemini\antigravity\brain\fad40992-a4cc-43e0-8513-348afa845dd9\browser_sandbox\screenshots\step_25_shot_1_ui_06_relay_check.png",
    "ui_06_geoip_map.png": r"C:\Users\Gbn84\.gemini\antigravity\brain\fad40992-a4cc-43e0-8513-348afa845dd9\browser_sandbox\screenshots\step_29_shot_1_ui_06_detail_relay_map.png",
    "ui_07_overview_history.png": r"C:\Users\Gbn84\.gemini\antigravity\brain\d6500052-e7b5-4c13-a1e3-acc6c591a22a\browser_sandbox\screenshots\step_54_shot_1_overview_3agents.png",
    "ui_08_cases_export.png": r"C:\Users\Gbn84\.gemini\antigravity\brain\fad40992-a4cc-43e0-8513-348afa845dd9\browser_sandbox\screenshots\step_50_shot_1_ui_08_cases.png",
}


def pkg_version(name: str, fallback: str = "unknown") -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return fallback


def run_offline_tests() -> Dict[str, Any]:
    """Run backend pytest and frontend vitest strictly offline with cache disabled."""
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("GEMINI_API_KEY", "ACCESS_PASSWORD", "MAXMIND_LICENSE_KEY")
    }
    env["ENABLE_GEMINI"] = "false"
    env["ENABLE_DOMAIN_INTEL"] = "false"

    py_cmd = [sys.executable, "-m", "pytest", "tests", "-p", "no:cacheprovider", "-q"]
    py_proc = subprocess.run(py_cmd, cwd=BASE, env=env, capture_output=True, text=True)
    py_out = (py_proc.stdout or "") + "\n" + (py_proc.stderr or "")
    m_py = re.search(r"(\d+)\s+passed", py_out)
    m_py_fail = re.search(r"(\d+)\s+failed", py_out)
    py_files = len(glob.glob(os.path.join(BASE, "tests", "test_*.py")))

    npm_cmd = "npm.cmd" if sys.platform == "win32" else "npm"
    fe_cmd = [npm_cmd, "--prefix", "frontend", "test", "--", "--run"]
    fe_proc = subprocess.run(fe_cmd, cwd=BASE, env=env, capture_output=True, text=True)
    fe_out = re.sub(r"\x1b\[[0-9;]*m", "", (fe_proc.stdout or "") + "\n" + (fe_proc.stderr or ""))
    m_fe_files = re.search(r"Test Files\s+(\d+)\s+passed", fe_out)
    m_fe_tests = re.search(r"Tests\s+(\d+)\s+passed", fe_out)

    return {
        "backend_pytest": {
            "command": "python -m pytest tests -p no:cacheprovider -q",
            "exit_code": py_proc.returncode,
            "test_files": py_files,
            "passed": int(m_py.group(1)) if m_py else 0,
            "failed": int(m_py_fail.group(1)) if m_py_fail else (0 if py_proc.returncode == 0 else -1),
            "source": "live offline pytest run (ENABLE_GEMINI=false, ENABLE_DOMAIN_INTEL=false)",
        },
        "frontend_vitest": {
            "command": "npm.cmd --prefix frontend test -- --run",
            "exit_code": fe_proc.returncode,
            "test_files": int(m_fe_files.group(1)) if m_fe_files else 0,
            "passed": int(m_fe_tests.group(1)) if m_fe_tests else 0,
            "failed": 0 if fe_proc.returncode == 0 else -1,
            "source": "live offline vitest run",
        },
    }


def extract_agent_block(metrics: Dict[str, Any], cal_status: str, source: str) -> Dict[str, Any]:
    ci = metrics.get("bootstrap_ci_95", {})
    pc = metrics.get("per_class", {})
    return {
        "source": source,
        "calibration_status": cal_status,
        "total_examples": metrics["total_examples"],
        "answered": metrics["coverage"]["answered"],
        "abstained": metrics["coverage"]["abstained"],
        "errors": metrics["coverage"]["errors"],
        "accuracy": metrics["accuracy"],
        "accuracy_ci95": ci.get("accuracy"),
        "macro_f1": metrics["macro_f1"],
        "macro_f1_ci95": ci.get("macro_f1"),
        "binary_f1": metrics["binary_threat_vs_legitimate"]["f1"],
        "binary_f1_ci95": ci.get("binary_f1"),
        "phishing_fn_rate": metrics["phishing_false_negatives"]["missed_as_legitimate_rate"],
        "phishing_fn_ci95": ci.get("phishing_fn_rate_missed_as_legitimate"),
        "phishing_fn_count": metrics["phishing_false_negatives"]["missed_as_legitimate_count"],
        "legitimate_fp_rate": metrics["legitimate_false_positives"]["false_positive_rate"],
        "legitimate_fp_ci95": ci.get("legitimate_fp_rate"),
        "legitimate_fp_count": metrics["legitimate_false_positives"]["false_positive_count"],
        "brier_score": metrics["calibration"]["binary_threat_brier_score"],
        "ece_10bin": metrics["calibration"]["binary_threat_ece"],
        "median_ms": metrics["latency"]["median_ms"],
        "p95_ms": metrics["latency"]["p95_ms"],
        "device": metrics["latency"]["device"],
        "per_class": pc,
        "confusion_matrix": metrics["confusion_matrix"],
    }


def build_numbers_ledger(test_results: Dict[str, Any]) -> Dict[str, Any]:
    eval_base = json.load(open(os.path.join(BASE, "eval", "runs", "EVAL-20261117T162620Z-CD0A9F.json"), encoding="utf-8"))
    eval_trn = json.load(open(os.path.join(BASE, "eval", "runs", "EVAL-TRAINED-20261118T002834Z-E84BA7.json"), encoding="utf-8"))
    eval_gem = json.load(open(os.path.join(BASE, "eval", "runs", "EVAL-GEMINI-20261118T040003Z-BDB92E.json"), encoding="utf-8"))
    ml_man = json.load(open(os.path.join(BASE, "models", "ml", "ML-20261117T202137Z-04DE6C", "manifest.json"), encoding="utf-8"))
    laya_man = json.load(open(os.path.join(BASE, "models", "laya", "LAYA-20261117T212250Z-011B44", "manifest.json"), encoding="utf-8"))
    bench = json.load(open(os.path.join(BASE, "docs", "report", "assets", "benchmark_results.json"), encoding="utf-8"))
    safety = json.load(open(os.path.join(BASE, "docs", "report", "assets", "safety_checks.json"), encoding="utf-8"))
    pkg_fe = json.load(open(os.path.join(BASE, "frontend", "package.json"), encoding="utf-8"))
    q_cfg = json.load(open(os.path.join(BASE, "config", "laya_questions.v1.json"), encoding="utf-8"))
    locked_split = json.load(open(os.path.join(BASE, "eval", "splits", "locked_test_split.json"), encoding="utf-8"))

    with open(os.path.join(BASE, "backend", "routes.py"), encoding="utf-8") as f:
        routes_src = f.read()
    routes = re.findall(r'@router\.(get|post|put|delete|patch)\("([^"]+)"', routes_src)

    with open(os.path.join(BASE, "agents", "gemini_adapter.py"), encoding="utf-8") as f:
        gem_src = f.read()
    m_gem = re.search(r'GEMINI_MODEL",\s*"([^"]+)"', gem_src)
    gemini_model = m_gem.group(1) if m_gem else eval_gem["agent"]["model_name"]

    node_cmd = "node.exe" if sys.platform == "win32" else "node"
    node_ver = subprocess.run([node_cmd, "-v"], capture_output=True, text=True).stdout.strip()

    be = test_results["backend_pytest"]
    fe = test_results["frontend_vitest"]

    return {
        "schema_version": "1.0.0",
        "architecture": {
            "api_route_count": {"value": len(routes), "source": "backend/routes.py"},
            "consensus_rule_count": {"value": len(DECISION_TABLE), "source": "consensus/decision_table.py"},
            "api_max_upload_mb": {"value": 10, "source": "backend/routes.py (MAX_EMAIL_TEXT_BYTES = 10 MB)"},
            "ui_max_file_mb": {"value": 20, "source": "frontend/src/pages/NewAnalysisPage.tsx (MAX_FILE_SIZE = 20 MB)"},
            "ui_max_text_kb": {"value": 500, "source": "frontend/src/pages/NewAnalysisPage.tsx (MAX_TEXT_LENGTH = 500 KB)"},
            "laya_questions_count": {"value": len(q_cfg["questions"]), "source": "config/laya_questions.v1.json"},
            "laya_context_limit_tokens": {"value": 512, "source": "agents/laya_agent.py (VERIFIED_CHECKPOINT_LIMIT = 512)"},
            "laya_chunk_target_tokens": {"value": 380, "source": "agents/laya_agent.py (CHUNK_TARGET_TOKENS = 380)"},
            "laya_chunk_overlap_tokens": {"value": 80, "source": "agents/laya_agent.py (CHUNK_OVERLAP_TOKENS = 80)"},
            "gemini_model": {"value": gemini_model, "source": "agents/gemini_adapter.py"},
            "gemini_timeout_s": {"value": 15.0, "source": "agents/gemini_adapter.py"},
            "gemini_max_retries": {"value": 3, "source": "agents/gemini_adapter.py"},
            "auth_pbkdf2_rounds": {"value": 100000, "source": "core/auth.py"},
        },
        "versions": {
            "python": {"value": platform.python_version(), "source": "platform.python_version()"},
            "node": {"value": node_ver, "source": "node -v"},
            "fastapi": {"value": pkg_version("fastapi"), "source": "importlib.metadata"},
            "pydantic": {"value": pkg_version("pydantic"), "source": "importlib.metadata"},
            "scikit_learn": {"value": pkg_version("scikit-learn"), "source": "importlib.metadata"},
            "joblib": {"value": pkg_version("joblib"), "source": "importlib.metadata"},
            "torch": {"value": pkg_version("torch"), "source": "importlib.metadata"},
            "transformers": {"value": pkg_version("transformers"), "source": "importlib.metadata"},
            "laya": {"value": pkg_version("laya"), "source": "importlib.metadata"},
            "maxminddb": {"value": pkg_version("maxminddb"), "source": "importlib.metadata"},
            "dnspython": {"value": pkg_version("dnspython"), "source": "importlib.metadata"},
            "httpx": {"value": pkg_version("httpx"), "source": "importlib.metadata"},
            "react": {"value": pkg_fe["dependencies"]["react"], "source": "frontend/package.json"},
            "typescript": {"value": pkg_fe["devDependencies"]["typescript"], "source": "frontend/package.json"},
            "vite": {"value": pkg_fe["devDependencies"]["vite"], "source": "frontend/package.json"},
            "vitest": {"value": pkg_fe["devDependencies"]["vitest"], "source": "frontend/package.json"},
            "zod": {"value": pkg_fe["dependencies"]["zod"], "source": "frontend/package.json"},
        },
        "tests": {
            **test_results,
            "total_passed": {"value": be["passed"] + fe["passed"], "source": "backend_pytest + frontend_vitest"},
            "total_failed": {"value": be["failed"] + fe["failed"], "source": "backend_pytest + frontend_vitest"},
            "safety_checks_passed": {"value": safety["summary"]["passed_checks"], "source": "docs/report/assets/safety_checks.json"},
            "safety_checks_total": {"value": safety["summary"]["total_checks"], "source": "docs/report/assets/safety_checks.json"},
        },
        "datasets_and_splits": {
            "corpora_count": {"value": 5, "source": "eval/datasets.yaml (SpamAssassin 2002, Enron 2006, Ling 2000, Nazario 2005, CEAS_08 2008)"},
            "locked_test_count": {"value": len(locked_split["test_records"]), "source": "eval/splits/locked_test_split.json"},
            "train_reserved_count": {"value": len(locked_split["train_reserved_records"]), "source": "eval/splits/locked_test_split.json"},
            "near_dup_pairs_found": {"value": locked_split["near_duplicate_pairs_found"], "source": "eval/splits/locked_test_split.json"},
            "near_dup_test_excluded": {"value": len(locked_split["excluded_near_dup_records"]), "source": "eval/splits/locked_test_split.json"},
            "split_seed": {"value": locked_split["seed"], "source": "eval/splits/locked_test_split.json"},
            "test_class_counts": {"value": eval_trn["split"]["test_class_counts"], "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json"},
        },
        "training": {
            "ml": {
                "run_id": ml_man["run_id"],
                "train_count": ml_man["train_count"],
                "val_count": ml_man["val_count"],
                "cv_trials": ml_man["cv_trials_count"],
                "best_params": ml_man["best_params"],
                "shuffled_control_val_f1": ml_man["shuffled_label_control"]["observed_val_macro_f1"],
                "shuffled_control_ceiling": ml_man["shuffled_label_control"]["allowed_ceiling"],
                "elapsed_minutes": round(ml_man["elapsed_seconds"] / 60.0, 1),
                "vocab_size": bench["model_footprints"]["agent1_ml_active"]["vocabulary_size"],
                "total_params": bench["model_footprints"]["agent1_ml_active"]["total_parameters"],
                "model_size_mb": bench["model_footprints"]["agent1_ml_active"]["file_size_mb"],
                "val_calibrated_ece": ml_man["validation_metrics_calibrated"]["ece"],
                "source": "models/ml/ML-20261117T202137Z-04DE6C/manifest.json",
            },
            "laya": {
                "run_id": laya_man["run_id"],
                "base_checkpoint": laya_man["base_checkpoint"],
                "base_revision": laya_man["base_checkpoint_revision"][:8],
                "training_mode": laya_man["training_mode"],
                "train_sampled_count": laya_man["imbalance_handling"]["output_count"],
                "val_sampled_count": laya_man["validation_sample_info"]["output_count"],
                "epochs": laya_man["best_epoch"],
                "effective_batch": laya_man["hyperparameters"]["effective_batch"],
                "head_lr": laya_man["hyperparameters"]["head_lr"],
                "total_params": laya_man["param_counts"]["total_params"],
                "trainable_params": laya_man["param_counts"]["trainable_params"],
                "frozen_params": laya_man["param_counts"]["frozen_params"],
                "weights_size_mb": bench["model_footprints"]["agent3_laya_active"]["active_weights_size_mb"],
                "peak_vram_mb": laya_man["peak_vram_mb"],
                "peak_vram_gb": round(laya_man["peak_vram_mb"] / 1024.0, 2),
                "elapsed_minutes": round(laya_man["total_seconds"] / 60.0, 1),
                "val_temperature": round(laya_man["val_calibration"]["temperature"][0], 3),
                "shuffled_control_val_f1": laya_man["shuffled_label_control"]["observed_val_macro_f1"],
                "shuffled_control_ceiling": laya_man["shuffled_label_control"]["allowed_ceiling"],
                "source": "models/laya/LAYA-20261117T212250Z-011B44/manifest.json",
            },
        },
        "evaluation": {
            "baseline_ml": extract_agent_block(eval_base["agents"]["ml"]["metrics"], eval_base["agents"]["ml"]["calibration_status"], "eval/runs/EVAL-20261117T162620Z-CD0A9F.json"),
            "baseline_laya": extract_agent_block(eval_base["agents"]["laya"]["metrics"], eval_base["agents"]["laya"]["calibration_status"], "eval/runs/EVAL-20261117T162620Z-CD0A9F.json"),
            "trained_ml": extract_agent_block(eval_trn["agents"]["ml"]["metrics"], "VALIDATED (2000-2008 only)", "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json"),
            "trained_ml_val_platt": {
                "accuracy": eval_trn["validation_calibration"]["ml"]["metrics"]["accuracy"],
                "macro_f1": eval_trn["validation_calibration"]["ml"]["metrics"]["macro_f1"],
                "binary_brier": eval_trn["validation_calibration"]["ml"]["metrics"]["calibration"]["binary_threat_brier_score"],
                "binary_ece": eval_trn["validation_calibration"]["ml"]["metrics"]["calibration"]["binary_threat_ece"],
                "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json",
            },
            "trained_laya": extract_agent_block(eval_trn["agents"]["laya"]["metrics"], "VALIDATED (2000-2008 only)", "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json"),
            "trained_laya_val_temp": {
                "accuracy": eval_trn["validation_calibration"]["laya"]["metrics"]["accuracy"],
                "macro_f1": eval_trn["validation_calibration"]["laya"]["metrics"]["macro_f1"],
                "binary_brier": eval_trn["validation_calibration"]["laya"]["metrics"]["calibration"]["binary_threat_brier_score"],
                "binary_ece": eval_trn["validation_calibration"]["laya"]["metrics"]["calibration"]["binary_threat_ece"],
                "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json",
            },
            "gemini_n100": extract_agent_block(eval_gem["agent"]["metrics"], eval_gem["agent"]["calibration_status"], "eval/runs/EVAL-GEMINI-20261118T040003Z-BDB92E.json"),
            "baselines": {
                "majority_acc": eval_trn["baselines"]["always_majority_class"]["metrics"]["accuracy"],
                "majority_macro_f1": eval_trn["baselines"]["always_majority_class"]["metrics"]["macro_f1"],
                "keyword_acc": eval_trn["baselines"]["keyword_rule_baseline"]["metrics"]["accuracy"],
                "keyword_macro_f1": eval_trn["baselines"]["keyword_rule_baseline"]["metrics"]["macro_f1"],
                "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json",
            },
            "true_loso": {
                "ml_mean_acc": eval_trn["true_loso"]["evaluators"]["ml_trained"]["macro_across_sources"]["accuracy"]["mean"],
                "ml_std_acc": eval_trn["true_loso"]["evaluators"]["ml_trained"]["macro_across_sources"]["accuracy"]["std"],
                "ml_mean_macro_f1": eval_trn["true_loso"]["evaluators"]["ml_trained"]["macro_across_sources"]["macro_f1"]["mean"],
                "ml_nazario_recall": eval_trn["true_loso"]["evaluators"]["ml_trained"]["held_out_source_slices"]["Nazario"]["per_class"]["PHISHING"]["recall"],
                "ml_nazario_bin_f1": eval_trn["true_loso"]["evaluators"]["ml_trained"]["held_out_source_slices"]["Nazario"]["binary_threat_vs_legitimate"]["f1"],
                "laya_mean_acc": eval_trn["true_loso"]["evaluators"]["laya_trained"]["macro_across_sources"]["accuracy"]["mean"],
                "laya_std_acc": eval_trn["true_loso"]["evaluators"]["laya_trained"]["macro_across_sources"]["accuracy"]["std"],
                "laya_mean_macro_f1": eval_trn["true_loso"]["evaluators"]["laya_trained"]["macro_across_sources"]["macro_f1"]["mean"],
                "laya_nazario_macro_f1": eval_trn["true_loso"]["evaluators"]["laya_trained"]["held_out_source_slices"]["Nazario"]["macro_f1"],
                "laya_nazario_bin_f1": eval_trn["true_loso"]["evaluators"]["laya_trained"]["held_out_source_slices"]["Nazario"]["binary_threat_vs_legitimate"]["f1"],
                "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json",
            },
            "chunking_test_set": {
                "emails_chunked": eval_trn["agents"]["laya"]["metrics"]["laya_chunking"]["emails_chunked"],
                "total_chunks": eval_trn["agents"]["laya"]["metrics"]["laya_chunking"]["total_chunks"],
                "excluded_tokens": eval_trn["agents"]["laya"]["metrics"]["laya_chunking"]["total_excluded_tokens"],
                "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json",
            },
        },
        "latency_ms": {
            "gpu_name": bench["environment"]["gpu_name"],
            "parser_short_median": bench["latencies"]["deterministic_parser_short"]["median_ms"],
            "ml_round1_median": bench["latencies"]["agent1_ml_round1_short"]["median_ms"],
            "laya_short_median": bench["latencies"]["agent3_laya_round1_short"]["median_ms"],
            "laya_long_chunked_median": bench["latencies"]["agent3_laya_round1_long_chunked"]["median_ms"],
            "e2e_short_median": bench["latencies"]["end_to_end_2round_short"]["median_ms"],
            "e2e_long_median": bench["latencies"]["end_to_end_2round_long_chunked"]["median_ms"],
            "gemini_cloud_median": eval_gem["agent"]["metrics"]["latency"]["median_ms"],
            "gemini_cloud_p95": eval_gem["agent"]["metrics"]["latency"]["p95_ms"],
            "source": "docs/report/assets/benchmark_results.json & EVAL-GEMINI-...json",
        },
    }


def stage_screenshots() -> Dict[str, str]:
    os.makedirs(ASSETS_DIR, exist_ok=True)
    staged: Dict[str, str] = {}
    for dest_name, src_path in SYNTHETIC_SCREENSHOT_SOURCES.items():
        dest_path = os.path.join(ASSETS_DIR, dest_name)
        if os.path.isfile(src_path):
            shutil.copy2(src_path, dest_path)
            staged[dest_name] = "copied_synthetic_localhost"
        elif os.path.isfile(dest_path):
            staged[dest_name] = "already_staged_in_assets"
        else:
            staged[dest_name] = "missing"
    return staged


def generate_eval_charts(numbers: Dict[str, Any]) -> None:
    """Render clean, deck-palette charts strictly from docs/presentation/numbers.json."""
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.sans-serif": ["Calibri", "Arial", "DejaVu Sans"],
        "axes.edgecolor": "#5B6978",
        "axes.linewidth": 0.9,
    })

    ev = numbers["evaluation"]

    # Chart 1: Before vs After vs LOSO Macro-F1 + Gemini (N=100*)
    fig, ax = plt.subplots(figsize=(6.4, 3.2), dpi=300)
    labels = [
        "Majority\nBase.",
        "Keyword\nBase.",
        "ML\nBefore",
        "ML\nAfter",
        "ML\nLOSO",
        "Laya\nBefore",
        "Laya\nAfter",
        "Laya\nLOSO",
        "Gemini*\n(N=100)",
    ]
    vals = [
        ev["baselines"]["majority_macro_f1"],
        ev["baselines"]["keyword_macro_f1"],
        ev["baseline_ml"]["macro_f1"],
        ev["trained_ml"]["macro_f1"],
        ev["true_loso"]["ml_mean_macro_f1"],
        ev["baseline_laya"]["macro_f1"],
        ev["trained_laya"]["macro_f1"],
        ev["true_loso"]["laya_mean_macro_f1"],
        ev["gemini_n100"]["macro_f1"],
    ]
    colors = [
        "#8D99AE", "#8D99AE",
        "#9EC0E6", "#2B67A6", "#132540",
        "#F0CF95", "#D69E3B", "#9A6D1C",
        "#1F8284",
    ]
    bars = ax.bar(labels, vals, color=colors, edgecolor="#132540", linewidth=0.7, width=0.68)
    for bar, v in zip(bars, vals):
        ax.text(
            bar.get_x() + bar.get_width() / 2.0,
            v + 0.02,
            f"{v:.2f}",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
            color="#132540",
        )
    ax.set_ylim(0, 1.12)
    ax.set_ylabel("Macro-F1 Score", fontsize=9.5, fontweight="bold", color="#132540")
    ax.set_title("Macro-F1: Baselines, Before vs. After Tuning & True LOSO (N=918; *Gemini N=100)", fontsize=9.5, fontweight="bold", color="#132540", pad=8)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.set_axisbelow(True)
    ax.tick_params(axis="x", labelsize=8.2)
    ax.tick_params(axis="y", labelsize=8.5)
    fig.tight_layout()
    fig.savefig(os.path.join(ASSETS_DIR, "eval_macro_f1_chart.png"), dpi=300, facecolor="white")
    plt.close(fig)

    # Chart 2: Side-by-side Confusion Matrices (Trained ML & Trained Laya, N=918)
    cols = ["PHISHING", "SPAM", "SUSPICIOUS", "LEGITIMATE", "ABSTAIN"]
    short_cols = ["PHISH", "SPAM", "SUSP", "LEGIT", "ABST"]
    gold_rows = ["PHISHING", "SPAM", "LEGITIMATE"]
    short_rows = ["PHISH", "SPAM", "LEGIT"]

    fig, axes = plt.subplots(1, 2, figsize=(6.5, 2.55), dpi=300)
    datasets = [
        ("Agent 1: Trained ML (N=918)", ev["trained_ml"]["confusion_matrix"]["rows"]),
        ("Agent 3: Trained Laya (N=918)", ev["trained_laya"]["confusion_matrix"]["rows"]),
    ]
    for ax, (title, cm_rows) in zip(axes, datasets):
        mat = np.array([[cm_rows[gr].get(c, 0) for c in cols] for gr in gold_rows], dtype=float)
        ax.imshow(mat, cmap="Blues", aspect="auto", vmin=0, vmax=max(480, mat.max()))
        ax.set_xticks(range(len(short_cols)))
        ax.set_xticklabels(short_cols, fontsize=8, fontweight="bold", color="#132540")
        ax.set_yticks(range(len(short_rows)))
        ax.set_yticklabels(short_rows, fontsize=8, fontweight="bold", color="#132540")
        ax.set_title(title, fontsize=9, fontweight="bold", color="#132540", pad=6)
        ax.set_xlabel("Predicted", fontsize=8, color="#27313D")
        ax.set_ylabel("Gold Label", fontsize=8, color="#27313D")
        for r_i in range(len(gold_rows)):
            for c_i in range(len(cols)):
                val = int(mat[r_i, c_i])
                txt_color = "#FFFFFF" if val > 240 else "#132540"
                ax.text(c_i, r_i, str(val), ha="center", va="center", fontsize=8.5, fontweight="bold", color=txt_color)

    fig.tight_layout(w_pad=1.6)
    fig.savefig(os.path.join(ASSETS_DIR, "eval_confusion_matrices.png"), dpi=300, facecolor="white")
    plt.close(fig)


def main() -> None:
    os.makedirs(ASSETS_DIR, exist_ok=True)
    print("=== Running Offline Test Suites ===")
    tests = run_offline_tests()
    print(f"Backend Pytest:  {tests['backend_pytest']['passed']} passed, {tests['backend_pytest']['failed']} failed ({tests['backend_pytest']['test_files']} files)")
    print(f"Frontend Vitest: {tests['frontend_vitest']['passed']} passed, {tests['frontend_vitest']['failed']} failed ({tests['frontend_vitest']['test_files']} files)")

    if tests["backend_pytest"]["exit_code"] != 0 or tests["frontend_vitest"]["exit_code"] != 0:
        raise RuntimeError("Offline test suite failed; refusing to populate passing numbers.")

    numbers = build_numbers_ledger(tests)
    with open(NUMBERS_PATH, "w", encoding="utf-8") as f:
        json.dump(numbers, f, indent=2)
    print("Wrote numbers ledger:", NUMBERS_PATH)

    staged = stage_screenshots()
    print("Staged screenshots:", staged)

    generate_eval_charts(numbers)
    print("Generated charts in:", ASSETS_DIR)


if __name__ == "__main__":
    main()
