"""Build the authoritative evidence ledger docs/report/numbers.json.

Every quantitative number, test count, latency, version, route count, model size,
and evaluation metric cited in the Project Synopsis is stored here alongside its
exact source file or verification command.
"""
import glob
import json
import os
import platform
import re
import subprocess
import sys
from typing import Any, Dict

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import dns
import fastapi
import joblib
import laya
import maxminddb
import pydantic
import sklearn
import torch
import transformers

from consensus.decision_table import DECISION_TABLE

BASE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def run_test_counts() -> Dict[str, Any]:
    """Run offline backend and frontend test suites and parse exact pass counts."""
    env = dict(os.environ)
    env["ENABLE_GEMINI"] = "false"
    env["ENABLE_DOMAIN_INTEL"] = "false"

    py_cmd = [sys.executable, "-m", "pytest", "tests", "-p", "no:cacheprovider", "-q"]
    py_proc = subprocess.run(py_cmd, cwd=BASE, env=env, capture_output=True, text=True)
    py_out = (py_proc.stdout or "") + "\n" + (py_proc.stderr or "")
    m_py = re.search(r"(\d+)\s+passed", py_out)
    py_passed = int(m_py.group(1)) if m_py else 0
    m_py_fail = re.search(r"(\d+)\s+failed", py_out)
    py_failed = int(m_py_fail.group(1)) if m_py_fail else 0
    py_files = len(glob.glob(os.path.join(BASE, "tests", "test_*.py")))

    fe_cmd = ["npm.cmd", "--prefix", "frontend", "test", "--", "--run"]
    fe_proc = subprocess.run(fe_cmd, cwd=BASE, env=env, capture_output=True, text=True)
    fe_out = re.sub(r"\x1b\[[0-9;]*m", "", (fe_proc.stdout or "") + "\n" + (fe_proc.stderr or ""))
    m_fe_files = re.search(r"Test Files\s+(\d+)\s+passed", fe_out)
    m_fe_tests = re.search(r"Tests\s+(\d+)\s+passed", fe_out)
    fe_files = int(m_fe_files.group(1)) if m_fe_files else 0
    fe_passed = int(m_fe_tests.group(1)) if m_fe_tests else 0

    return {
        "backend_pytest": {
            "command": "python -m pytest tests -p no:cacheprovider -q",
            "exit_code": py_proc.returncode,
            "test_files": py_files,
            "passed": py_passed,
            "failed": py_failed,
        },
        "frontend_vitest": {
            "command": "npm.cmd --prefix frontend test -- --run",
            "exit_code": fe_proc.returncode,
            "test_files": fe_files,
            "passed": fe_passed,
            "failed": 0 if fe_proc.returncode == 0 else 1,
        },
    }


def main() -> None:
    bench = json.load(open(os.path.join(BASE, "docs", "report", "assets", "benchmark_results.json"), encoding="utf-8"))
    safety = json.load(open(os.path.join(BASE, "docs", "report", "assets", "safety_checks.json"), encoding="utf-8"))
    eval_base = json.load(open(os.path.join(BASE, "eval", "runs", "EVAL-20261117T162620Z-CD0A9F.json"), encoding="utf-8"))
    eval_trn = json.load(open(os.path.join(BASE, "eval", "runs", "EVAL-TRAINED-20261118T002834Z-E84BA7.json"), encoding="utf-8"))
    gemini_runs = sorted(glob.glob(os.path.join(BASE, "eval", "runs", "EVAL-GEMINI-*.json")))
    eval_gem = json.load(open(gemini_runs[-1], encoding="utf-8")) if gemini_runs else None
    eval_gem_rel = os.path.relpath(gemini_runs[-1], BASE).replace("\\", "/") if gemini_runs else None
    ml_man = json.load(open(os.path.join(BASE, "models", "ml", "ML-20261117T202137Z-04DE6C", "manifest.json"), encoding="utf-8"))
    laya_man = json.load(open(os.path.join(BASE, "models", "laya", "LAYA-20261117T212250Z-011B44", "manifest.json"), encoding="utf-8"))
    pkg_fe = json.load(open(os.path.join(BASE, "frontend", "package.json"), encoding="utf-8"))

    with open(os.path.join(BASE, "backend", "routes.py"), encoding="utf-8") as f:
        routes_src = f.read()
    routes = re.findall(r'@router\.(get|post|put|delete|patch)\("([^"]+)"', routes_src)

    node_ver = subprocess.run(["node", "-v"], capture_output=True, text=True).stdout.strip()
    tests = run_test_counts()

    ledger: Dict[str, Any] = {
        "schema_version": "1.0.0",
        "project_architecture": {
            "api_route_count": {"value": len(routes), "source": "backend/routes.py"},
            "api_routes": {"value": [f"{m.upper()} /api{p}" for m, p in routes], "source": "backend/routes.py"},
            "consensus_rule_count": {"value": len(DECISION_TABLE), "source": "consensus/decision_table.py"},
            "max_upload_bytes_mb": {"value": 10, "source": "backend/routes.py (MAX_EMAIL_TEXT_BYTES = 10 MB)"},
            "laya_context_limit_tokens": {"value": 512, "source": "agents/laya_agent.py (VERIFIED_CHECKPOINT_LIMIT = 512)"},
            "laya_chunk_target_tokens": {"value": 380, "source": "agents/laya_agent.py (CHUNK_TARGET_TOKENS = 380)"},
            "laya_chunk_overlap_tokens": {"value": 64, "source": "agents/laya_agent.py (CHUNK_OVERLAP_TOKENS = 64)"},
        },
        "environment_and_versions": {
            "python": {"value": platform.python_version(), "source": "platform.python_version()"},
            "node": {"value": node_ver, "source": "node -v"},
            "os": {"value": platform.platform(), "source": "platform.platform()"},
            "gpu": {"value": torch.cuda.get_device_name(0) if torch.cuda.is_available() else "CPU-only", "source": "torch.cuda.get_device_name(0)"},
            "gpu_vram_gb": {"value": round(torch.cuda.get_device_properties(0).total_memory / (1024**3), 2) if torch.cuda.is_available() else 0.0, "source": "torch.cuda.get_device_properties(0)"},
            "fastapi": {"value": fastapi.__version__, "source": "fastapi.__version__"},
            "pydantic": {"value": pydantic.__version__, "source": "pydantic.__version__"},
            "scikit_learn": {"value": sklearn.__version__, "source": "sklearn.__version__"},
            "torch": {"value": torch.__version__, "source": "torch.__version__"},
            "transformers": {"value": transformers.__version__, "source": "transformers.__version__"},
            "laya": {"value": getattr(laya, "__version__", "0.4.34"), "source": "laya==0.4.34 (requirements.txt & VERIFIED_ASSUMPTIONS.md)"},
            "joblib": {"value": joblib.__version__, "source": "joblib.__version__"},
            "maxminddb": {"value": maxminddb.__version__, "source": "maxminddb.__version__"},
            "dnspython": {"value": dns.__version__, "source": "dnspython.__version__"},
            "react": {"value": pkg_fe["dependencies"]["react"], "source": "frontend/package.json"},
            "typescript": {"value": pkg_fe["devDependencies"]["typescript"], "source": "frontend/package.json"},
            "vite": {"value": pkg_fe["devDependencies"]["vite"], "source": "frontend/package.json"},
            "vitest": {"value": pkg_fe["devDependencies"]["vitest"], "source": "frontend/package.json"},
            "zod": {"value": pkg_fe["dependencies"]["zod"], "source": "frontend/package.json"},
        },
        "tests": tests,
        "dataset_and_split": {
            "source_corpora_count": {"value": 5, "source": "eval/datasets.yaml (SpamAssassin 2002, Enron 2006, Ling 2000, CEAS_08 2008, Nazario 2005)"},
            "locked_test_count": {"value": eval_trn["split"]["test_count"], "source": "eval/splits/locked_test_split.json & EVAL-TRAINED-20261118T002834Z-E84BA7.json"},
            "train_reserved_count": {"value": eval_trn["split"]["train_reserved_count"], "source": "eval/splits/locked_test_split.json"},
            "train_split_count": {"value": ml_man["train_count"], "source": "models/ml/ML-20261117T202137Z-04DE6C/manifest.json"},
            "val_split_count": {"value": ml_man["val_count"], "source": "models/ml/ML-20261117T202137Z-04DE6C/manifest.json"},
            "test_class_counts": {"value": eval_trn["split"]["test_class_counts"], "source": "EVAL-TRAINED-20261118T002834Z-E84BA7.json"},
            "locked_split_hash": {"value": eval_trn["split"]["split_hash"], "source": "eval/splits/locked_test_split.json"},
        },
        "baseline_evaluation": {
            "run_id": {"value": eval_base["run_id"], "source": "eval/runs/EVAL-20261117T162620Z-CD0A9F.json"},
            "ml": {"value": eval_base["agents"]["ml"]["metrics"], "source": "eval/runs/EVAL-20261117T162620Z-CD0A9F.json"},
            "laya": {"value": eval_base["agents"]["laya"]["metrics"], "source": "eval/runs/EVAL-20261117T162620Z-CD0A9F.json"},
        },
        "trained_evaluation": {
            "run_id": {"value": eval_trn["run_id"], "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json"},
            "limited": {"value": eval_trn["limitations"]["limited"], "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json"},
            "ml": {"value": eval_trn["agents"]["ml"]["metrics"], "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json"},
            "ml_per_source": {"value": eval_trn["agents"]["ml"]["per_source"], "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json"},
            "ml_val_calibrated": {"value": eval_trn["validation_calibrated_test_metrics"]["ml"], "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json"},
            "laya": {"value": eval_trn["agents"]["laya"]["metrics"], "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json"},
            "laya_per_source": {"value": eval_trn["agents"]["laya"]["per_source"], "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json"},
            "laya_val_calibrated": {"value": eval_trn["validation_calibrated_test_metrics"]["laya"], "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json"},
            "baselines": {"value": eval_trn["baselines"], "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json"},
            "true_loso": {"value": eval_trn["true_loso"], "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json"},
            "before_after": {"value": eval_trn["comparison_before_after"], "source": "eval/runs/EVAL-TRAINED-20261118T002834Z-E84BA7.json"},
            "agent2_gemini": {
                "value": eval_gem if eval_gem else "not_yet_evaluated",
                "source": eval_gem_rel if eval_gem_rel else "Offline evaluation rule; ENABLE_GEMINI=false by default",
            },
        },
        "training_telemetry": {
            "ml_run_id": {"value": ml_man["run_id"], "source": "models/ml/ML-20261117T202137Z-04DE6C/manifest.json"},
            "ml_shuffled_control": {"value": ml_man["shuffled_label_control"], "source": "models/ml/ML-20261117T202137Z-04DE6C/manifest.json"},
            "ml_cv_trials": {"value": ml_man["cv_trials_count"], "source": "models/ml/ML-20261117T202137Z-04DE6C/manifest.json"},
            "laya_run_id": {"value": laya_man["run_id"], "source": "models/laya/LAYA-20261117T212250Z-011B44/manifest.json"},
            "laya_peak_vram_mb": {"value": laya_man["peak_vram_mb"], "source": "models/laya/LAYA-20261117T212250Z-011B44/manifest.json"},
            "laya_trainable_params": {"value": laya_man["param_counts"]["trainable_params"], "source": "models/laya/LAYA-20261117T212250Z-011B44/manifest.json"},
            "laya_total_params": {"value": laya_man["param_counts"]["total_params"], "source": "models/laya/LAYA-20261117T212250Z-011B44/manifest.json"},
            "laya_shuffled_control": {"value": laya_man["shuffled_label_control"], "source": "models/laya/LAYA-20261117T212250Z-011B44/manifest.json"},
            "laya_best_epoch": {"value": laya_man["best_epoch"], "source": "models/laya/LAYA-20261117T212250Z-011B44/manifest.json"},
            "laya_val_temp": {"value": laya_man["val_calibration"]["temperature"], "source": "models/laya/LAYA-20261117T212250Z-011B44/manifest.json"},
        },
        "safety_checks": {"value": safety, "source": "scripts/report_assets/safety_checks.py -> docs/report/assets/safety_checks.json"},
        "benchmark": {"value": bench, "source": "scripts/report_assets/benchmark.py --runs 10 -> docs/report/assets/benchmark_results.json"},
    }

    out_path = os.path.join(BASE, "docs", "report", "numbers.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(ledger, f, indent=2)
    print(f"Wrote authoritative numbers ledger: {out_path}")
    print(f"  Backend tests: {tests['backend_pytest']['passed']} passed across {tests['backend_pytest']['test_files']} files")
    print(f"  Frontend tests: {tests['frontend_vitest']['passed']} passed across {tests['frontend_vitest']['test_files']} files")


if __name__ == "__main__":
    main()
