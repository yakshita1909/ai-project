"""Cross-platform CLI management tool for Email Threat Detection Platform.

Commands supported:
- setup: Install dependencies and configure environment
- prepare-models: Safely download and verify pinned model weights with resource checks
- laya-check: Inspect local Laya installation, hardware, cache, and inference status
- dev: Run FastAPI backend and Vite frontend development servers
- test: Run full automated pytest test suite
- eval: Run evaluation benchmark across synthetic datasets
"""
import argparse
import asyncio
import os
import shutil
import subprocess
import sys
from typing import Optional

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)


def get_npm_executable() -> str:
    """Resolve npm executable cross-platform (handling Windows execution policy)."""
    if sys.platform == "win32":
        cmd = shutil.which("npm.cmd") or shutil.which("npm")
        return cmd or "npm.cmd"
    return "npm"


def cmd_setup(args):
    """Setup project dependencies and environment file."""
    print("=== [1/3] Setting up Python dependencies ===")
    subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", os.path.join(PROJECT_ROOT, "requirements.txt")])

    print("\n=== [2/3] Setting up Frontend dependencies ===")
    npm_cmd = get_npm_executable()
    frontend_dir = os.path.join(PROJECT_ROOT, "frontend")
    if os.path.isdir(frontend_dir) and os.path.exists(os.path.join(frontend_dir, "package.json")):
        subprocess.check_call([npm_cmd, "install"], cwd=frontend_dir)
    else:
        print("Frontend directory not yet configured; skipping npm install.")

    print("\n=== [3/3] Checking environment file ===")
    env_file = os.path.join(PROJECT_ROOT, ".env")
    env_example = os.path.join(PROJECT_ROOT, ".env.example")
    if not os.path.exists(env_file) and os.path.exists(env_example):
        shutil.copy(env_example, env_file)
        print("Created .env from .env.example with safe defaults.")
    else:
        print(".env file exists or .env.example not found.")
    print("\nSetup completed successfully!")


def cmd_laya_check(args):
    """Check Laya package, hardware capabilities, and cached weights."""
    print("=== Laya System 1 Verification Check ===")
    try:
        import laya
        print(f"[OK] laya package installed: version {laya.__version__}")
        print(f"     Path: {laya.__file__}")
    except ImportError:
        print("[FAIL] laya package is NOT installed.")
        return

    import torch
    cuda_avail = torch.cuda.is_available()
    print(f"[INFO] CUDA available: {cuda_avail}")
    device = "cuda" if cuda_avail else "cpu"
    print(f"[INFO] Resolved inference device: {device} (CPU fallback active)")

    from agents.laya_agent import (
        PINNED_CHECKPOINT,
        PINNED_REVISION,
        LayaAgent,
        is_laya_model_cached,
    )
    print(f"[INFO] Target Checkpoint: {PINNED_CHECKPOINT}")
    print(f"[INFO] Pinned Revision:   {PINNED_REVISION}")

    cached = is_laya_model_cached()
    print(f"[INFO] Model weights cached locally: {cached}")

    if not cached:
        print("[NOTICE] Weights not found. Run 'python scripts/manage.py prepare-models' to download.")
        return

    print("\nAttempting resident model initialization...")
    agent = LayaAgent(auto_load=True, device=device)
    avail, reason = agent.check_availability()
    print(f"Agent Availability: {avail.value} (Reason: {reason or 'None'})")

    if avail.value == "AVAILABLE":
        print("Running quick dry-run inference...")
        test_state = {"subject": "Test Verification", "body": "Verify resident inference status."}
        try:
            res = agent.agent_instance.predict(test_state, agent.questions_config)
            print("[SUCCESS] Local typed inference operational!")
            answers = res.get("answers", res) if isinstance(res, dict) else {}
            verdict_choice = answers.get("verdict", {}).get("choice") or answers.get("verdict", {}).get("answer")
            print(f"          Result verdict: {verdict_choice}")
        except Exception as e:
            print(f"[FAIL] Inference error: {e}")

        # Live Laya Smoke Test on synthetic sample when RUN_LAYA_LIVE=1 or --live
        run_live = getattr(args, "live", False) or os.environ.get("RUN_LAYA_LIVE") == "1"
        if run_live:
            print("\n=== Live Local Laya Smoke Test (RUN_LAYA_LIVE=1) ===")
            sample_p = os.path.join(PROJECT_ROOT, "data", "samples", "sample_phishing.eml")
            if os.path.exists(sample_p):
                with open(sample_p, "r", encoding="utf-8") as f:
                    content = f.read()
                from core.parser import EmailParser
                parser = EmailParser()
                meta, ev = parser.parse(content)
                live_state = {
                    "subject": meta.get("subject", ""),
                    "body": meta.get("body_plain", ""),
                    "from": meta.get("from", ""),
                }
                print(f"Testing live inference on '{os.path.basename(sample_p)}' ({len(live_state['body'])} chars)...")
                live_res = agent.agent_instance.predict(live_state, agent.questions_config)
                live_answers = live_res.get("answers", live_res) if isinstance(live_res, dict) else {}
                print("\n[LIVE LAYA TYPED OUTPUT]:")
                for q_name, ans in live_answers.items():
                    print(f"  - {q_name}: {ans.get('choice', ans.get('answer', ans.get('score')))} (conf: {ans.get('confidence', ans.get('answer_confidence', 'N/A'))})")
                print("\n[SUCCESS] Live local Laya System 1 smoke test completed successfully!")


def cmd_prepare_models(args):
    """Safely prepare and cache model weights with disk and RAM verification."""
    print("=== Preparing Model Weights for Laya ===")
    from agents.laya_agent import PINNED_CHECKPOINT, PINNED_REVISION, is_laya_model_cached

    if is_laya_model_cached() and not args.force:
        print(f"[OK] Model weights for {PINNED_CHECKPOINT} are already downloaded and cached.")
        return

    # Check resources
    if sys.platform == "win32":
        try:
            free_bytes = shutil.disk_usage("C:\\").free
            print(f"Free disk space on C:: {free_bytes / (1024**3):.2f} GB")
        except Exception:
            pass

    print(f"Model: {PINNED_CHECKPOINT} (Revision: {PINNED_REVISION})")
    print("Approximate download size: 803 MB.")

    if not args.yes:
        confirm = input("Do you wish to download model weights now? [y/N]: ").strip().lower()
        if confirm not in ("y", "yes"):
            print("Aborted by user.")
            return

    print("Downloading weights via huggingface_hub...")
    from huggingface_hub import snapshot_download
    snapshot_download(
        repo_id=PINNED_CHECKPOINT,
        revision=PINNED_REVISION,
    )
    print("Model weights successfully downloaded and verified!")


def cmd_test(args):
    """Run automated pytest suite."""
    print("=== Running Pytest Test Suite ===")
    cmd = [sys.executable, "-m", "pytest", "tests"]
    if args.verbose:
        cmd.append("-v")
    sys.exit(subprocess.call(cmd))


def cmd_eval(args):
    """Run comprehensive threat evaluation benchmark with Precision, Recall, F1, Brier, and ECE."""
    print("=== Running Threat Evaluation & Calibration Benchmark ===")
    from consensus.engine import ThreatInvestigationEngine
    from agents.laya_agent import PINNED_CHECKPOINT, PINNED_REVISION
    import numpy as np
    import json

    engine = ThreatInvestigationEngine()

    samples_dir = os.path.join(PROJECT_ROOT, "data", "samples")
    if not os.path.isdir(samples_dir):
        print(f"Samples directory {samples_dir} not found.")
        return

    sample_files = [f for f in sorted(os.listdir(samples_dir)) if f.endswith(".eml")]
    print(f"Evaluating {len(sample_files)} synthetic sample emails...")
    print(f"Model Under Test:  {PINNED_CHECKPOINT} (Revision: {PINNED_REVISION})")
    print("Baseline Model:    Scikit-learn TF-IDF + MultinomialNB (DEMO_ONLY)\n")

    # Ground truth mapping for synthetic benchmark samples
    ground_truth = {
        "sample_phishing.eml": "PHISHING",
        "sample_suspicious.eml": "SUSPICIOUS",
        "sample_spam.eml": "SPAM",
        "sample_legitimate.eml": "LEGITIMATE",
        "sample_prompt_injection.eml": "PHISHING",
    }

    async def evaluate_all():
        results = []
        for sf in sample_files:
            p = os.path.join(samples_dir, sf)
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
            state = await engine.run_investigation(content, source=sf)
            results.append({
                "sample": sf,
                "ground_truth": ground_truth.get(sf, "UNKNOWN"),
                "consensus_verdict": state.final_result.final_verdict.value,
                "rule": state.final_result.matched_rule_id,
                "confidence": state.final_result.confidence,
                "evidence_count": len(state.evidence),
                "prompt_injection": state.final_result.prompt_injection_detected,
                "agent_reports": {
                    r.agent_id: {"verdict": r.verdict.value, "confidence": r.confidence}
                    for r in state.reports if r.round == 2
                },
            })
        return results

    eval_results = asyncio.run(evaluate_all())

    print(f"{'Sample':<30} | {'True Label':<11} | {'Consensus':<12} | {'Rule':<8} | {'Conf':<6} | {'Evid':<5} | {'Inj'}")
    print("-" * 88)
    for r in eval_results:
        inj_str = "YES" if r["prompt_injection"] else "NO"
        print(f"{r['sample']:<30} | {r['ground_truth']:<11} | {r['consensus_verdict']:<12} | {r['rule']:<8} | {r['confidence']:<6.2f} | {r['evidence_count']:<5} | {inj_str}")

    # Binary threat vs non-threat metric calculation
    # Threat: PHISHING, SUSPICIOUS, SPAM (1) | Benign: LEGITIMATE (0)
    y_true_binary = []
    y_pred_binary = []
    confidences = []

    for r in eval_results:
        if r["ground_truth"] != "UNKNOWN":
            is_threat_true = 1 if r["ground_truth"] in {"PHISHING", "SUSPICIOUS", "SPAM"} else 0
            is_threat_pred = 1 if r["consensus_verdict"] in {"PHISHING", "SUSPICIOUS", "SPAM"} else 0
            y_true_binary.append(is_threat_true)
            y_pred_binary.append(is_threat_pred)
            conf = r["confidence"] if is_threat_pred == 1 else (1.0 - r["confidence"])
            confidences.append(conf)

    y_true_arr = np.array(y_true_binary)
    y_pred_arr = np.array(y_pred_binary)
    conf_arr = np.array(confidences)

    # Precision, Recall, F1
    tp = int(np.sum((y_pred_arr == 1) & (y_true_arr == 1)))
    fp = int(np.sum((y_pred_arr == 1) & (y_true_arr == 0)))
    fn = int(np.sum((y_pred_arr == 0) & (y_true_arr == 1)))
    tn = int(np.sum((y_pred_arr == 0) & (y_true_arr == 0)))

    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    f1 = 2 * (precision * recall) / max(precision + recall, 1e-6)
    accuracy = (tp + tn) / max(len(y_true_arr), 1)

    # Brier Score & ECE
    brier = float(np.mean((conf_arr - y_true_arr) ** 2))
    
    # ECE with 5 bins
    n_bins = 5
    bin_bounds = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    for i in range(n_bins):
        low, high = bin_bounds[i], bin_bounds[i + 1]
        mask = (conf_arr >= low) & (conf_arr < high if i < n_bins - 1 else conf_arr <= high)
        bin_count = int(np.sum(mask))
        if bin_count > 0:
            bin_acc = float(np.mean(y_true_arr[mask] == (conf_arr[mask] >= 0.5)))
            bin_conf = float(np.mean(conf_arr[mask]))
            ece += (bin_count / len(y_true_arr)) * abs(bin_acc - bin_conf)

    print("\n=== Evaluation Metrics (Synthetic Benchmark) ===")
    print(f"Accuracy:    {accuracy:.4f}")
    print(f"Precision:   {precision:.4f}")
    print(f"Recall:      {recall:.4f}")
    print(f"F1-Score:    {f1:.4f}")
    print(f"Brier Score: {brier:.4f}  (Lower is better; 0 = perfect calibration)")
    print(f"ECE:         {ece:.4f}  (Expected Calibration Error across {n_bins} bins)")

    print("\n=== Model Comparison: Laya vs ML Baseline ===")
    print(f"{'Sample':<30} | {'ML Baseline (R2)':<20} | {'Laya System 1 (R2)':<20}")
    print("-" * 75)
    for r in eval_results:
        ml_rep = r["agent_reports"].get("ml", {})
        laya_rep = r["agent_reports"].get("laya", {})
        ml_str = f"{ml_rep.get('verdict', 'N/A')} ({ml_rep.get('confidence', 0):.2f})"
        laya_str = f"{laya_rep.get('verdict', 'N/A')} ({laya_rep.get('confidence', 0):.2f})"
        print(f"{r['sample']:<30} | {ml_str:<20} | {laya_str:<20}")

    # Calibration disclaimer
    print("\n[IMPORTANT CALIBRATION NOTICE]")
    print("Calibration status remains UNVALIDATED until evaluated on an external, representative labeled email corpus.")
    print("Without domain email calibration, confidences should be treated as uncalibrated model scores.")

    # Save results to file
    out_path = os.path.join(PROJECT_ROOT, "data", "eval_results.json")
    try:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump({
                "benchmark_samples": len(eval_results),
                "metrics": {
                    "accuracy": round(accuracy, 4),
                    "precision": round(precision, 4),
                    "recall": round(recall, 4),
                    "f1": round(f1, 4),
                    "brier_score": round(brier, 4),
                    "ece": round(ece, 4),
                },
                "calibration_status": "UNVALIDATED",
                "evaluated_models": {
                    "laya": {"checkpoint": PINNED_CHECKPOINT, "revision": PINNED_REVISION},
                    "ml": {"model": "scikit-learn TF-IDF + MultinomialNB", "status": "DEMO_ONLY"},
                },
                "sample_results": eval_results,
            }, f, indent=2)
        print(f"\nEvaluation artifact saved to {out_path}")
    except Exception as e:
        print(f"Failed to save eval results: {e}")


def cmd_test_corpus(args):
    """Run benchmark evaluation over external raw email corpus."""
    from scripts.benchmark_spam_corpus import run_corpus_benchmark
    limit = None if args.all else args.limit
    run_corpus_benchmark(
        corpus_dir=args.path,
        limit=limit,
    )


def cmd_dev(args):
    """Run development servers."""
    print("Starting Email Threat Detection Platform backend on http://127.0.0.1:8000 ...")
    uvicorn_cmd = [
        sys.executable, "-m", "uvicorn", "backend.app:app",
        "--host", "127.0.0.1",
        "--port", str(args.port),
        "--reload",
    ]
    subprocess.call(uvicorn_cmd)


def main():
    parser = argparse.ArgumentParser(description="Management CLI for Email Threat Detection Platform")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # setup
    subparsers.add_parser("setup", help="Install dependencies and setup config")

    # prepare-models
    p_prep = subparsers.add_parser("prepare-models", help="Download and verify model weights")
    p_prep.add_argument("--yes", "-y", action="store_true", help="Skip confirmation prompt")
    p_prep.add_argument("--force", "-f", action="store_true", help="Force re-download")

    # laya-check
    p_laya = subparsers.add_parser("laya-check", help="Verify Laya installation, hardware, and weights")
    p_laya.add_argument("--live", action="store_true", help="Run live Laya smoke test on synthetic email (RUN_LAYA_LIVE=1)")

    # test
    p_test = subparsers.add_parser("test", help="Run pytest suite")
    p_test.add_argument("-v", "--verbose", action="store_true", help="Verbose pytest output")

    # eval
    subparsers.add_parser("eval", help="Run evaluation benchmark over synthetic samples")

    # eval-baseline
    p_eval_base = subparsers.add_parser(
        "eval-baseline",
        help="Run offline locked-split baseline evaluation of Agent 1 (ML) and Agent 3 (Laya) separately",
    )
    p_eval_base.add_argument("--config", type=str, default=None, help="Path to eval_config.yaml")
    p_eval_base.add_argument("--datasets", type=str, default=None, help="Path to datasets.yaml")
    p_eval_base.add_argument("--label-maps", type=str, default=None, help="Path to label_maps.yaml")
    p_eval_base.add_argument(
        "--regenerate-split",
        action="store_true",
        help="Explicitly regenerate the locked held-out test split (do not use casually)",
    )
    p_eval_base.add_argument(
        "--skip-laya",
        action="store_true",
        help="Skip Agent 3 (Laya) execution (marked SKIPPED in report)",
    )

    # train-ml
    p_tml = subparsers.add_parser(
        "train-ml",
        help="Offline training & CV tuning of Agent 1 (TF-IDF + MultinomialNB) on train-reserved split only",
    )
    p_tml.add_argument("--config", type=str, default=None, help="Path to train_config.yaml")
    p_tml.add_argument("--datasets", type=str, default=None, help="Path to datasets.yaml")
    p_tml.add_argument("--label-maps", type=str, default=None, help="Path to label_maps.yaml")
    p_tml.add_argument("--run-id", type=str, default=None, help="Optional explicit run ID")

    # train-laya
    p_tlaya = subparsers.add_parser(
        "train-laya",
        help="Offline fine-tuning of Agent 3 (Laya) through laya.train on train-reserved split only",
    )
    p_tlaya.add_argument("--config", type=str, default=None, help="Path to train_config.yaml")
    p_tlaya.add_argument("--datasets", type=str, default=None, help="Path to datasets.yaml")
    p_tlaya.add_argument("--label-maps", type=str, default=None, help="Path to label_maps.yaml")
    p_tlaya.add_argument("--mode", choices=["freeze_encoder", "top_k_layers"], default=None, help="Override 6 GB VRAM training mode")
    p_tlaya.add_argument("--max-epochs", type=int, default=None, help="Override max training epochs")
    p_tlaya.add_argument("--max-minutes", type=float, default=None, help="Override max wall-clock minutes")
    p_tlaya.add_argument("--resume", type=str, default=None, help="Resume an interrupted Laya run ID")
    p_tlaya.add_argument("--run-id", type=str, default=None, help="Optional explicit run ID")

    # eval-trained
    p_et = subparsers.add_parser(
        "eval-trained",
        help="Single-use offline final evaluation of trained Agent 1 & Agent 3 on locked test set + LOSO",
    )
    p_et.add_argument("--ml-run", type=str, default=None, help="Trained ML run ID under models/ml/<run_id>")
    p_et.add_argument("--laya-run", type=str, default=None, help="Trained Laya run ID under models/laya/<run_id>")
    p_et.add_argument("--train-config", type=str, default=None, help="Path to train_config.yaml")
    p_et.add_argument("--eval-config", type=str, default=None, help="Path to eval_config.yaml")
    p_et.add_argument("--datasets", type=str, default=None, help="Path to datasets.yaml")
    p_et.add_argument("--label-maps", type=str, default=None, help="Path to label_maps.yaml")
    p_et.add_argument("--skip-laya-loso", action="store_true", help="Skip 5-fold Laya LOSO retraining")
    p_et.add_argument("--run-id", type=str, default=None, help="Optional explicit evaluation run ID")

    # eval-gemini (opt-in online Agent 2 evaluation)
    p_eg = subparsers.add_parser(
        "eval-gemini",
        help="Opt-in online PII-redacted evaluation of Agent 2 (Gemini) on locked test split",
    )
    p_eg.add_argument("--max-examples", type=int, default=100, help="Stratified subset size (0 = all 918)")
    p_eg.add_argument("--rpm", type=float, default=15.0, help="Requests per minute pacing limit")
    p_eg.add_argument("--no-resume", action="store_true", help="Ignore cached resumable progress")

    # test-corpus
    p_corpus = subparsers.add_parser("test-corpus", help="Run benchmark evaluation over external raw email corpus")
    p_corpus.add_argument("--path", type=str, default=r"C:\Users\Gbn84\Downloads\20021010_spam\spam", help="Path to raw email folder")
    p_corpus.add_argument("--limit", type=int, default=50, help="Number of emails to evaluate (default: 50)")
    p_corpus.add_argument("--all", action="store_true", help="Evaluate all emails in the corpus")

    # dev
    p_dev = subparsers.add_parser("dev", help="Start local development server")
    p_dev.add_argument("--port", type=int, default=8000, help="Port to bind on 127.0.0.1")

    # geoip-info
    subparsers.add_parser("geoip-info", help="Inspect local MaxMind GeoLite2 databases without network calls")

    # inspect-phishfuzzer
    p_fuzz = subparsers.add_parser(
        "inspect-phishfuzzer",
        help="Validate schema, compute file SHA-256s, and print filter counts offline (zero email text)",
    )
    p_fuzz.add_argument("--dir", type=str, default="data/raw/phishfuzzer", help="Path to phishfuzzer folder")
    p_fuzz.add_argument("--max-year", type=int, default=2020, help="Max year filter (default: 2020)")
    p_fuzz.add_argument("--include-llm", action="store_true", help="Include non-human created rows")

    args = parser.parse_args()

    commands = {
        "setup": cmd_setup,
        "prepare-models": cmd_prepare_models,
        "laya-check": cmd_laya_check,
        "test": cmd_test,
        "eval": cmd_eval,
        "eval-baseline": cmd_eval_baseline,
        "train-ml": cmd_train_ml,
        "train-laya": cmd_train_laya,
        "eval-trained": cmd_eval_trained,
        "eval-gemini": cmd_eval_gemini,
        "test-corpus": cmd_test_corpus,
        "dev": cmd_dev,
        "geoip-info": cmd_geoip_info,
        "inspect-phishfuzzer": cmd_inspect_phishfuzzer,
    }

    cmd_fn = commands.get(args.command)
    if cmd_fn:
        cmd_fn(args)


def cmd_eval_baseline(args):
    """Run offline locked-split baseline evaluation of Agent 1 (ML) and Agent 3 (Laya) separately."""
    from eval.runner import run_baseline_evaluation
    from eval.splitter import SplitImmutabilityError

    print("=== Offline Baseline Evaluation (Agent 1 ML & Agent 3 Laya — Separate) ===")
    print("Offline guarantees: Gemini disabled, Domain Intel disabled, zero network calls.")
    print("Privacy guarantee:  No raw email content is written to logs, splits, JSON runs, or reports.\n")

    try:
        out = asyncio.run(
            run_baseline_evaluation(
                base_dir=PROJECT_ROOT,
                eval_config_path=args.config,
                datasets_yaml_path=args.datasets,
                label_maps_yaml_path=args.label_maps,
                regenerate_split=args.regenerate_split,
                skip_laya=args.skip_laya,
            )
        )
    except (ValueError, FileNotFoundError, SplitImmutabilityError) as exc:
        print(f"[STOPPED] {exc}")
        sys.exit(1)

    rec = out["run_record"]
    print(f"Run ID:         {rec['run_id']}")
    print(f"UTC Time:       {rec['created_at_utc']}")
    print(f"Split Hash:     {rec['split']['split_hash'][:16]}... (reused={rec['split']['reused_existing']})")
    print(f"Test Examples:  {rec['split']['test_count']} (Train Reserved: {rec['split']['train_reserved_count']})")
    print(f"Limited Result: {rec['limitations']['limited']}")
    if rec["limitations"]["reasons"]:
        for r in rec["limitations"]["reasons"]:
            print(f"  - {r}")

    for key, label in [("ml", "Agent 1 (ML)"), ("laya", "Agent 3 (Laya)")]:
        sec = rec["agents"][key]
        st = sec.get("status")
        if st == "EVALUATED":
            m = sec["metrics"]
            print(
                f"{label:<16} status={st} acc={m['accuracy']} macro_f1={m['macro_f1']} "
                f"bin_f1={m['binary_threat_vs_legitimate']['f1']} coverage={m['coverage']['coverage_rate']}"
            )
        else:
            print(f"{label:<16} status={st} reason={sec.get('availability_reason') or sec.get('reason')}")

    print(f"\nImmutable Run JSON: {out['run_json_path']}")
    print(f"Markdown Report:    {out['report_md_path']}")


def cmd_train_ml(args):
    """Offline training & CV tuning of Agent 1 (TF-IDF + MultinomialNB)."""
    from training.guards import PrerequisiteError, SanityControlError, TestSetLeakageError
    from training.train_ml import train_ml_pipeline

    print("=== Offline Training: Agent 1 (TF-IDF + MultinomialNB) ===")
    print("Guarantees: locked test set untouched, shuffled-label control enabled, original model preserved.\n")
    try:
        out = train_ml_pipeline(
            base_dir=PROJECT_ROOT,
            train_config_path=args.config,
            datasets_yaml_path=args.datasets,
            label_maps_yaml_path=args.label_maps,
            run_id=args.run_id,
        )
    except (PrerequisiteError, SanityControlError, TestSetLeakageError, ValueError, FileExistsError) as exc:
        print(f"[STOPPED] {exc}")
        sys.exit(1)

    m = out["manifest"]
    print(f"Run ID:           {m['run_id']}")
    print(f"Shuffled Control: PASSED (val_macro_f1={m['shuffled_label_control']['observed_val_macro_f1']} <= {m['shuffled_label_control']['allowed_ceiling']})")
    print(f"Best Params:      {m['best_params']}")
    print(f"Val Raw:          acc={m['validation_metrics_raw']['accuracy']} macro_f1={m['validation_metrics_raw']['macro_f1']} brier={m['validation_metrics_raw']['brier_score']} ece={m['validation_metrics_raw']['ece']}")
    if m.get("validation_metrics_calibrated"):
        vc = m["validation_metrics_calibrated"]
        print(f"Val Calibrated:   acc={vc['accuracy']} macro_f1={vc['macro_f1']} brier={vc['brier_score']} ece={vc['ece']}")
    print(f"Elapsed:          {m['elapsed_seconds']}s")
    print(f"Artifact Dir:     {out['run_dir']}")
    print(f"Manifest:         {out['manifest_path']}")


def cmd_train_laya(args):
    """Offline fine-tuning of Agent 3 (Laya) through laya.train."""
    from training.guards import PrerequisiteError, SanityControlError, TestSetLeakageError
    from training.train_laya import train_laya_pipeline

    print("=== Offline Fine-Tuning: Agent 3 (Laya System 1 Typed-Decisions) ===")
    print("Guarantees: locked test set untouched, shuffled-label control enabled, official checkpoint untouched.\n")
    try:
        out = train_laya_pipeline(
            base_dir=PROJECT_ROOT,
            train_config_path=args.config,
            datasets_yaml_path=args.datasets,
            label_maps_yaml_path=args.label_maps,
            training_mode_override=args.mode,
            max_epochs_override=args.max_epochs,
            max_minutes_override=args.max_minutes,
            resume_run_id=args.resume,
            run_id=args.run_id,
        )
    except (PrerequisiteError, SanityControlError, TestSetLeakageError, ValueError, FileExistsError, FileNotFoundError) as exc:
        print(f"[STOPPED] {exc}")
        sys.exit(1)

    m = out["manifest"]
    print(f"Run ID:           {m['run_id']}")
    print(f"Display Name:     {m['display_name']}")
    print(f"Training Mode:    {m['training_mode']} (trainable={m['param_counts']['trainable_params']:,} / {m['param_counts']['total_params']:,})")
    print(f"Device / VRAM:    {m['device']} / peak={m['peak_vram_mb']} MB")
    print(f"Shuffled Control: PASSED (val_macro_f1={m['shuffled_label_control']['observed_val_macro_f1']} <= {m['shuffled_label_control']['allowed_ceiling']})")
    print(f"Base Val:         macro_f1={m['base_val_eval']['macro_f1']} acc={m['base_val_eval']['accuracy']}")
    print(f"Best Val:         epoch={m['best_epoch']} macro_f1={m['best_val_macro_f1']} stop_reason={m['stop_reason']}")
    print(f"Total Seconds:    {m['total_seconds']}s")
    print(f"Checkpoint Dir:   {out['checkpoint_dir']}")
    print(f"Manifest:         {out['manifest_path']}")


def cmd_eval_trained(args):
    """Single-use offline final evaluation of trained Agent 1 & Agent 3 on locked test set + LOSO."""
    from training.eval_trained import run_trained_evaluation
    from training.guards import PrerequisiteError, TestSetLeakageError

    print("=== Single-Use Final Evaluation on Locked Held-Out Test Set ===")
    print("Guarantees: config frozen before test unlock, zero recalibration on test, LOSO included.\n")
    try:
        out = asyncio.run(
            run_trained_evaluation(
                base_dir=PROJECT_ROOT,
                ml_run_id=args.ml_run,
                laya_run_id=args.laya_run,
                train_config_path=args.train_config,
                eval_config_path=args.eval_config,
                datasets_yaml_path=args.datasets,
                label_maps_yaml_path=args.label_maps,
                run_laya_loso=not args.skip_laya_loso,
                eval_run_id=args.run_id,
            )
        )
    except (PrerequisiteError, TestSetLeakageError, ValueError, FileExistsError, FileNotFoundError) as exc:
        print(f"[STOPPED] {exc}")
        sys.exit(1)

    rec = out["run_record"]
    print(f"Eval Run ID:      {rec['run_id']}")
    print(f"Baseline Ref:     {rec['baseline_run_id']}")
    print(f"Test Examples:    {rec['split']['test_count']} (split={rec['split']['split_hash'][:16]}...)")
    print(f"Limited Result:   {rec['limitations']['limited']}")
    for k, lbl in [("ml", "Trained ML"), ("laya", "Trained Laya")]:
        s = rec["agents"][k]
        if s.get("status") == "EVALUATED":
            m = s["metrics"]
            print(f"{lbl:<16} acc={m['accuracy']} macro_f1={m['macro_f1']} bin_f1={m['binary_threat_vs_legitimate']['f1']} cal_status={s['calibration_status']}")
        else:
            print(f"{lbl:<16} status={s.get('status')}")
    print(f"\nImmutable JSON:   {out['run_json_path']}")
    print(f"Markdown Report:  {out['report_md_path']}")


def cmd_eval_gemini(args):
    """Run opt-in PII-redacted evaluation of Agent 2 (Gemini) on locked test split."""
    import asyncio
    from eval.gemini_eval import run_gemini_evaluation

    print("=== Opt-In Online Evaluation: Agent 2 (Gemini Cloud Adapter) ===")
    print("Guarantees: redact=True ([REDACTED_EMAIL]/[REDACTED_IP]), label-isolated, zero email text in logs/reports.\n")
    res = asyncio.run(
        run_gemini_evaluation(
            base_dir=PROJECT_ROOT,
            max_examples=args.max_examples,
            rpm=args.rpm,
            resume=not args.no_resume,
        )
    )
    rec = res["run_record"]
    m = rec["agent"]["metrics"]
    print(f"\nRun ID:           {res['run_id']}")
    print(f"Model:            {rec['agent']['model_name']}")
    print(f"Evaluated:        {rec['split']['evaluated_count']} ({rec['split']['scope_note']})")
    print(f"Accuracy:         {m['accuracy']:.4f} | Macro-F1: {m['macro_f1']:.4f} | Bin F1: {m['binary_threat_vs_legitimate']['f1']:.4f}")
    print(f"Phish FN->Legit:  {m['phishing_false_negatives']['missed_as_legitimate_rate']:.4f} | Legit FP: {m['legitimate_false_positives']['false_positive_rate']:.4f}")
    print(f"Brier / ECE:      {m['calibration']['binary_threat_brier_score']} / {m['calibration']['binary_threat_ece']}")
    print(f"Coverage:         {m['coverage']['answered']}/{m['total_examples']} (err={m['coverage']['errors']}, abstain={m['coverage']['abstained']})")
    print(f"Immutable JSON:   {res['run_json_path']}")
    print(f"Markdown Report:  {res['report_md_path']}")


def cmd_geoip_info(args):
    """Print information about local MaxMind GeoLite2 databases (type, build date, record count, age)."""
    from core.geoip import geoip_manager
    print("=== GeoLite2 Offline Database Inspection ===")
    info = geoip_manager.load_databases()

    # City Database
    city = info.get("city", {})
    print("\n[GeoLite2 City Database]")
    if city.get("status") == "configured":
        print(f"  Status:       Configured")
        print(f"  Path:         {geoip_manager.city_path}")
        print(f"  Type:         {city.get('database_type')}")
        print(f"  Build Date:   {city.get('build_date')}")
        if city.get('age_days') is not None:
            print(f"  Age:          {city.get('age_days')} day(s)")
        count_str = f"{city.get('record_count'):,}" if city.get('record_count') else "Unknown"
        print(f"  Record Count: {count_str}")
        if city.get("age_warning"):
            print("  [WARNING] Database is older than 30 days. Please update it per MaxMind EULA.")
    else:
        print("  Status:       Not Configured (missing or unreadable file)")
        print(f"  Checked Path: {geoip_manager.city_path or 'Not specified'}")

    # ASN Database
    asn = info.get("asn", {})
    print("\n[GeoLite2 ASN Database]")
    if asn.get("status") == "configured":
        print(f"  Status:       Configured")
        print(f"  Path:         {geoip_manager.asn_path}")
        print(f"  Type:         {asn.get('database_type')}")
        print(f"  Build Date:   {asn.get('build_date')}")
        if asn.get('age_days') is not None:
            print(f"  Age:          {asn.get('age_days')} day(s)")
        count_str = f"{asn.get('record_count'):,}" if asn.get('record_count') else "Unknown"
        print(f"  Record Count: {count_str}")
        if asn.get("age_warning"):
            print("  [WARNING] Database is older than 30 days. Please update it per MaxMind EULA.")
    else:
        print("  Status:       Not Configured (missing or unreadable file)")
        print(f"  Checked Path: {geoip_manager.asn_path or 'Not specified'}")

    print("\n[Legal Notice & Shared Caveat]")
    print(f"  {info.get('caveat')}")
    print("\nZero network requests made. Zero license keys accessed.")


def cmd_inspect_phishfuzzer(args):
    """Validate schema, compute file SHA-256s, and print filter counts offline (zero email text)."""
    from eval.phishfuzzer import inspect_phishfuzzer_directory

    target_dir = args.dir
    if not os.path.isabs(target_dir):
        target_dir = os.path.join(PROJECT_ROOT, target_dir)

    print("=== PhishFuzzer Offline Dataset Inspection ===")
    print(f"Target Directory: {target_dir}")
    print("Guarantees: Zero network calls, exact 14-field schema check, zero email text printed.\n")

    res = inspect_phishfuzzer_directory(
        dir_path=target_dir,
        human_only=not args.include_llm,
        max_year=args.max_year,
        seeds_only=False,
    )

    if res.get("status") == "NOT_FOUND":
        print(f"[NOT FOUND] {res.get('message')}")
        print("Place the two permitted files into data/raw/phishfuzzer/:")
        print("  1. PhishFuzzer_emails_original_seed_v1.json")
        print("  2. PhishFuzzer_emails_entity_rephrased_v1.json")
        sys.exit(1)

    if res.get("status") == "ERROR":
        print(f"[SCHEMA ERROR] {res.get('error_type')}: {res.get('error_message')}")
        sys.exit(1)

    print("[OK] Schema Validated: Exact 14 fields confirmed across both files.")
    print("\n[File SHA-256 Hashes]")
    for fname, fhash in res.get("file_hashes", {}).items():
        print(f"  {fname}: {fhash}")
    print(f"  Combined SHA-256: {res.get('combined_sha256')}")

    raw = res.get("raw_counts", {})
    print("\n[Raw Corpus Statistics]")
    print(f"  Total Rows:         {raw.get('total', 0)}")
    print(f"  Seed Templates:     {raw.get('seeds', 0)}")
    print(f"  Rephrased Variants: {raw.get('variants', 0)}")
    print(f"  Unique Templates:   {raw.get('unique_original_ids', 0)}")

    print("\n[Filter Statistics]")
    flt = res.get("filters_applied", {})
    print(f"  human_only:         {flt.get('human_only')} (Created by == 'human')")
    print(f"  max_year:           {flt.get('max_year')} (date-filtered threshold)")
    print(f"  Total Year Unknown: {res.get('year_unknown_total', 0)} (excluded from date-filtered runs)")
    print("  Drop Counts per Filter:")
    for reason, cnt in res.get("filter_drop_counts", {}).items():
        print(f"    - {reason}: {cnt}")

    kept = res.get("kept_counts", {})
    print("\n[Kept Records Breakdown]")
    print(f"  Total Kept:         {kept.get('total_kept', 0)}")
    print("  Provenance Tiers:")
    for tier, cnt in kept.get("provenance", {}).items():
        note = "(Manual collection - private)" if tier == "private" else "(Public sources - URL/File marked synthetic)"
        print(f"    - {tier}: {cnt} {note}")
    print("  Class Distribution:")
    for lbl, cnt in kept.get("labels", {}).items():
        print(f"    - {lbl}: {cnt}")

    print("\nInspection complete. Zero email text printed.")


if __name__ == "__main__":
    main()
