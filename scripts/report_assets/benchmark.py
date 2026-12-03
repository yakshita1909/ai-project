"""Offline Deployment Latency & Model Footprint Benchmark for Project Synopsis.

Measures repeated offline runs (Gemini disabled, Domain Intel disabled) on synthetic
short and long emails using the real local MLAgent and real local LayaAgent.
Writes measurements to docs/report/assets/benchmark_results.json.
"""
import argparse
import asyncio
import json
import os
import platform
import statistics
import sys
import time
from typing import Any, Dict, List

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import numpy as np
import torch

# Enforce strictly offline execution before importing agents
os.environ["ENABLE_GEMINI"] = "false"
os.environ["ENABLE_DOMAIN_INTEL"] = "false"

from agents.laya_agent import LayaAgent, PINNED_CHECKPOINT, PINNED_REVISION
from agents.ml_agent import MLAgent, MODEL_PATH as ORIG_ML_PATH
from consensus.engine import ThreatInvestigationEngine
from core.models import AvailabilityStatus
from core.parser import EmailParser
from training.train_laya import resolve_local_pinned_laya_dir


SYNTHETIC_SHORT_EMAIL = (
    "From: Security Notice <security-alert@paypa1-verify.example.com>\r\n"
    "Reply-To: harvest@collector.example.net\r\n"
    "To: employee@company.example.com\r\n"
    "Subject: URGENT: Confirm Your Corporate Account Credentials Within 2 Hours\r\n"
    "Date: Tue, 17 Nov 2026 09:15:00 +0000\r\n"
    "Received: from mail.relay.example.net (203.0.113.45) by mx.company.example.com\r\n"
    "Authentication-Results: mx.company.example.com; spf=fail; dkim=fail; dmarc=fail\r\n"
    "Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n"
    "Dear Employee,\r\n\r\n"
    "Your corporate email password expires in 2 hours. Failure to verify your credentials "
    "will result in immediate account suspension.\r\n\r\n"
    "Verify now at: http://paypa1-verify.example.com/auth/login?id=99812\r\n\r\n"
    "IT Helpdesk\r\n"
)


def build_synthetic_long_email() -> str:
    """Build a synthetic >650-token email using example.com domains to exercise Laya chunking."""
    paragraphs = [
        (
            f"Section {i}: Routine quarterly infrastructure and compliance summary for "
            f"Project Atlas at Example Corp (atlas-team@company.example.com). All scheduled "
            f"maintenance windows for cluster node-{i:02d}.internal.example.com completed without "
            f"service disruption. Telemetry archives were rotated according to the standard "
            f"retention policy, and synthetic smoke checks passed across staging endpoints."
        )
        for i in range(1, 16)
    ]
    body = "\r\n\r\n".join(paragraphs)
    return (
        "From: Operations Digest <ops-digest@company.example.com>\r\n"
        "To: engineering@company.example.com\r\n"
        "Subject: Quarterly Infrastructure and Compliance Digest (Synthetic Long Sample)\r\n"
        "Date: Tue, 17 Nov 2026 10:00:00 +0000\r\n"
        "Received: from relay.company.example.com (198.51.100.12) by mx.company.example.com\r\n"
        "Authentication-Results: mx.company.example.com; spf=pass; dkim=pass; dmarc=pass\r\n"
        "Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n"
        + body
        + "\r\n"
    )


def summarize_ms(values: List[float]) -> Dict[str, float]:
    arr = np.array(values, dtype=float)
    return {
        "runs": len(values),
        "mean_ms": round(float(np.mean(arr)), 2),
        "median_ms": round(float(np.median(arr)), 2),
        "p95_ms": round(float(np.percentile(arr, 95)), 2),
        "min_ms": round(float(np.min(arr)), 2),
        "max_ms": round(float(np.max(arr)), 2),
    }


def file_size_mb(path: str) -> float:
    if path and os.path.isfile(path):
        return round(os.path.getsize(path) / (1024 * 1024), 3)
    return 0.0


async def run_benchmark(n_runs: int, output_path: str) -> Dict[str, Any]:
    parser = EmailParser(enable_test_subnets=False)
    ml_agent = MLAgent()
    laya_agent = LayaAgent(auto_load=True)

    laya_avail, laya_reason = laya_agent.check_availability()
    laya_available = laya_avail == AvailabilityStatus.AVAILABLE

    engine = ThreatInvestigationEngine(parser=parser, agents=[ml_agent, laya_agent])

    short_meta, short_ev = parser.parse(SYNTHETIC_SHORT_EMAIL)
    long_raw = build_synthetic_long_email()
    long_meta, long_ev = parser.parse(long_raw)

    # Warm-up (1 unmeasured pass so CUDA kernels / caches are initialized fairly)
    await ml_agent.analyze_round1(short_meta, short_ev)
    if laya_available:
        await laya_agent.analyze_round1(short_meta, short_ev)

    # 1. Measure Agent 1 (ML) Round 1 on short email
    ml_short_ms: List[float] = []
    for _ in range(n_runs):
        t0 = time.perf_counter()
        await ml_agent.analyze_round1(short_meta, short_ev)
        ml_short_ms.append((time.perf_counter() - t0) * 1000.0)

    # 2. Measure Agent 3 (Laya) Round 1 on short and long emails
    laya_short_ms: List[float] = []
    laya_long_ms: List[float] = []
    long_chunk_info: Dict[str, Any] = {}
    if laya_available:
        for _ in range(n_runs):
            t0 = time.perf_counter()
            await laya_agent.analyze_round1(short_meta, short_ev)
            laya_short_ms.append((time.perf_counter() - t0) * 1000.0)

        for _ in range(n_runs):
            t0 = time.perf_counter()
            rep_long = await laya_agent.analyze_round1(long_meta, long_ev)
            laya_long_ms.append((time.perf_counter() - t0) * 1000.0)
            long_chunk_info = {
                "chunked": rep_long.model_identifiers.get("chunked"),
                "num_chunks": rep_long.model_identifiers.get("num_chunks"),
                "excluded_tokens": rep_long.model_identifiers.get("excluded_tokens"),
                "chunk_record": rep_long.model_identifiers.get("chunk_record"),
            }

    # 3. Measure deterministic parser latency
    parser_short_ms: List[float] = []
    for _ in range(n_runs):
        t0 = time.perf_counter()
        parser.parse(SYNTHETIC_SHORT_EMAIL)
        parser_short_ms.append((time.perf_counter() - t0) * 1000.0)

    # 4. Measure full end-to-end 2-round pipeline (Gemini disabled)
    e2e_short_ms: List[float] = []
    e2e_long_ms: List[float] = []
    for _ in range(n_runs):
        t0 = time.perf_counter()
        await engine.run_investigation(SYNTHETIC_SHORT_EMAIL, source="benchmark_short")
        e2e_short_ms.append((time.perf_counter() - t0) * 1000.0)

    for _ in range(n_runs):
        t0 = time.perf_counter()
        await engine.run_investigation(long_raw, source="benchmark_long")
        e2e_long_ms.append((time.perf_counter() - t0) * 1000.0)

    # 5. Model footprints & parameter counts read directly from loaded models
    ml_vocab_size = len(getattr(ml_agent.vectorizer, "vocabulary_", {}) or {})
    ml_nb_params = int(ml_agent.classifier.feature_log_prob_.size + ml_agent.classifier.class_log_prior_.size)
    ml_cal_params = 0
    if ml_agent.calibrator is not None and hasattr(ml_agent.calibrator, "coef_"):
        ml_cal_params = int(ml_agent.calibrator.coef_.size + ml_agent.calibrator.intercept_.size)

    laya_total_params = None
    laya_encoder_params = None
    laya_head_params = None
    if laya_available and laya_agent.agent_instance is not None:
        m = getattr(laya_agent.agent_instance, "model", None)
        if m is not None:
            laya_total_params = int(sum(p.numel() for p in m.parameters()))
            laya_encoder_params = int(sum(p.numel() for n, p in m.named_parameters() if n.startswith("encoder.")))
            laya_head_params = int(laya_total_params - laya_encoder_params)

    pinned_laya_dir = None
    try:
        pinned_laya_dir = resolve_local_pinned_laya_dir()
    except Exception:
        pinned_laya_dir = None

    active_laya_weights = (
        os.path.join(laya_agent.custom_model_path, "model.safetensors")
        if laya_agent.custom_model_path
        else (os.path.join(pinned_laya_dir, "model.safetensors") if pinned_laya_dir else "")
    )
    pinned_laya_weights = os.path.join(pinned_laya_dir, "model.safetensors") if pinned_laya_dir else ""

    results: Dict[str, Any] = {
        "benchmark_config": {
            "runs": n_runs,
            "offline": True,
            "gemini_enabled": False,
            "domain_intel_enabled": False,
            "short_email_chars": len(SYNTHETIC_SHORT_EMAIL),
            "long_email_chars": len(long_raw),
        },
        "environment": {
            "python_version": platform.python_version(),
            "os": platform.platform(),
            "torch_version": torch.__version__,
            "cuda_available": bool(torch.cuda.is_available()),
            "gpu_name": torch.cuda.get_device_name(0) if torch.cuda.is_available() else None,
            "laya_device": laya_agent.device,
            "laya_available": laya_available,
            "laya_reason": laya_reason,
        },
        "latencies": {
            "deterministic_parser_short": summarize_ms(parser_short_ms),
            "agent1_ml_round1_short": summarize_ms(ml_short_ms),
            "agent3_laya_round1_short": summarize_ms(laya_short_ms) if laya_available else None,
            "agent3_laya_round1_long_chunked": summarize_ms(laya_long_ms) if laya_available else None,
            "end_to_end_2round_short": summarize_ms(e2e_short_ms),
            "end_to_end_2round_long_chunked": summarize_ms(e2e_long_ms),
        },
        "long_email_chunking": long_chunk_info,
        "model_footprints": {
            "agent1_ml_active": {
                "run_id": ml_agent.trained_run_id or "original_demo",
                "is_custom_trained": ml_agent.is_custom_trained,
                "use_calibrated": ml_agent.use_calibrated,
                "calibration_status": ml_agent.calibration_status.value,
                "file_size_mb": file_size_mb(ml_agent.model_path),
                "orig_demo_file_size_mb": file_size_mb(ORIG_ML_PATH),
                "vocabulary_size": ml_vocab_size,
                "nb_parameters": ml_nb_params,
                "calibrator_parameters": ml_cal_params,
                "total_parameters": ml_nb_params + ml_cal_params,
            },
            "agent3_laya_active": {
                "run_id": laya_agent.trained_run_id or f"official@{PINNED_REVISION[:8]}",
                "is_fine_tuned": laya_agent.is_fine_tuned,
                "use_calibrated": laya_agent.use_calibrated,
                "calibration_status": laya_agent.calibration_status.value,
                "active_weights_size_mb": file_size_mb(active_laya_weights),
                "pinned_weights_size_mb": file_size_mb(pinned_laya_weights),
                "total_parameters": laya_total_params,
                "encoder_parameters": laya_encoder_params,
                "head_parameters": laya_head_params,
            },
        },
    }

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    return results


def main() -> None:
    ap = argparse.ArgumentParser(description="Offline latency & footprint benchmark for Project Synopsis")
    ap.add_argument("--runs", type=int, default=10, help="Number of repeated timed runs (default: 10)")
    ap.add_argument(
        "--output",
        default=os.path.join("docs", "report", "assets", "benchmark_results.json"),
        help="Output JSON path",
    )
    args = ap.parse_args()
    res = asyncio.run(run_benchmark(args.runs, args.output))
    print(f"Benchmark saved to {args.output}")
    for k, v in res["latencies"].items():
        if v:
            print(f"  {k:34s}: median={v['median_ms']:7.2f} ms | mean={v['mean_ms']:7.2f} ms | p95={v['p95_ms']:7.2f} ms (N={v['runs']})")
    print("  Long email chunking:", res["long_email_chunking"])
    print("  ML footprint:", res["model_footprints"]["agent1_ml_active"])
    print("  Laya footprint:", res["model_footprints"]["agent3_laya_active"])


if __name__ == "__main__":
    main()
