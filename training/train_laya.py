"""Offline Fine-Tuning Pipeline for Agent 3 (Laya System 1 Typed-Decisions).

Strictly uses the official installed `laya.train` and `laya.calibrate` primitives:
- Never invents an unsupported architecture or touches network/downloads.
- Uses the exact locked question-set config version from the baseline run.
- Uses the app's own EmailParser + LayaAgent text cleaning, token counting, and chunking.
- Runs mandatory shuffled-label sanity control before real training.
- Enforces strict train/validation/test isolation via LockedTestGuard.
- Supports 6 GB VRAM via native `freeze_encoder=True` (Option A, ~2.7 GB VRAM)
  or `top_k_layers` partial unfreezing (Option B, ~4.1 GB VRAM).
- Saves per-epoch checkpoints + resume_state.json (resumable), early-stops on validation
  macro-F1 with fixed seed, bounds total runtime, and never overwrites the official checkpoint.
- Zero email text in logs, splits, or manifests (IDs and hashes only).
"""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import gc
import json
import logging
import math
import os
import platform
import random
import shutil
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import uuid

import numpy as np
from sklearn.metrics import accuracy_score, f1_score
import torch

from agents.laya_agent import (
    CHUNK_OVERLAP_TOKENS,
    CHUNK_TARGET_TOKENS,
    LayaAgent,
    PINNED_CHECKPOINT,
    PINNED_REVISION,
    VERIFIED_CHECKPOINT_LIMIT,
    is_laya_model_cached,
)
from core.parser import EmailParser
from eval.loader import EvalRecord, build_agent_input, load_datasets, load_yaml_file, sha256_file
from eval.runner import _get_laya_package_version, _read_question_config_meta
from training.guards import (
    LockedTestGuard,
    PrerequisiteError,
    compute_config_hash,
    verify_prerequisites,
    verify_shuffled_label_control,
)
from training.splits import create_or_load_train_val_split

logger = logging.getLogger("email_threat_platform.training.laya")

CANONICAL_TO_LAYA_CHOICE = {
    "PHISHING": "phishing",
    "SPAM": "spam",
    "SUSPICIOUS": "suspicious",
    "LEGITIMATE": "legitimate",
}
LAYA_CHOICE_ORDER = ["phishing", "spam", "suspicious", "legitimate"]


def resolve_local_pinned_laya_dir() -> str:
    """Locate the locally cached pinned convaiinnovations/laya-typed-decisions snapshot (offline)."""
    cache_dir = os.environ.get("LAYA_CACHE_DIR") or os.path.expanduser("~/.cache/huggingface/hub")
    snap_dir = os.path.join(
        cache_dir,
        "models--convaiinnovations--laya-typed-decisions",
        "snapshots",
        PINNED_REVISION,
    )
    if os.path.isdir(snap_dir) and os.path.isfile(os.path.join(snap_dir, "model.safetensors")):
        return snap_dir
    # Fallback: scan snapshots directory for a valid cached snapshot
    snapshots_root = os.path.join(cache_dir, "models--convaiinnovations--laya-typed-decisions", "snapshots")
    if os.path.isdir(snapshots_root):
        for snap in sorted(os.listdir(snapshots_root)):
            cand = os.path.join(snapshots_root, snap)
            if os.path.isfile(os.path.join(cand, "model.safetensors")):
                return cand
    raise PrerequisiteError(
        f"Local pinned Laya checkpoint ({PINNED_CHECKPOINT} @ {PINNED_REVISION}) not found in cache. "
        "Offline training cannot download weights."
    )


def sample_balanced_records(
    records: List[EvalRecord],
    gold_labels: Dict[str, str],
    max_examples: Optional[int],
    seed: int = 42,
    strategy: str = "inverse_frequency_oversample",
) -> Tuple[List[EvalRecord], Dict[str, Any]]:
    """Apply deterministic class-imbalance handling (inverse-frequency balanced sampling)."""
    if not records:
        return [], {"strategy": strategy, "input_count": 0, "output_count": 0, "class_counts": {}}

    rng = random.Random(seed)
    by_class: Dict[str, List[EvalRecord]] = defaultdict(list)
    for r in records:
        by_class[gold_labels[r.record_id]].append(r)

    classes = sorted(by_class.keys())
    target_total = max_examples if (max_examples is not None and max_examples > 0) else len(records)

    if strategy == "inverse_frequency_oversample" and len(classes) >= 2:
        per_class_quota = max(1, target_total // len(classes))
        selected: List[EvalRecord] = []
        for cls in classes:
            pool = list(by_class[cls])
            # Stratify within class across sources before sampling
            by_src: Dict[str, List[EvalRecord]] = defaultdict(list)
            for r in pool:
                by_src[r.source_name].append(r)
            for src in by_src:
                rng.shuffle(by_src[src])
            ordered_pool: List[EvalRecord] = []
            src_keys = sorted(by_src.keys())
            while any(by_src[s] for s in src_keys):
                for s in src_keys:
                    if by_src[s]:
                        ordered_pool.append(by_src[s].pop())

            if len(ordered_pool) >= per_class_quota:
                selected.extend(ordered_pool[:per_class_quota])
            else:
                # Deterministic oversampling of minority class
                full_copies, rem = divmod(per_class_quota, len(ordered_pool))
                for _ in range(full_copies):
                    selected.extend(ordered_pool)
                selected.extend(ordered_pool[:rem])
        rng.shuffle(selected)
        out = selected[:target_total]
    else:
        # Stratified downsample preserving class proportions
        pool_all = list(records)
        rng.shuffle(pool_all)
        out = pool_all[:target_total]

    out_counts = Counter(gold_labels[r.record_id] for r in out)
    return out, {
        "strategy": strategy,
        "input_count": len(records),
        "output_count": len(out),
        "class_counts": dict(out_counts),
    }


def build_laya_training_rows(
    records: List[EvalRecord],
    gold_labels: Dict[str, str],
    verdict_question: Dict[str, Any],
    parser: EmailParser,
    laya_helper: LayaAgent,
    max_chunks_per_email: int = 1,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Build {state, questions, expected} rows via the app's exact EmailParser + Laya preprocessing."""
    rows: List[Dict[str, Any]] = []
    stats = {"emails_processed": 0, "emails_chunked": 0, "total_chunks_emitted": 0, "total_excluded_tokens": 0}

    for rec in records:
        canonical = gold_labels[rec.record_id]
        choice_lbl = CANONICAL_TO_LAYA_CHOICE.get(canonical)
        if choice_lbl is None:
            continue

        parsed_meta, _ = build_agent_input(rec, parser=parser)
        # Guard against multi-MB attachment dumps triggering quadratic regex backtracking during
        # single-chunk (max_len=512 token) training row construction; 99% of emails are <= 13k chars.
        if max_chunks_per_email == 1 and isinstance(parsed_meta.get("body_text"), str) and len(parsed_meta["body_text"]) > 50000:
            parsed_meta = {**parsed_meta, "body_text": parsed_meta["body_text"][:50000]}
        selected_headers, cleaned_body, excluded_tokens, _ = laya_helper.prepare_clean_state(parsed_meta)
        body_tokens = laya_helper.count_tokens(cleaned_body)

        if body_tokens <= VERIFIED_CHECKPOINT_LIMIT:
            chunks = [cleaned_body]
        else:
            chunks = laya_helper.split_paragraphs_into_chunks(
                cleaned_body,
                max_tokens=CHUNK_TARGET_TOKENS,
                overlap_tokens=CHUNK_OVERLAP_TOKENS,
            )
            stats["emails_chunked"] += 1

        stats["emails_processed"] += 1
        stats["total_excluded_tokens"] += int(excluded_tokens)

        for chunk_text in chunks[:max_chunks_per_email]:
            # Cap abnormally long single-paragraph chunks before tokenization (encode_state truncates to max_len=512 tokens)
            if len(chunk_text) > 12000:
                chunk_text = chunk_text[:12000]
            state = {**selected_headers, "body": chunk_text}
            rows.append({
                "state": state,
                "questions": {"verdict": verdict_question},
                "expected": {"verdict": choice_lbl},
            })
            stats["total_chunks_emitted"] += 1

    return rows, stats


def configure_trainable_parameters(
    model: torch.nn.Module,
    training_mode: str,
    unfreeze_top_k_layers: int = 4,
    gradient_checkpointing: bool = True,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Configure encoder/head freezing strictly according to the selected 6 GB VRAM strategy."""
    head_params = []
    encoder_trainable = []
    total_params = 0
    trainable_params = 0

    if training_mode == "freeze_encoder":
        for name, p in model.named_parameters():
            total_params += p.numel()
            if name.startswith("encoder."):
                p.requires_grad_(False)
            else:
                p.requires_grad_(True)
                head_params.append(p)
                trainable_params += p.numel()
        if hasattr(model, "encoder"):
            model.encoder.eval()
    elif training_mode == "top_k_layers":
        # Discover ModernBERT encoder layer count dynamically
        layer_indices = set()
        for name, _ in model.named_parameters():
            if name.startswith("encoder.layers."):
                parts = name.split(".")
                if len(parts) > 2 and parts[2].isdigit():
                    layer_indices.add(int(parts[2]))
        max_layer = max(layer_indices) if layer_indices else 0
        unfreeze_from = max(0, max_layer - max(1, unfreeze_top_k_layers) + 1)

        for name, p in model.named_parameters():
            total_params += p.numel()
            if not name.startswith("encoder."):
                p.requires_grad_(True)
                head_params.append(p)
                trainable_params += p.numel()
            elif name.startswith("encoder.final_norm") or name.startswith("encoder.norm"):
                p.requires_grad_(True)
                encoder_trainable.append(p)
                trainable_params += p.numel()
            elif name.startswith("encoder.layers."):
                parts = name.split(".")
                layer_idx = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else -1
                if layer_idx >= unfreeze_from:
                    p.requires_grad_(True)
                    encoder_trainable.append(p)
                    trainable_params += p.numel()
                else:
                    p.requires_grad_(False)
            else:
                p.requires_grad_(False)

        if gradient_checkpointing and hasattr(model, "encoder") and hasattr(model.encoder, "gradient_checkpointing_enable"):
            model.encoder.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
    else:
        raise ValueError(f"Unsupported Laya training_mode '{training_mode}'. Expected 'freeze_encoder' or 'top_k_layers'.")

    model.head_checkpointing = bool(gradient_checkpointing)
    param_groups = [{"params": head_params, "role": "head"}]
    if encoder_trainable:
        param_groups.insert(0, {"params": encoder_trainable, "role": "encoder"})

    return param_groups, {
        "total_params": total_params,
        "trainable_params": trainable_params,
        "frozen_params": total_params - trainable_params,
    }


@torch.no_grad()
def evaluate_laya_items(
    model: torch.nn.Module,
    tok: Any,
    items: Sequence[Dict[str, Any]],
    device: torch.device,
    max_len: int,
    head_max_len: int,
    batch_size: int = 16,
    parallel: bool = False,
) -> Dict[str, Any]:
    """Score validation items and return validation accuracy & macro-F1."""
    from laya.train import _forward, collate_items, encode_item

    model.eval()
    y_true: List[int] = []
    y_pred: List[int] = []

    for start in range(0, len(items), batch_size):
        chunk = items[start : start + batch_size]
        encoded = [encode_item(tok, it, max_len, head_max_len, parallel=parallel) for it in chunk]
        batch = collate_items([encoded], tok.pad_token_id)
        amp = device.type == "cuda"
        logits = _forward(model, batch, device, amp=amp, detach_encoder=True).cpu().numpy()
        for row, it in zip(logits, chunk):
            k = int(it["k"])
            pred_idx = int(np.argmax(row[:k]))
            gold_idx = int(np.argmax(it["target"][:k]))
            y_true.append(gold_idx)
            y_pred.append(pred_idx)

    if not y_true:
        return {"accuracy": 0.0, "macro_f1": 0.0, "count": 0}
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "count": len(y_true),
    }


def _run_one_epoch(
    model: torch.nn.Module,
    tok: Any,
    items: Sequence[Dict[str, Any]],
    optimizer: torch.optim.Optimizer,
    scheduler: Any,
    scaler: Optional[torch.amp.GradScaler],
    params: List[torch.nn.Parameter],
    device: torch.device,
    max_len: int,
    head_max_len: int,
    micro_batch: int,
    grad_accum: int,
    loss_type: str,
    freeze_encoder: bool,
    epoch_idx: int,
    total_epochs: int,
    seed: int,
    grad_clip: float = 1.0,
    parallel: bool = False,
) -> float:
    """Execute one training epoch via official laya.train forward/loss/collate primitives."""
    from laya.train import _forward, collate_items, encode_item, rlcd_loss, sigma_at, soft_ce_loss

    amp = device.type == "cuda"
    model.train()
    if freeze_encoder and hasattr(model, "encoder"):
        model.encoder.eval()

    epoch_items = list(items)
    random.Random(seed + epoch_idx).shuffle(epoch_items)
    steps_per_epoch = math.ceil(len(epoch_items) / micro_batch)
    sigma = sigma_at(epoch_idx, total_epochs, 0.4, 0.1)

    total_loss = 0.0
    n_steps = 0
    optimizer.zero_grad(set_to_none=True)

    for start in range(0, len(epoch_items), micro_batch):
        chunk = [
            encode_item(tok, it, max_len, head_max_len, parallel=parallel)
            for it in epoch_items[start : start + micro_batch]
        ]
        batch = collate_items([chunk], tok.pad_token_id)
        logits = _forward(model, batch, device, amp=amp, detach_encoder=freeze_encoder)
        mask = batch["marker_mask"].to(device)
        target = batch["target"].to(device)

        if loss_type == "rlcd":
            loss = rlcd_loss(logits, target, mask, batch["qtype"].to(device), sigma)
        else:
            loss = soft_ce_loss(logits, target, mask)

        window_start = (n_steps // grad_accum) * grad_accum
        window_size = min(grad_accum, steps_per_epoch - window_start)
        scaled = loss / max(1, window_size)

        if scaler is not None:
            scaler.scale(scaled).backward()
        else:
            scaled.backward()

        n_steps += 1
        if n_steps % grad_accum == 0 or start + micro_batch >= len(epoch_items):
            if scaler is not None:
                scaler.unscale_(optimizer)
            torch.nn.utils.clip_grad_norm_(params, grad_clip)
            if scaler is not None:
                scaler.step(optimizer)
                scaler.update()
            else:
                optimizer.step()
            if scheduler is not None:
                scheduler.step()
            optimizer.zero_grad(set_to_none=True)

        total_loss += float(loss.item())

    return round(total_loss / max(1, n_steps), 4)


def train_laya_pipeline(
    base_dir: str,
    train_config_path: Optional[str] = None,
    datasets_yaml_path: Optional[str] = None,
    label_maps_yaml_path: Optional[str] = None,
    training_mode_override: Optional[str] = None,
    max_epochs_override: Optional[int] = None,
    max_minutes_override: Optional[float] = None,
    resume_run_id: Optional[str] = None,
    run_id: Optional[str] = None,
    regenerate_val_split: bool = False,
) -> Dict[str, Any]:
    """Run full offline Laya fine-tuning with sanity control, early stopping, and resumability."""
    from laya.calibrate import fit_temperature_map
    from laya.common import uses_parallel_layout
    from laya.train import (
        calibration_records,
        items_from_rows,
        load_checkpoint,
        optimizer_updates,
        resolve_device,
        save_checkpoint,
    )

    os.environ["ENABLE_GEMINI"] = "false"
    os.environ["ENABLE_DOMAIN_INTEL"] = "false"
    t_total_start = time.perf_counter()

    tcfg_path = train_config_path or os.path.join(base_dir, "eval", "train_config.yaml")
    ds_path = datasets_yaml_path or os.path.join(base_dir, "eval", "datasets.yaml")
    lm_path = label_maps_yaml_path or os.path.join(base_dir, "eval", "label_maps.yaml")

    tcfg = load_yaml_file(tcfg_path)
    prereq_cfg = tcfg.get("prerequisites", {})
    val_cfg = tcfg.get("validation", {})
    sanity_cfg = tcfg.get("sanity_control", {})
    laya_cfg = tcfg.get("laya", {})

    locked_split_rel = prereq_cfg.get("locked_split_file", "eval/splits/locked_test_split.json")
    locked_split_path = locked_split_rel if os.path.isabs(locked_split_rel) else os.path.join(base_dir, locked_split_rel)
    runs_rel = prereq_cfg.get("baseline_runs_dir", "eval/runs")
    reports_rel = prereq_cfg.get("baseline_reports_dir", "eval/reports")
    runs_dir = runs_rel if os.path.isabs(runs_rel) else os.path.join(base_dir, runs_rel)
    reports_dir = reports_rel if os.path.isabs(reports_rel) else os.path.join(base_dir, reports_rel)

    # 1. Verify prerequisites & Laya question config version lock
    locked_split_doc, baseline_run_doc = verify_prerequisites(locked_split_path, runs_dir, reports_dir)
    guard = LockedTestGuard(locked_split_doc)

    q_rel = laya_cfg.get("questions_config_path", "config/laya_questions.v1.json")
    q_path = q_rel if os.path.isabs(q_rel) else os.path.join(base_dir, q_rel)
    q_version, q_hash = _read_question_config_meta(q_path)
    if locked_split_doc.get("question_config_version") != q_version or locked_split_doc.get("question_config_sha256") != q_hash:
        raise PrerequisiteError(
            f"Question config mismatch against locked test split (locked v{locked_split_doc.get('question_config_version')}, "
            f"current v{q_version}). Never change question config without creating a new split."
        )

    with open(q_path, "r", encoding="utf-8") as f:
        q_doc = json.load(f)
    verdict_question = q_doc["questions"]["verdict"]

    base_checkpoint_dir = resolve_local_pinned_laya_dir()

    # 2. Load labeled corpus & train/validation split (strictly excluding test)
    corpus = load_datasets(ds_path, lm_path, base_dir=base_dir)
    compat_records = [
        r for r in corpus.records if "laya" in corpus.compatible_agents_by_dataset.get(r.dataset_name, set())
    ]

    val_split_rel = val_cfg.get("split_file", "eval/splits/train_val_split.json")
    val_split_path = val_split_rel if os.path.isabs(val_split_rel) else os.path.join(base_dir, val_split_rel)
    tv_split = create_or_load_train_val_split(
        all_records=compat_records,
        gold_labels=corpus.gold_labels,
        locked_split_doc=locked_split_doc,
        guard=guard,
        split_file=val_split_path,
        seed=int(val_cfg.get("seed", 101)),
        val_fraction=float(val_cfg.get("val_fraction", 0.15)),
        near_dup_config=val_cfg.get("near_duplicate"),
        regenerate=regenerate_val_split,
    )
    guard.assert_no_test_contamination(tv_split.train_records, context="laya_train")
    guard.assert_no_test_contamination(tv_split.val_records, context="laya_val")

    seed = int(laya_cfg.get("seed", 42))
    training_mode = training_mode_override or str(laya_cfg.get("training_mode", "freeze_encoder"))
    unfreeze_top_k = int(laya_cfg.get("unfreeze_top_k_layers", 4))
    loss_type = str(laya_cfg.get("loss", "soft-ce"))
    micro_batch = int(laya_cfg.get("micro_batch", 8 if training_mode == "freeze_encoder" else 2))
    grad_accum = int(laya_cfg.get("grad_accum", 8 if training_mode == "freeze_encoder" else 32))
    max_len = int(laya_cfg.get("max_len", 512))
    head_max_len = int(laya_cfg.get("head_max_len", 256))
    head_lr = float(laya_cfg.get("head_lr", 1e-4))
    encoder_lr = float(laya_cfg.get("encoder_lr", 2e-5))
    weight_decay = float(laya_cfg.get("weight_decay", 0.01))
    grad_clip = float(laya_cfg.get("grad_clip", 1.0))
    max_epochs = int(max_epochs_override or laya_cfg.get("max_epochs", 5))
    patience = int(laya_cfg.get("early_stopping_patience", 2))
    max_minutes = float(max_minutes_override or laya_cfg.get("max_wall_clock_minutes", 25))
    imbalance_strategy = str(laya_cfg.get("imbalance_strategy", "inverse_frequency_oversample"))
    max_train_ex = laya_cfg.get("max_train_examples", 4500)
    max_val_ex = laya_cfg.get("max_val_examples", 900)

    # 3. Class-balanced training sample + stratified validation sample
    sampled_train, train_balance_info = sample_balanced_records(
        tv_split.train_records, corpus.gold_labels, max_examples=max_train_ex, seed=seed, strategy=imbalance_strategy
    )
    sampled_val, val_balance_info = sample_balanced_records(
        tv_split.val_records, corpus.gold_labels, max_examples=max_val_ex, seed=seed + 1, strategy="stratified_downsample"
    )
    guard.assert_no_test_contamination(sampled_train, context="laya_sampled_train")
    guard.assert_no_test_contamination(sampled_val, context="laya_sampled_val")

    # 4. Prepare run directory (supports resuming an interrupted run)
    now_utc = datetime.now(timezone.utc)
    models_root_rel = laya_cfg.get("models_root", "models/laya")
    models_root = models_root_rel if os.path.isabs(models_root_rel) else os.path.join(base_dir, models_root_rel)

    if resume_run_id:
        final_run_id = resume_run_id
        run_dir = os.path.join(models_root, final_run_id)
        resume_file = os.path.join(run_dir, "resume_state.json")
        if not os.path.isfile(resume_file):
            raise FileNotFoundError(f"Cannot resume run '{resume_run_id}': missing {resume_file}")
        with open(resume_file, "r", encoding="utf-8") as f:
            resume_state = json.load(f)
    else:
        final_run_id = run_id or f"LAYA-{now_utc.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6].upper()}"
        run_dir = os.path.join(models_root, final_run_id)
        if os.path.exists(run_dir):
            raise FileExistsError(f"Versioned Laya run directory already exists: {run_dir}")
        os.makedirs(run_dir, exist_ok=False)
        resume_state = None

    # 5. Load ONLY tokenizer + config first (never hold two 421M models in RAM simultaneously)
    from transformers import AutoTokenizer

    dev = resolve_device("auto")
    load_from = (
        os.path.join(run_dir, f"checkpoint_epoch_{resume_state['last_completed_epoch']}")
        if resume_state
        else base_checkpoint_dir
    )
    with open(os.path.join(load_from, "rl_agent_config.json"), "r", encoding="utf-8") as cf:
        ckpt_cfg = json.load(cf)
    tok = AutoTokenizer.from_pretrained(os.path.join(load_from, "tokenizer"))
    parallel = uses_parallel_layout(ckpt_cfg)

    print(
        f"[train-laya] Prepared splits: train={len(sampled_train)}, val={len(sampled_val)}, "
        f"device={dev}, mode={training_mode}",
        flush=True,
    )

    # Use app's exact EmailParser + LayaAgent text cleaning/chunking helper (auto_load=False avoids double GPU load)
    parser = EmailParser(enable_test_subnets=False)
    laya_helper = LayaAgent(config_path=q_path, auto_load=False)

    t_prep = time.perf_counter()
    train_rows, train_prep_stats = build_laya_training_rows(
        sampled_train, corpus.gold_labels, verdict_question, parser, laya_helper, max_chunks_per_email=1
    )
    val_rows, val_prep_stats = build_laya_training_rows(
        sampled_val, corpus.gold_labels, verdict_question, parser, laya_helper, max_chunks_per_email=1
    )

    train_items, train_skipped = items_from_rows(tok, train_rows, max_len, head_max_len)
    val_items, val_skipped = items_from_rows(tok, val_rows, max_len, head_max_len)
    if not train_items or not val_items:
        raise ValueError(f"Insufficient Laya training items (train={len(train_items)}, val={len(val_items)})")
    print(
        f"[train-laya] Tokenized items in {time.perf_counter() - t_prep:.1f}s: "
        f"train={len(train_items)} (skipped={train_skipped}), val={len(val_items)} (skipped={val_skipped})",
        flush=True,
    )

    # 6. Mandatory Shuffled-Label Sanity Control (run BEFORE loading main training model so peak RAM stays <= 1 model)
    if resume_state and resume_state.get("shuffled_label_control", {}).get("passed"):
        shuffled_control = resume_state["shuffled_label_control"]
    else:
        t_shuf = time.perf_counter()
        shuf_n = min(len(sampled_train), int(sanity_cfg.get("laya_shuffled_max_examples", 400)))
        shuf_recs = sampled_train[:shuf_n]
        shuf_gold_vals = [corpus.gold_labels[r.record_id] for r in shuf_recs]
        random.Random(seed + 999).shuffle(shuf_gold_vals)
        shuf_gold_map = {r.record_id: lbl for r, lbl in zip(shuf_recs, shuf_gold_vals)}

        shuf_rows, _ = build_laya_training_rows(shuf_recs, shuf_gold_map, verdict_question, parser, laya_helper)
        shuf_items, _ = items_from_rows(tok, shuf_rows, max_len, head_max_len)

        # Fresh base model for clean shuffled control
        shuf_model, _, _ = load_checkpoint(base_checkpoint_dir)
        shuf_groups_raw, _ = configure_trainable_parameters(shuf_model, "freeze_encoder", gradient_checkpointing=True)
        shuf_model.to(dev)
        shuf_opt_groups = [{"params": g["params"], "lr": head_lr} for g in shuf_groups_raw]
        shuf_opt = torch.optim.AdamW(shuf_opt_groups, weight_decay=weight_decay)
        shuf_scaler = torch.amp.GradScaler("cuda") if dev.type == "cuda" else None
        shuf_params = [p for g in shuf_groups_raw for p in g["params"]]

        shuf_epochs = int(sanity_cfg.get("laya_shuffled_epochs", 1))
        for ep in range(shuf_epochs):
            _run_one_epoch(
                shuf_model, tok, shuf_items, shuf_opt, None, shuf_scaler, shuf_params,
                dev, max_len, head_max_len, micro_batch=micro_batch, grad_accum=grad_accum,
                loss_type="soft-ce", freeze_encoder=True, epoch_idx=ep, total_epochs=shuf_epochs,
                seed=seed + 999, grad_clip=grad_clip, parallel=parallel,
            )
        shuf_val_eval = evaluate_laya_items(shuf_model, tok, val_items[:min(len(val_items), 300)], dev, max_len, head_max_len, parallel=parallel)
        del shuf_model, shuf_opt, shuf_scaler, shuf_params, shuf_groups_raw
        gc.collect()
        if dev.type == "cuda":
            torch.cuda.empty_cache()

        num_classes = len({corpus.gold_labels[r.record_id] for r in sampled_train})
        shuffled_control = verify_shuffled_label_control(
            agent_name="laya",
            val_macro_f1=shuf_val_eval["macro_f1"],
            val_accuracy=shuf_val_eval["accuracy"],
            num_classes=num_classes,
            max_macro_f1_above_chance=float(sanity_cfg.get("max_macro_f1_above_chance", 0.15)),
        )
        print(
            f"[train-laya] Shuffled-label sanity control PASSED in {time.perf_counter() - t_shuf:.1f}s "
            f"(val_macro_f1={shuf_val_eval['macro_f1']:.4f}, val_acc={shuf_val_eval['accuracy']:.4f})",
            flush=True,
        )

    # 7. Now load main training model (single 421M instance in RAM/VRAM)
    model, tok, ckpt_cfg = load_checkpoint(load_from)
    if dev.type == "cuda":
        torch.cuda.reset_peak_memory_stats(dev)

    raw_groups, param_counts = configure_trainable_parameters(
        model, training_mode=training_mode, unfreeze_top_k_layers=unfreeze_top_k, gradient_checkpointing=True
    )
    model.to(dev)
    opt_groups = [
        {"params": g["params"], "lr": encoder_lr if g["role"] == "encoder" else head_lr}
        for g in raw_groups
    ]
    optimizer = torch.optim.AdamW(opt_groups, weight_decay=weight_decay)
    total_updates = optimizer_updates(len(train_items), micro_batch, grad_accum, max_epochs)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=max(1, total_updates), eta_min=1e-6)
    scaler = torch.amp.GradScaler("cuda") if dev.type == "cuda" else None
    all_trainable_params = [p for g in raw_groups for p in g["params"]]

    torch.manual_seed(seed)
    start_epoch = int(resume_state["last_completed_epoch"]) if resume_state else 0
    best_val_f1 = float(resume_state["best_val_f1"]) if resume_state else -1.0
    best_epoch = int(resume_state["best_epoch"]) if resume_state else 0
    epochs_without_improve = int(resume_state["epochs_without_improve"]) if resume_state else 0
    epoch_history: List[Dict[str, Any]] = list(resume_state.get("epoch_history", [])) if resume_state else []

    # Score base checkpoint on validation BEFORE epoch 1
    base_val_eval = (
        resume_state["base_val_eval"]
        if resume_state and "base_val_eval" in resume_state
        else evaluate_laya_items(model, tok, val_items, dev, max_len, head_max_len, parallel=parallel)
    )
    print(
        f"[train-laya] Base val before training: acc={base_val_eval['accuracy']:.4f}, "
        f"macro_f1={base_val_eval['macro_f1']:.4f}",
        flush=True,
    )

    best_ckpt_dir = os.path.join(run_dir, "checkpoint")
    stop_reason = "completed_max_epochs"
    t_train_loop = time.perf_counter()

    for epoch in range(start_epoch, max_epochs):
        elapsed_loop_min = (time.perf_counter() - t_train_loop) / 60.0
        if epoch > start_epoch and elapsed_loop_min >= max_minutes:
            stop_reason = f"wall_clock_limit_reached ({max_minutes} min)"
            logger.info("Stopping Laya training at wall-clock bound: %.2f min", elapsed_loop_min)
            print(f"[train-laya] Stopping at wall-clock bound ({elapsed_loop_min:.2f} min >= {max_minutes} min)", flush=True)
            break

        ep_t0 = time.perf_counter()
        mean_loss = _run_one_epoch(
            model, tok, train_items, optimizer, scheduler, scaler, all_trainable_params,
            dev, max_len, head_max_len, micro_batch=micro_batch, grad_accum=grad_accum,
            loss_type=loss_type, freeze_encoder=(training_mode == "freeze_encoder"),
            epoch_idx=epoch, total_epochs=max_epochs, seed=seed, grad_clip=grad_clip, parallel=parallel,
        )
        val_eval = evaluate_laya_items(model, tok, val_items, dev, max_len, head_max_len, parallel=parallel)
        ep_sec = round(time.perf_counter() - ep_t0, 2)

        ep_record = {
            "epoch": epoch + 1,
            "train_loss": mean_loss,
            "val_accuracy": val_eval["accuracy"],
            "val_macro_f1": val_eval["macro_f1"],
            "epoch_seconds": ep_sec,
        }
        epoch_history.append(ep_record)

        # Save per-epoch checkpoint (resumable)
        updated_cfg = dict(
            ckpt_cfg,
            max_len=max_len,
            head_max_len=head_max_len,
            fine_tuned_run_id=final_run_id,
            fine_tuned_from=f"{PINNED_CHECKPOINT}@{PINNED_REVISION}",
        )
        ep_ckpt_dir = os.path.join(run_dir, f"checkpoint_epoch_{epoch + 1}")
        save_checkpoint(model, tok, updated_cfg, ep_ckpt_dir)

        if val_eval["macro_f1"] > best_val_f1:
            best_val_f1 = val_eval["macro_f1"]
            best_epoch = epoch + 1
            epochs_without_improve = 0
            save_checkpoint(model, tok, updated_cfg, best_ckpt_dir)
        else:
            epochs_without_improve += 1

        # Persist resumable state after every epoch
        with open(os.path.join(run_dir, "resume_state.json"), "w", encoding="utf-8") as rf:
            json.dump(
                {
                    "run_id": final_run_id,
                    "last_completed_epoch": epoch + 1,
                    "best_val_f1": best_val_f1,
                    "best_epoch": best_epoch,
                    "epochs_without_improve": epochs_without_improve,
                    "base_val_eval": base_val_eval,
                    "epoch_history": epoch_history,
                    "shuffled_label_control": shuffled_control,
                },
                rf,
                indent=2,
            )

        logger.info(
            "Laya epoch=%d/%d loss=%.4f val_macro_f1=%.4f val_acc=%.4f sec=%.2f best_f1=%.4f",
            epoch + 1, max_epochs, mean_loss, val_eval["macro_f1"], val_eval["accuracy"], ep_sec, best_val_f1,
        )
        print(
            f"[train-laya] Epoch {epoch + 1}/{max_epochs}: loss={mean_loss:.4f}, "
            f"val_macro_f1={val_eval['macro_f1']:.4f}, val_acc={val_eval['accuracy']:.4f}, "
            f"best_f1={best_val_f1:.4f}, sec={ep_sec:.1f}s",
            flush=True,
        )

        if epochs_without_improve >= patience:
            stop_reason = f"early_stopping (patience={patience})"
            break

    # Ensure best checkpoint exists even if epoch 1 didn't beat -1
    if not os.path.isdir(best_ckpt_dir) and epoch_history:
        last_ep = os.path.join(run_dir, f"checkpoint_epoch_{epoch_history[-1]['epoch']}")
        shutil.copytree(last_ep, best_ckpt_dir)

    peak_vram_mb = (
        round(torch.cuda.max_memory_allocated(dev) / (1024 * 1024), 1)
        if dev.type == "cuda"
        else None
    )

    # Free training model & optimizer BEFORE loading best checkpoint for validation temperature calibration
    del model, optimizer, scheduler, scaler, all_trainable_params, raw_groups
    gc.collect()
    if dev.type == "cuda":
        torch.cuda.empty_cache()

    # 8. Validation-only temperature calibration (saved separately; NEVER fitted on test)
    val_calibration_info: Optional[Dict[str, Any]] = None
    if laya_cfg.get("fit_val_temperature", True) and os.path.isdir(best_ckpt_dir):
        print("[train-laya] Fitting validation-only temperature map...", flush=True)
        best_model, best_tok, best_cfg = load_checkpoint(best_ckpt_dir)
        best_model.to(dev)
        val_cal_records = calibration_records(best_model, best_tok, val_items, dev, max_len, head_max_len, parallel=parallel)
        fitted_temp = fit_temperature_map(val_cal_records)
        cal_ckpt_dir = os.path.join(run_dir, "checkpoint_val_calibrated")
        cal_cfg = dict(
            best_cfg,
            temperature=fitted_temp["temperature"],
            temperature_by_options=fitted_temp["temperature_by_options"],
            val_calibrated=True,
        )
        save_checkpoint(best_model, best_tok, cal_cfg, cal_ckpt_dir)
        val_calibration_info = {
            "method": "laya.calibrate.fit_temperature_map_on_validation_only",
            "val_items_count": len(val_cal_records),
            "temperature": fitted_temp["temperature"],
            "temperature_by_options": fitted_temp["temperature_by_options"],
            "calibrated_checkpoint_subdir": "checkpoint_val_calibrated",
        }
        del best_model, best_tok
        gc.collect()
        if dev.type == "cuda":
            torch.cuda.empty_cache()

    total_sec = round(time.perf_counter() - t_total_start, 2)
    best_weights_sha256 = sha256_file(os.path.join(best_ckpt_dir, "model.safetensors"))

    frozen_cfg_hash = compute_config_hash({
        "agent": "laya",
        "training_mode": training_mode,
        "unfreeze_top_k_layers": unfreeze_top_k if training_mode == "top_k_layers" else 0,
        "loss": loss_type,
        "micro_batch": micro_batch,
        "grad_accum": grad_accum,
        "max_len": max_len,
        "head_max_len": head_max_len,
        "head_lr": head_lr,
        "encoder_lr": encoder_lr,
        "seed": seed,
        "imbalance_strategy": imbalance_strategy,
        "question_config_version": q_version,
        "question_config_sha256": q_hash,
        "locked_split_hash": locked_split_doc["split_hash"],
        "train_val_split_hash": tv_split.split_hash,
    })

    import transformers
    manifest = {
        "schema_version": "1.0.0",
        "agent": "laya",
        "run_id": final_run_id,
        "display_name": f"Fine-tuned from {PINNED_CHECKPOINT} (run {final_run_id})",
        "base_checkpoint": PINNED_CHECKPOINT,
        "base_checkpoint_revision": PINNED_REVISION,
        "license_attribution": (
            "Derived from convaiinnovations/laya-typed-decisions (Apache-2.0, Convai Innovations) "
            "and answerdotai/ModernBERT-large (Apache-2.0)."
        ),
        "created_at_utc": now_utc.isoformat(),
        "total_seconds": total_sec,
        "stop_reason": stop_reason,
        "device": str(dev),
        "peak_vram_mb": peak_vram_mb,
        "baseline_run_id": baseline_run_doc["run_id"],
        "locked_test_split_hash": locked_split_doc["split_hash"],
        "train_val_split_hash": tv_split.split_hash,
        "test_set_touched": False,
        "guard_log": list(guard.access_log),
        "frozen_config_hash": frozen_cfg_hash,
        "seed": seed,
        "question_config_version": q_version,
        "question_config_sha256": q_hash,
        "training_mode": training_mode,
        "unfreeze_top_k_layers": unfreeze_top_k if training_mode == "top_k_layers" else 0,
        "param_counts": param_counts,
        "hyperparameters": {
            "loss": loss_type,
            "micro_batch": micro_batch,
            "grad_accum": grad_accum,
            "effective_batch": micro_batch * grad_accum,
            "max_len": max_len,
            "head_max_len": head_max_len,
            "head_lr": head_lr,
            "encoder_lr": encoder_lr,
            "weight_decay": weight_decay,
            "max_epochs": max_epochs,
            "early_stopping_patience": patience,
            "max_wall_clock_minutes": max_minutes,
        },
        "imbalance_handling": train_balance_info,
        "validation_sample_info": val_balance_info,
        "preprocessing_stats": {
            "train": train_prep_stats,
            "val": val_prep_stats,
            "train_skipped": train_skipped,
            "val_skipped": val_skipped,
        },
        "dataset_hashes": {m.name: m.sha256 for m in corpus.manifests},
        "shuffled_label_control": shuffled_control,
        "base_val_eval": base_val_eval,
        "best_epoch": best_epoch,
        "best_val_macro_f1": best_val_f1,
        "epoch_history": epoch_history,
        "val_calibration": val_calibration_info,
        "checkpoint_subdir": "checkpoint",
        "checkpoint_weights_sha256": best_weights_sha256,
        "calibration_status": "UNVALIDATED",
        "package_versions": {
            "python": platform.python_version(),
            "laya": _get_laya_package_version(),
            "torch": torch.__version__,
            "transformers": transformers.__version__,
        },
    }

    manifest_path = os.path.join(run_dir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)

    logger.info(
        "Completed Laya fine-tuning run_id=%s mode=%s best_epoch=%d best_val_macro_f1=%.4f total=%.1fs peak_vram_mb=%s",
        final_run_id, training_mode, best_epoch, best_val_f1, total_sec, peak_vram_mb,
    )

    return {
        "run_id": final_run_id,
        "run_dir": run_dir,
        "checkpoint_dir": best_ckpt_dir,
        "manifest_path": manifest_path,
        "manifest": manifest,
    }
