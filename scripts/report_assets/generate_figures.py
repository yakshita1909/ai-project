"""Programmatic 300-DPI Figure Generator for Project Synopsis.

Generates strictly from codebase structure & stored immutable evaluation JSONs:
- Figure 1: System Architecture Block Diagram (grayscale-readable, numbered boxes).
- Figure 4: Confusion Matrices (Trained ML & Trained Laya, explicit SUSPICIOUS/ABSTAIN cols)
            + Before vs After vs True LOSO Macro-F1 comparison.
- Figure 5: Per-Class Precision / Recall / F1 (Baseline vs Trained) for Agent 1 & Agent 3.
"""
import glob
import json
import os
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch
import numpy as np

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "DejaVu Serif"],
    "font.size": 9,
    "axes.titlesize": 10,
    "axes.labelsize": 9,
    "xtick.labelsize": 8,
    "ytick.labelsize": 8,
    "legend.fontsize": 8,
})

ASSETS_DIR = os.path.join("docs", "report", "assets")
BASELINE_JSON = os.path.join("eval", "runs", "EVAL-20261117T162620Z-CD0A9F.json")
TRAINED_JSON = os.path.join("eval", "runs", "EVAL-TRAINED-20261118T002834Z-E84BA7.json")


def _draw_box(ax, x, y, w, h, title, subtitle="", num="", fc="#F4F6F9", ec="#2C3E50", lw=1.2, ls="-"):
    box = FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.08,rounding_size=0.12",
        facecolor=fc, edgecolor=ec, linewidth=lw, linestyle=ls,
    )
    ax.add_patch(box)
    if num:
        ax.text(
            x + 0.12, y + h - 0.14, f"[{num}]",
            fontsize=7.5, fontweight="bold", color="#1A252F", ha="left", va="top",
        )
    if subtitle:
        ax.text(x + w / 2, y + h * 0.62, title, fontsize=8.5, fontweight="bold", color="#111111", ha="center", va="center")
        ax.text(x + w / 2, y + h * 0.27, subtitle, fontsize=7.0, color="#333333", ha="center", va="center")
    else:
        ax.text(x + w / 2, y + h / 2, title, fontsize=8.5, fontweight="bold", color="#111111", ha="center", va="center")


def _arrow(ax, x1, y1, x2, y2, ls="-", color="#2C3E50"):
    ax.annotate(
        "", xy=(x2, y2), xytext=(x1, y1),
        arrowprops=dict(arrowstyle="->,head_width=0.22,head_length=0.28", color=color, lw=1.1, linestyle=ls),
    )


def generate_fig1_architecture(out_path: str) -> None:
    fig, ax = plt.subplots(figsize=(7.2, 5.2), dpi=300)
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 9.2)
    ax.axis("off")

    # Row 1: Input -> Safe Parser & Detectors -> Enrichment
    _draw_box(ax, 0.3, 7.6, 3.0, 1.2, "Untrusted Email Input", ".eml Upload or Pasted Raw\n(Max 10 MB; Localhost UI/API)", num="1", fc="#EAEFF5")
    _draw_box(ax, 4.1, 7.6, 4.0, 1.2, "Safe Forensic Parser & Detectors", "EV-001..N, SPF/DKIM/DMARC, Defang\nBEC/Payment, Prompt-Injection Shield", num="2", fc="#E8F1EC")
    _draw_box(ax, 8.8, 7.6, 2.9, 1.2, "Offline GeoIP & Opt-In Intel", "MaxMind GeoLite2 (Public IPs Only)\nDomain Intel (Off by Default)", num="3", fc="#F5F3EA", ls="--")

    _arrow(ax, 3.38, 8.2, 4.02, 8.2)
    _arrow(ax, 8.18, 8.2, 8.72, 8.2, ls="--")

    # Row 2: Round 1 Multi-Agent Independent Analysis
    _draw_box(ax, 0.3, 5.45, 3.4, 1.25, "Agent 1: Local ML Classifier", "TF-IDF + MultinomialNB (CPU)\nDemo Baseline / Opt-In Trained+Platt", num="4", fc="#EDF2F7")
    _draw_box(ax, 4.3, 5.45, 3.4, 1.25, "Agent 2: Gemini Cloud Adapter", "gemini-3.5-flash-lite (ENABLE_GEMINI=true)\nPII Redacted; JSON Schema Enforced", num="5", fc="#EDF2F7", ls="-")
    _draw_box(ax, 8.3, 5.45, 3.4, 1.25, "Agent 3: Local Laya System 1", "ModernBERT-large Typed Decisions\nCUDA/CPU Fallback; Chunking Logged", num="6", fc="#EDF2F7")

    _arrow(ax, 5.1, 7.52, 2.0, 6.78)
    _arrow(ax, 6.1, 7.52, 6.0, 6.78, ls="-")
    _arrow(ax, 7.1, 7.52, 10.0, 6.78)
    ax.text(
        6.0, 7.14,
        "Round 1: Independent Multi-Agent Analysis (Untrusted Email Isolated in Delimited Fields)",
        fontsize=7.6, fontweight="bold", color="#1A252F", ha="center", va="center",
        bbox=dict(boxstyle="round,pad=0.22", facecolor="white", edgecolor="#D0D7DE", linewidth=0.7),
        zorder=5,
    )

    # Row 3: Structured Debate (Round 2)
    _draw_box(ax, 1.4, 3.9, 9.2, 1.05, "Structured Round 2 Deliberation (Sanitized Claims & Evidence IDs Only)",
              "Agents exchange structured Round 1 findings & cited EV-IDs (never raw email text) and emit revised/unchanged reports",
              num="7", fc="#EFEFF6")
    _arrow(ax, 2.0, 5.37, 3.5, 5.03)
    _arrow(ax, 6.0, 5.37, 6.0, 5.03, ls="-")
    _arrow(ax, 10.0, 5.37, 8.5, 5.03)

    # Row 4: Consensus Engine & Verdict
    _draw_box(ax, 1.4, 2.2, 9.2, 1.15, "Deterministic Consensus Engine (10-Rule Decision Table: RULE-01..RULE-10)",
              "Weighs evidence provenance, availability, conflict & calibration (never averages confidences) -> Verdict + Partial Flag + Risk Score",
              num="8", fc="#E8F1EC")
    _arrow(ax, 6.0, 3.82, 6.0, 3.43)

    # Row 5: Append-Only Store + Correlation/Cases + Analyst UI/Export
    _draw_box(ax, 0.3, 0.4, 3.5, 1.2, "Append-Only Store & Audit", "SQLite + SHA-256 Integrity Check\nRetention Tombstones & Audit Log", num="9", fc="#F3EEF5")
    _draw_box(ax, 4.25, 0.4, 3.5, 1.2, "Correlation & Case Mgmt", "Shared Indicators & Campaigns\nAnalyst Notes, Cases & Alerts", num="10", fc="#F3EEF5")
    _draw_box(ax, 8.2, 0.4, 3.5, 1.2, "React UI & Forensic Export", "Verdict, Debate, Relay & Map Views\nStructured JSON Case/Report Export", num="11", fc="#EAEFF5")

    _arrow(ax, 3.5, 2.12, 2.05, 1.68)
    _arrow(ax, 6.0, 2.12, 6.0, 1.68)
    _arrow(ax, 8.5, 2.12, 9.95, 1.68)
    _arrow(ax, 3.88, 1.0, 4.17, 1.0)
    _arrow(ax, 7.83, 1.0, 8.12, 1.0)

    # Legend for dashed optional components
    ax.plot([0.3, 0.9], [0.06, 0.06], color="#2C3E50", lw=1.1, ls="--")
    ax.text(1.0, 0.06, "Dashed border/arrow = optional external enrichment module (Domain Intel off by default)",
            fontsize=7.0, color="#444444", va="center")

    fig.tight_layout(pad=0.2)
    fig.savefig(out_path, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def _load_latest_gemini_json() -> Dict[str, Any]:
    paths = sorted(glob.glob(os.path.join("eval", "runs", "EVAL-GEMINI-*.json")))
    return json.load(open(paths[-1], encoding="utf-8")) if paths else {}


def generate_fig4_cm_and_loso(out_path: str) -> None:
    base = json.load(open(BASELINE_JSON, encoding="utf-8"))
    trn = json.load(open(TRAINED_JSON, encoding="utf-8"))
    gem = _load_latest_gemini_json()

    cols = ["PHISHING", "SPAM", "SUSPICIOUS", "LEGITIMATE", "ABSTAIN"]
    col_short = ["PHISH", "SPAM", "SUSP", "LEGIT", "ABST"]
    rows = ["PHISHING", "SPAM", "LEGITIMATE"]
    row_short = ["PHISH", "SPAM", "LEGIT"]

    def extract_cm(cm_obj: Dict[str, Any]) -> np.ndarray:
        mat = np.zeros((len(rows), len(cols)), dtype=int)
        for ri, r in enumerate(rows):
            rdict = cm_obj["rows"].get(r, {})
            for ci, c in enumerate(cols):
                mat[ri, ci] = int(rdict.get(c, 0))
        return mat

    cm_ml = extract_cm(trn["agents"]["ml"]["metrics"]["confusion_matrix"])
    cm_laya = extract_cm(trn["agents"]["laya"]["metrics"]["confusion_matrix"])

    fig = plt.figure(figsize=(7.2, 4.6), dpi=300)
    gs = fig.add_gridspec(2, 2, height_ratios=[1.15, 1.0], hspace=0.48, wspace=0.30)

    # (a) Trained ML Confusion Matrix
    ax1 = fig.add_subplot(gs[0, 0])
    im1 = ax1.imshow(cm_ml, cmap="Blues", aspect="auto", vmin=0, vmax=max(cm_ml.max(), 1))
    ax1.set_xticks(range(len(col_short)))
    ax1.set_xticklabels(col_short)
    ax1.set_yticks(range(len(row_short)))
    ax1.set_yticklabels(row_short)
    ax1.set_xlabel("Predicted Class")
    ax1.set_ylabel("Gold Label")
    ax1.set_title("(a) Trained Agent 1 (ML) CM (N=918)", fontweight="bold")
    for i in range(cm_ml.shape[0]):
        for j in range(cm_ml.shape[1]):
            v = cm_ml[i, j]
            ax1.text(j, i, str(v), ha="center", va="center",
                     color="white" if v > cm_ml.max() * 0.55 else "black", fontsize=8, fontweight="bold")

    # (b) Trained Laya Confusion Matrix
    ax2 = fig.add_subplot(gs[0, 1])
    im2 = ax2.imshow(cm_laya, cmap="Blues", aspect="auto", vmin=0, vmax=max(cm_laya.max(), 1))
    ax2.set_xticks(range(len(col_short)))
    ax2.set_xticklabels(col_short)
    ax2.set_yticks(range(len(row_short)))
    ax2.set_yticklabels(row_short)
    ax2.set_xlabel("Predicted Class")
    ax2.set_ylabel("Gold Label")
    ax2.set_title("(b) Trained Agent 3 (Laya) CM (N=918)", fontweight="bold")
    for i in range(cm_laya.shape[0]):
        for j in range(cm_laya.shape[1]):
            v = cm_laya[i, j]
            ax2.text(j, i, str(v), ha="center", va="center",
                     color="white" if v > cm_laya.max() * 0.55 else "black", fontsize=8, fontweight="bold")

    # (c) Macro-F1: Reference Baselines, Baseline Agents, Trained Same-Source, True 5-Fold LOSO, Agent 2 Gemini
    ax3 = fig.add_subplot(gs[1, :])
    labels = [
        "Majority\nBase.",
        "Keyword\nBase.",
        "ML Orig.\n(Demo)",
        "ML Trn.\n(Same-Src)",
        "ML True\nLOSO",
        "Laya Orig.\n(Pinned)",
        "Laya Trn.\n(Same-Src)",
        "Laya True\nLOSO",
    ]
    vals = [
        trn["baselines"]["always_majority_class"]["metrics"]["macro_f1"],
        trn["baselines"]["keyword_rule_baseline"]["metrics"]["macro_f1"],
        base["agents"]["ml"]["metrics"]["macro_f1"],
        trn["agents"]["ml"]["metrics"]["macro_f1"],
        trn["true_loso"]["evaluators"]["ml_trained"]["macro_across_sources"]["macro_f1"]["mean"],
        base["agents"]["laya"]["metrics"]["macro_f1"],
        trn["agents"]["laya"]["metrics"]["macro_f1"],
        trn["true_loso"]["evaluators"]["laya_trained"]["macro_across_sources"]["macro_f1"]["mean"],
    ]
    colors = ["#95A5A6", "#7F8C8D", "#A9CCE3", "#2471A3", "#5499C7", "#F5CBA7", "#CA6F1E", "#EB984E"]
    hatches = ["", "", "//", "", "..", "//", "", ".."]
    if gem:
        n_gem = gem["split"]["evaluated_count"]
        labels.append(f"Gemini\n(N={n_gem}*)")
        vals.append(gem["agent"]["metrics"]["macro_f1"])
        colors.append("#2E7D32")
        hatches.append("xx")
    x = np.arange(len(labels))
    bars = ax3.bar(x, vals, width=0.60, color=colors, edgecolor="#222222", linewidth=0.7)
    for b, h in zip(bars, hatches):
        if h:
            b.set_hatch(h)
    for xi, v in enumerate(vals):
        ax3.text(xi, v + 0.025, f"{v:.3f}", ha="center", va="bottom", fontsize=7.2, fontweight="bold")
    ax3.set_ylim(0, 1.13)
    ax3.set_xticks(x)
    ax3.set_xticklabels(labels, fontsize=7.1)
    ax3.set_ylabel("Macro-F1 Score")
    ax3.set_title("(c) Macro-F1: Baselines, Agent 1 & 3 (Same-Source & LOSO, N=918), and Agent 2 Gemini (*N=100 Subset)", fontweight="bold", fontsize=9.2)
    ax3.grid(axis="y", linestyle=":", alpha=0.6)
    ax3.set_axisbelow(True)

    fig.savefig(out_path, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def generate_fig5_per_class(out_path: str) -> None:
    base = json.load(open(BASELINE_JSON, encoding="utf-8"))
    trn = json.load(open(TRAINED_JSON, encoding="utf-8"))
    gem = _load_latest_gemini_json()

    classes = ["PHISHING", "SPAM", "LEGITIMATE"]
    x = np.arange(len(classes))
    w = 0.20

    ncols = 3 if gem else 2
    fig, axes = plt.subplots(1, ncols, figsize=(7.2, 2.75), dpi=300, sharey=True)
    for ax, ag_key, title in [
        (axes[0], "ml", "(a) Agent 1 ML (N=918)"),
        (axes[1], "laya", "(b) Agent 3 Laya (N=918)"),
    ]:
        b_pc = base["agents"][ag_key]["metrics"]["per_class"]
        t_pc = trn["agents"][ag_key]["metrics"]["per_class"]

        b_f1 = [b_pc[c]["f1"] for c in classes]
        t_p = [t_pc[c]["precision"] for c in classes]
        t_r = [t_pc[c]["recall"] for c in classes]
        t_f1 = [t_pc[c]["f1"] for c in classes]

        r1 = ax.bar(x - 1.5 * w, b_f1, w, label="Baseline F1", color="#BDC3C7", edgecolor="#222", hatch="//")
        r2 = ax.bar(x - 0.5 * w, t_p, w, label="Precision", color="#85C1E9", edgecolor="#222")
        r3 = ax.bar(x + 0.5 * w, t_r, w, label="Recall", color="#2E86C1", edgecolor="#222")
        r4 = ax.bar(x + 1.5 * w, t_f1, w, label="F1 Score", color="#1B4F72", edgecolor="#222")

        for grp in (r1, r4):
            for bar in grp:
                h = bar.get_height()
                ax.text(bar.get_x() + bar.get_width() / 2, h + 0.02, f"{h:.2f}",
                        ha="center", va="bottom", fontsize=6.4, fontweight="bold")

        ax.set_xticks(x)
        ax.set_xticklabels(["PHISH", "SPAM", "LEGIT"], fontsize=7.5)
        ax.set_ylim(0, 1.15)
        ax.set_title(title, fontweight="bold", fontsize=8.8)
        ax.grid(axis="y", linestyle=":", alpha=0.6)
        ax.set_axisbelow(True)

    if gem:
        ax = axes[2]
        g_pc = gem["agent"]["metrics"]["per_class"]
        g_p = [g_pc[c]["precision"] for c in classes]
        g_r = [g_pc[c]["recall"] for c in classes]
        g_f1 = [g_pc[c]["f1"] for c in classes]
        w3 = 0.25
        ax.bar(x - w3, g_p, w3, color="#85C1E9", edgecolor="#222")
        ax.bar(x, g_r, w3, color="#2E86C1", edgecolor="#222")
        rg = ax.bar(x + w3, g_f1, w3, color="#1B4F72", edgecolor="#222")
        for bar in rg:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + 0.02, f"{h:.2f}",
                    ha="center", va="bottom", fontsize=6.4, fontweight="bold")
        ax.set_xticks(x)
        ax.set_xticklabels(["PHISH", "SPAM", "LEGIT"], fontsize=7.5)
        ax.set_ylim(0, 1.15)
        ax.set_title(f"(c) Agent 2 Gemini (N={gem['split']['evaluated_count']}*)", fontweight="bold", fontsize=8.8)
        ax.grid(axis="y", linestyle=":", alpha=0.6)
        ax.set_axisbelow(True)

    axes[0].set_ylabel("Score")
    handles, lbls = axes[0].get_legend_handles_labels()
    fig.legend(handles, lbls, loc="upper center", ncol=4, frameon=True, fontsize=8, bbox_to_anchor=(0.5, 1.03))
    fig.tight_layout(rect=[0, 0, 1, 0.92], pad=0.35)
    fig.savefig(out_path, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def main() -> None:
    os.makedirs(ASSETS_DIR, exist_ok=True)
    f1 = os.path.join(ASSETS_DIR, "fig1_architecture.png")
    f4 = os.path.join(ASSETS_DIR, "fig4_eval_cm_and_loso.png")
    f5 = os.path.join(ASSETS_DIR, "fig5_per_class_f1.png")
    generate_fig1_architecture(f1)
    generate_fig4_cm_and_loso(f4)
    generate_fig5_per_class(f5)
    print("Generated:", f1, f4, f5)


if __name__ == "__main__":
    main()
