"""Compose 300-DPI multi-panel UI screenshot sheets (Figures 2 & 3) for Project Synopsis.

Each sheet arranges 6 verified synthetic-only localhost screenshots into a clean
2x3 grid with (a)-(f) labels, subtle panel borders, and compact dimensions sized
to keep the full synopsis within 18-19 A4 pages.
"""
import os
from typing import List, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from PIL import Image

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "DejaVu Serif"],
})

SHOTS_DIR_BASE = r"C:\Users\Gbn84\.gemini\antigravity\brain\fad40992-a4cc-43e0-8513-348afa845dd9\browser_sandbox\screenshots"
SHOTS_DIR_3AGENT = r"C:\Users\Gbn84\.gemini\antigravity\brain\d6500052-e7b5-4c13-a1e3-acc6c591a22a\browser_sandbox\screenshots"
ASSETS_DIR = os.path.join("docs", "report", "assets")


def compose_sheet(panels: List[Tuple[str, str]], out_path: str) -> None:
    fig, axes = plt.subplots(2, 3, figsize=(7.2, 3.65), dpi=300)
    for ax, (img_path, label) in zip(axes.flat, panels):
        img = Image.open(img_path).convert("RGB")
        ax.imshow(img)
        ax.set_xticks([])
        ax.set_yticks([])
        for spine in ax.spines.values():
            spine.set_edgecolor("#8A94A6")
            spine.set_linewidth(0.75)
        ax.set_xlabel(label, fontsize=7.8, fontweight="bold", labelpad=3, color="#111111")

    fig.tight_layout(pad=0.35, h_pad=0.45, w_pad=0.25)
    fig.savefig(out_path, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def main() -> None:
    os.makedirs(ASSETS_DIR, exist_ok=True)

    fig2_panels = [
        (os.path.join(SHOTS_DIR_3AGENT, "step_54_shot_1_overview_3agents.png"), "(a) Overview Dashboard"),
        (os.path.join(SHOTS_DIR_BASE, "step_7_shot_1_ui_02_new_analysis.png"), "(b) New Analysis (.eml / Paste)"),
        (os.path.join(SHOTS_DIR_3AGENT, "step_29_shot_1_detail_verdict_3agents.png"), "(c) Full 3-Agent Verdict (98/100)"),
        (os.path.join(SHOTS_DIR_3AGENT, "step_90_shot_1_detail_agent_cards_3online.png"), "(d) All 3 Agents Online & Resident"),
        (os.path.join(SHOTS_DIR_3AGENT, "step_35_shot_1_detail_debate_3agents.png"), "(e) Two-Round Debate (3 Exchanges)"),
        (os.path.join(SHOTS_DIR_BASE, "step_23_shot_1_ui_05_detail_evidence.png"), "(f) Evidence & Defanged URLs"),
    ]
    fig3_panels = [
        (os.path.join(SHOTS_DIR_BASE, "step_25_shot_1_ui_06_relay_check.png"), "(a) Email Relay Trace & Hops"),
        (os.path.join(SHOTS_DIR_BASE, "step_29_shot_1_ui_06_detail_relay_map.png"), "(b) Offline GeoIP Network Map"),
        (os.path.join(SHOTS_DIR_3AGENT, "step_72_shot_1_detail_prompt_injection_3agents.png"), "(c) Prompt-Injection Shield (3 Agents)"),
        (os.path.join(SHOTS_DIR_BASE, "step_50_shot_1_ui_08_cases.png"), "(d) Cases, Correlation & Export"),
        (os.path.join(SHOTS_DIR_3AGENT, "step_33_shot_1_detail_risk_signals.png"), "(e) Risk Indicator & Signals (98/100)"),
        (os.path.join(SHOTS_DIR_BASE, "step_44_shot_1_ui_10_status_eval.png"), "(f) Offline Evaluation Panel"),
    ]

    p2 = os.path.join(ASSETS_DIR, "fig2_ui_workflow.png")
    p3 = os.path.join(ASSETS_DIR, "fig3_ui_forensics.png")
    compose_sheet(fig2_panels, p2)
    compose_sheet(fig3_panels, p3)
    print("Composed:", p2, p3)


if __name__ == "__main__":
    main()
