"""Schematic diagram of the SSA-CSA pipeline (Figure 2.1 of the thesis)."""
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "reports", "figures")
os.makedirs(OUT, exist_ok=True)

INK, GREY, ACCENT, AMBER = "#0f172a", "#64748b", "#4f46e5", "#b45309"
fig, ax = plt.subplots(figsize=(11.5, 4.4), dpi=200)
ax.set_xlim(-1, 118)
ax.set_ylim(-3, 46)
ax.axis("off")


def box(x, yc, w, title, lines, edge=GREY, face="white", lw=1.2, ts=9.5, ls=7.6):
    """Draw a box centred vertically at yc, sized to its content."""
    h = 6.5 + 3.2 * len(lines)
    y = yc - h / 2
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.5,rounding_size=1.2",
                                linewidth=lw, edgecolor=edge, facecolor=face))
    ax.text(x + w / 2, y + h - 3.0, title, ha="center", va="center", fontsize=ts, fontweight="bold", color=INK)
    for i, t in enumerate(lines):
        ax.text(x + w / 2, y + h - 6.6 - i * 3.2, t, ha="center", va="center", fontsize=ls, color="#334155")
    return (x, y, w, h)


def arrow(x1, y1, x2, y2, style="-", color=GREY):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=11,
                                 linewidth=1.2, color=color, linestyle=style,
                                 connectionstyle="arc3,rad=0.0"))


box(1, 24, 13, "URL", ["raw string"])
box(17, 24, 20, "Canonicalisation", ["and segmentation", "(Public Suffix List)",
                                     "scheme · sub · domain", "suffix · path · query"])
box(41, 33, 31, "View A: structural (SSA)", ["G1 global lexical (25)", "G2 segment structure (32)",
                                              "G3 Brand-Position Incongruence (13) ★",
                                              "G4 Segment Naturalness (10) ★", "→ LightGBM"],
    edge=AMBER, face="#fffbeb")
box(41, 12, 31, "View B: lexical", ["character 3-5-grams", "feature hashing (2²⁰)",
                                     "→ logistic regression"])
box(76, 24, 18, "Stacking", ["meta-learner on", "out-of-fold predictions"], edge=ACCENT, face="#eef2ff")
box(98, 24, 17, "Decision", ["probability, risk level,", "SHAP contributions,", "evidence map"])
box(17, 6, 20, "CSA ★", ["counterfactual draws", "(training only)"], edge=AMBER, face="#fffbeb")

arrow(14.5, 24, 17.5, 24)
arrow(37.5, 26, 41.5, 31)
arrow(37.5, 21, 41.5, 14)
arrow(72.5, 32, 76.5, 26)
arrow(72.5, 13, 76.5, 22)
arrow(94.5, 24, 98.5, 24)
arrow(27, 11, 27, 16.5, style="--", color=AMBER)

ax.text(57, -2.0, "★ components proposed in this work", ha="center", fontsize=8, color=GREY)
fig.tight_layout()
fig.savefig(os.path.join(OUT, "pipeline.png"), bbox_inches="tight", facecolor="white")
print("saved pipeline.png")
