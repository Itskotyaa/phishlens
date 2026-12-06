"""Figures for the additional experiments (reports/extra.json)."""
import json
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = json.load(open(os.path.join(ROOT, "reports", "extra.json")))
OUT = os.path.join(ROOT, "reports", "figures")
os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.grid": True, "grid.alpha": .25, "figure.dpi": 200})
ACCENT, GREY, RED = "#4f46e5", "#94a3b8", "#dc2626"


def save(fig, name):
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, name), bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("saved", name)


# 1. reliability diagram
if "E7_calibration" in R:
    c = [b for b in R["E7_calibration"]["reliability"] if b["n"]]
    fig, ax = plt.subplots(figsize=(5.2, 4.6))
    ax.plot([0, 1], [0, 1], ls=":", color=GREY, label="perfect calibration")
    ax.plot([b["conf"] for b in c], [b["freq"] for b in c], "o-", color=ACCENT, label="SSA-CSA")
    for b in c:
        ax.annotate(f'{b["n"]:,}'.replace(",", " "), (b["conf"], b["freq"]),
                    textcoords="offset points", xytext=(4, -10), fontsize=6.5, color=GREY)
    ax.set_xlabel("Predicted probability")
    ax.set_ylabel("Observed share of phishing")
    ax.set_title(f'Reliability diagram (Brier = {R["E7_calibration"]["brier"]:.4f}, '
                 f'ECE = {R["E7_calibration"]["ece"]:.4f})', fontsize=10.5)
    ax.legend(fontsize=8)
    save(fig, "calibration.png")

# 2. number of counterfactual draws
if "E8_copies" in R:
    keys = ["m=0 (no CSA)", "m=1", "m=2", "m=4"]
    keys = [k for k in keys if k in R["E8_copies"]]
    f1 = [R["E8_copies"][k]["f1"] * 100 for k in keys]
    cfr = [R["E8_copies"][k]["cfr"] * 100 for k in keys]
    x = np.arange(len(keys))
    fig, ax = plt.subplots(figsize=(6.4, 4))
    ax.bar(x - 0.2, f1, 0.4, color=ACCENT, label="F1-score, %")
    ax.bar(x + 0.2, cfr, 0.4, color=RED, label="Counterfactual Flip Rate, %")
    for i, (a, b) in enumerate(zip(f1, cfr)):
        ax.text(i - 0.2, a + 0.6, f"{a:.1f}", ha="center", fontsize=8)
        ax.text(i + 0.2, b + 0.6, f"{b:.1f}", ha="center", fontsize=8)
    ax.set_xticks(x, keys)
    ax.set_ylabel("%")
    ax.set_title("Effect of the number of counterfactual draws per training URL", fontsize=10.5)
    ax.legend(fontsize=8)
    save(fig, "csa_copies.png")

# 3. adversarial evasion
if "E9_adversarial" in R:
    e9 = R["E9_adversarial"]
    name_p = "P SSA-CSA (proposed)"
    names = list(e9["attacks"])
    base = e9["baseline_recall"][name_p] * 100
    vals = [e9["attacks"][a][name_p] * 100 for a in names]
    b4 = e9.get("baseline_B4_attacks")
    x = np.arange(len(names))
    fig, ax = plt.subplots(figsize=(9.4, 4.4))
    w = 0.38 if b4 else 0.6
    ax.axhline(base, color=ACCENT, ls="--", lw=1.1, label=f"SSA-CSA, no attack ({base:.1f} %)")
    bars = ax.bar(x - (w / 2 if b4 else 0), vals, w, color=ACCENT, label="SSA-CSA (proposed)")
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v + 0.8, f"{v:.1f}", ha="center", fontsize=7.5)
    if b4:
        bvals = [b4["attacks"][a] * 100 for a in names]
        ax.axhline(b4["baseline_recall"] * 100, color=GREY, ls=":", lw=1.1,
                   label=f'B4 baseline, no attack ({b4["baseline_recall"]*100:.1f} %)')
        bars2 = ax.bar(x + w / 2, bvals, w, color=GREY, label="B4 baseline (no CSA)")
        for b, v in zip(bars2, bvals):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.8, f"{v:.1f}", ha="center", fontsize=7.5)
    ax.set_xticks(x, [n.split(" ", 1)[1] for n in names])
    ax.set_ylabel("Recall on phishing URLs, %")
    ax.set_ylim(0, 108)
    ax.set_title("Recall under label-preserving attacker transformations", fontsize=10.5)
    ax.tick_params(axis="x", rotation=18)
    ax.legend(fontsize=7.5, ncol=4, loc="upper center", bbox_to_anchor=(0.5, -0.30), frameon=False)
    save(fig, "adversarial.png")

# 4. error buckets
if "E10_errors" in R:
    e10 = R["E10_errors"]
    fig, axes = plt.subplots(1, 2, figsize=(13, 4.4))
    for ax, key, title, col in ((axes[0], "fp_buckets", "False positives", "#f59e0b"),
                                (axes[1], "fn_buckets", "False negatives", RED)):
        rows = e10[key][::-1]
        ax.barh([r["bucket"] for r in rows], [r["share"] * 100 for r in rows], color=col)
        for i, r in enumerate(rows):
            ax.text(r["share"] * 100 + 0.5, i, f'{r["share"]*100:.0f} %', va="center", fontsize=8)
        ax.set_xlabel("Share of sampled errors, %")
        ax.set_title(title, fontsize=10.5)
    fig.suptitle("Error analysis of the deployed model (E3 test set)", fontsize=11.5)
    save(fig, "error_buckets.png")

# 5. temporal validation
if "E5_temporal" in R:
    e5 = R["E5_temporal"]
    groups = ["Accuracy", "F1", "ROC-AUC×100", "Recall"]
    prop = [e5["proposed"]["accuracy"] * 100, e5["proposed"]["f1"] * 100,
            e5["proposed"]["roc_auc"] * 100, e5["proposed"]["recall"] * 100]
    base = [e5["baseline_B4"]["accuracy"] * 100, e5["baseline_B4"]["f1"] * 100,
            e5["baseline_B4"]["roc_auc"] * 100, e5["baseline_B4"]["recall"] * 100]
    ref = [e5["E3_model_same_test"]["accuracy"] * 100, e5["E3_model_same_test"]["f1"] * 100,
           e5["E3_model_same_test"]["roc_auc"] * 100, e5["E3_model_same_test"]["recall"] * 100]
    x = np.arange(len(groups))
    fig, ax = plt.subplots(figsize=(8, 4.2))
    ax.bar(x - 0.26, base, 0.26, label="B4 baseline (past data only)", color=GREY)
    ax.bar(x, prop, 0.26, label="SSA-CSA (past data only)", color=ACCENT)
    ax.bar(x + 0.26, ref, 0.26, label="SSA-CSA (current data seen)", color="#a5b4fc")
    ax.set_xticks(x, groups)
    ax.set_ylabel("%")
    ax.set_ylim(0, 118)
    ax.legend(fontsize=8, ncol=3, loc="upper center")
    ax.set_title("Temporal validation: detection of the 2026 phishing feed", fontsize=10.5)
    save(fig, "temporal.png")
