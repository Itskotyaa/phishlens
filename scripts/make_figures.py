"""Create publication-quality figures (PNG, 200 dpi) from reports/results.json."""
import json
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from phishlens.features import FEATURE_LABELS  # noqa: E402

SRC = os.path.join(ROOT, "reports", sys.argv[1] if len(sys.argv) > 1 else "results.json")
OUT = os.path.join(ROOT, "reports", "figures")
os.makedirs(OUT, exist_ok=True)
R = json.load(open(SRC))

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.grid": True, "grid.alpha": .25, "figure.dpi": 200})
COL = {"B1 Lexical-RF": "#94a3b8", "B2 Lexical-LR": "#cbd5e1", "B3 CharNgram-LR": "#0ea5e9",
       "B4 LightGBM-G1G2": "#64748b", "A1 w/o CSA": "#f59e0b", "P SSA-CSA (proposed)": "#4f46e5"}
SHORT = {"B1 Lexical-RF": "B1 RF", "B2 Lexical-LR": "B2 LR", "B3 CharNgram-LR": "B3 n-gram",
         "B4 LightGBM-G1G2": "B4 LGBM", "P SSA-CSA (proposed)": "SSA-CSA", "A1 w/o CSA": "−CSA",
         "A2 w/o G3 (BPI)": "−BPI", "A3 w/o G4 (naturalness)": "−SNM", "A4 structural view only": "struct only",
         "A5 n-gram view only": "n-gram only", "R SSA-CSA + reputation layer": "SSA-CSA+rep."}
EXPS = [("A_phiusiil_train", "E1_in_distribution", "E1 · in-distribution (PhiUSIIL)"),
        ("A_phiusiil_train", "E2_cross_dataset", "E2 · cross-dataset"),
        ("B_composite", "E3_composite", "E3 · composite corpus"),
        ("C_unseen_sources", "E4_unseen_sources", "E4 · unseen sources")]


def save(fig, name):
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, name), bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("saved", name)


# 1. ROC curves
fig, axes = plt.subplots(1, 4, figsize=(16, 4.2))
for ax, (blk, t, title) in zip(axes, EXPS):
    roc = R[blk]["tests"][t]["roc"]
    mods = R[blk]["tests"][t]["models"]
    for m, (fpr, tpr) in roc.items():
        lw = 2.6 if m.startswith("P ") else 1.4
        ax.plot(fpr, tpr, color=COL.get(m, "#999"), lw=lw, label=f"{SHORT[m]} ({mods[m]['roc_auc']:.3f})")
    ax.plot([0, 1], [0, 1], ls=":", color="#cbd5e1")
    ax.set_title(title, fontsize=11)
    ax.set_xlabel("False positive rate")
    ax.set_ylabel("True positive rate")
    ax.legend(fontsize=7.5, loc="lower right", title="ROC-AUC", title_fontsize=8)
save(fig, "roc_curves.png")

# 2. Accuracy vs Counterfactual Flip Rate (E1)
fig, axes = plt.subplots(1, 2, figsize=(12, 4.4))
for ax, (blk, t, title) in zip(axes, [EXPS[0], EXPS[2]]):
    mods = R[blk]["tests"][t]["models"]
    for m, v in mods.items():
        if m.startswith("R "):
            continue
        c = COL.get(m, "#a78bfa")
        ax.scatter(v["cfr"] * 100, v["accuracy"] * 100, s=120 if m.startswith("P ") else 60, color=c,
                   edgecolor="black" if m.startswith("P ") else "none", zorder=3)
        ax.annotate(SHORT[m], (v["cfr"] * 100, v["accuracy"] * 100), textcoords="offset points",
                    xytext=(6, 4), fontsize=8)
    ax.set_xlabel("Counterfactual Flip Rate, % (lower = more robust)")
    ax.set_ylabel("Accuracy on original test set, %")
    ax.set_title(title, fontsize=11)
save(fig, "accuracy_vs_cfr.png")

# 3. Accuracy on original vs counterfactual test set
fig, ax = plt.subplots(figsize=(10, 4.2))
mods = R["A_phiusiil_train"]["tests"]["E1_in_distribution"]["models"]
names = [m for m in mods if not m.startswith("R ")]
x = np.arange(len(names))
ax.bar(x - 0.2, [mods[m]["accuracy"] * 100 for m in names], 0.4, label="original test URLs", color="#94a3b8")
ax.bar(x + 0.2, [mods[m]["cf_accuracy"] * 100 for m in names], 0.4, label="counterfactual twins", color="#4f46e5")
ax.set_xticks(x, [SHORT[m] for m in names], rotation=30, ha="right")
ax.set_ylabel("Accuracy, %")
ax.set_ylim(0, 105)
ax.legend()
ax.set_title("E1 · PhiUSIIL: accuracy before and after non-causal interventions", fontsize=11)
save(fig, "counterfactual_accuracy.png")

# 4. Feature importance with / without CSA (PhiUSIIL training)
fig, axes = plt.subplots(1, 2, figsize=(13, 5.2))
for ax, key, title in [(axes[0], "feature_importance_no_csa", "Trained without CSA"),
                       (axes[1], "feature_importance", "Trained with CSA (proposed)")]:
    imp = R["A_phiusiil_train"][key][:15]
    tot = sum(v for _, v in R["A_phiusiil_train"][key])
    names = [FEATURE_LABELS.get(n, n) for n, _ in imp][::-1]
    vals = [v / tot * 100 for _, v in imp][::-1]
    colors = ["#dc2626" if n in ("is_https", "has_scheme_www") else "#4f46e5" for n, _ in imp][::-1]
    ax.barh(names, vals, color=colors)
    ax.set_xlabel("Share of total gain, %")
    ax.set_title(title, fontsize=11)
fig.suptitle("PhiUSIIL: top-15 LightGBM features (red = shortcut attributes)", fontsize=12)
save(fig, "feature_importance_csa.png")

# 5. Feature importance of the deployed model (composite), by group
imp = R["B_composite"]["feature_importance"]
tot = sum(v for _, v in imp)
fig, ax = plt.subplots(figsize=(8, 6.5))
top = imp[:20][::-1]
grp_col = {"bpi_": "#f59e0b", "kw_": "#f59e0b", "snm_": "#10b981", "skel_": "#10b981"}
cols = [next((c for p, c in grp_col.items() if n.startswith(p)), "#6366f1") for n, _ in top]
ax.barh([FEATURE_LABELS.get(n, n) for n, _ in top], [v / tot * 100 for _, v in top], color=cols)
ax.set_xlabel("Share of total gain, %")
ax.set_title("Deployed model (E3): top-20 features\norange = BPI group, green = naturalness group", fontsize=11)
save(fig, "feature_importance_deployed.png")

# 6. Ablation (E3 and E4)
fig, axes = plt.subplots(1, 2, figsize=(12, 4.2))
for ax, (blk, t, title) in zip(axes, [EXPS[2], EXPS[3]]):
    mods = R[blk]["tests"][t]["models"]
    order = ["P SSA-CSA (proposed)", "A1 w/o CSA", "A2 w/o G3 (BPI)", "A3 w/o G4 (naturalness)",
             "A4 structural view only", "A5 n-gram view only"]
    f1 = [mods[m]["f1"] * 100 for m in order]
    ax.bar([SHORT[m] for m in order], f1, color=["#4f46e5"] + ["#a5b4fc"] * 5)
    lo = min(f1) - 3
    ax.set_ylim(max(lo, 0), 100)
    for i, v in enumerate(f1):
        ax.text(i, v + 0.2, f"{v:.2f}", ha="center", fontsize=8)
    ax.set_ylabel("F1-score, %")
    ax.set_title("Ablation · " + title, fontsize=11)
    ax.tick_params(axis="x", rotation=20)
save(fig, "ablation.png")

# 7. Per-source accuracy (E3)
ps = R["B_composite"]["tests"]["E3_composite"]["per_source"]
srcs = list(ps)
mods = ["B1 Lexical-RF", "B3 CharNgram-LR", "B4 LightGBM-G1G2", "A1 w/o CSA", "P SSA-CSA (proposed)"]
fig, ax = plt.subplots(figsize=(13, 4.4))
w = 0.16
for i, m in enumerate(mods):
    ax.bar(np.arange(len(srcs)) + (i - 2) * w, [ps[s][m]["accuracy"] * 100 for s in srcs], w,
           label=SHORT[m], color=COL[m])
ax.set_xticks(np.arange(len(srcs)), srcs, fontsize=9)
ax.set_ylabel("Accuracy, %")
ax.set_ylim(60, 100.5)
ax.legend(ncol=5, fontsize=8, loc="upper center", bbox_to_anchor=(0.5, -0.1))
ax.set_title("E3 · accuracy per data source (test domains)", fontsize=11)
save(fig, "per_source.png")

# 8. Dataset composition
comp = R["corpus"]["by_source"]
srcs = sorted({c["source"] for c in comp})
fig, ax = plt.subplots(figsize=(9, 3.6))
for split, color in [("train", "#6366f1"), ("test", "#f59e0b")]:
    vals = [sum(c["n"] for c in comp if c["source"] == s and c["split"] == split) for s in srcs]
    left = [sum(c["n"] for c in comp if c["source"] == s and c["split"] == "train") if split == "test" else 0 for s in srcs]
    ax.barh(srcs, vals, left=left, color=color, label=split)
ax.set_xlabel("Number of URLs")
ax.legend()
ax.set_title("Unified corpus by source and domain-grouped split", fontsize=11)
save(fig, "dataset.png")
