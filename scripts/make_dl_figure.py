"""Figure for experiment E11: the deep-learning baseline against the proposed method."""
import json
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "reports", "figures")
os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.grid": True, "grid.alpha": .25,
                     "figure.dpi": 200})
ACCENT, GREY, RED, AMBER = "#4f46e5", "#94a3b8", "#dc2626", "#b45309"

dl = json.load(open(os.path.join(ROOT, "reports", "dl.json")))
res = json.load(open(os.path.join(ROOT, "reports", "results.json")))


def e3(name):
    """A row of experiment E3 (the unified corpus) by model name."""
    rows = res["B_composite"]["tests"]["E3_composite"]["models"]
    for k, v in rows.items():
        if name.lower() in k.lower():
            return v
    raise KeyError(name)


P = e3("P SSA-CSA (proposed)")
B4 = e3("B4 LightGBM")

models = [
    ("B4 LightGBM\n(no CSA)", B4, GREY),
    ("D1 char-CNN\n(no CSA)", dl["D1"], AMBER),
    ("D2 char-CNN\n+ CSA", dl.get("D2"), "#7c8cf8"),
    ("P SSA-CSA\n(proposed)", P, ACCENT),
]
models = [(n, m, c) for n, m, c in models if m]

fig, axes = plt.subplots(1, 2, figsize=(11.6, 4.3))
x = np.arange(len(models))

acc = [m["accuracy"] * 100 for _, m, _ in models]
f1 = [m["f1"] * 100 for _, m, _ in models]
axes[0].bar(x - 0.2, acc, 0.4, color=[c for _, _, c in models], label="Accuracy, %")
axes[0].bar(x + 0.2, f1, 0.4, color=[c for _, _, c in models], alpha=.55, label="F1-score, %")
for i, (a, b) in enumerate(zip(acc, f1)):
    axes[0].text(i - 0.2, a + 0.4, f"{a:.2f}", ha="center", fontsize=8)
    axes[0].text(i + 0.2, b + 0.4, f"{b:.2f}", ha="center", fontsize=8)
axes[0].set_xticks(x, [n for n, _, _ in models], fontsize=8.5)
axes[0].set_ylim(85, 100)
axes[0].set_ylabel("%")
axes[0].set_title("Quality on the unified corpus", fontsize=10.5)
axes[0].legend(fontsize=8)

cfr = [m["cfr"] * 100 for _, m, _ in models]
bars = axes[1].bar(x, cfr, 0.55, color=[c for _, _, c in models])
for b, v in zip(bars, cfr):
    axes[1].text(b.get_x() + b.get_width() / 2, v + 0.8, f"{v:.1f}", ha="center", fontsize=8.5)
axes[1].set_xticks(x, [n for n, _, _ in models], fontsize=8.5)
axes[1].set_ylabel("Counterfactual Flip Rate, %")
axes[1].set_ylim(0, max(cfr) * 1.25)
axes[1].set_title("Dependence on non-causal attributes (lower is better)", fontsize=10.5)

fig.suptitle("Experiment E11: the deep-learning baseline and the effect of CSA on it", fontsize=11.5)
fig.tight_layout()
fig.savefig(os.path.join(OUT, "deep_baseline.png"), bbox_inches="tight", facecolor="white")
print("saved deep_baseline.png")
