"""Figure for experiment E13: detection of a fresh phishing feed, with 95 % intervals."""
import json
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F = json.load(open(os.path.join(ROOT, "reports", "fresh.json")))
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.grid": True, "grid.alpha": .25, "figure.dpi": 200})

order = [("B4 LightGBM (no CSA)", "B4 LightGBM\n(no CSA)", "#94a3b8"),
         ("D1 char-CNN", "D1 char-CNN\n(no CSA)", "#b45309"),
         ("D2 char-CNN + CSA", "D2 char-CNN\n+ CSA", "#7c8cf8"),
         ("H SSA-CSA + D2 (hybrid)", "H hybrid\nSSA-CSA + D2", "#a5b4fc"),
         ("P SSA-CSA (proposed)", "P SSA-CSA\n(proposed)", "#4f46e5")]
order = [o for o in order if o[0] in F["models"]]
vals = [F["models"][k]["recall"] * 100 for k, _, _ in order]
lo = [v - F["models"][k]["ci95"][0] * 100 for (k, _, _), v in zip(order, vals)]
hi = [F["models"][k]["ci95"][1] * 100 - v for (k, _, _), v in zip(order, vals)]

fig, ax = plt.subplots(figsize=(8.6, 4.2))
x = range(len(order))
ax.bar(x, vals, 0.6, color=[c for _, _, c in order], yerr=[lo, hi], capsize=5, ecolor="#334155")
for i, v in enumerate(vals):
    ax.text(i, v + hi[i] + 0.8, f"{v:.1f}", ha="center", fontsize=9)
ax.set_xticks(list(x), [n for _, n, _ in order], fontsize=8.5)
ax.set_ylim(70, 102)
ax.set_ylabel("Recall on new phishing URLs, %")
ax.set_title(f"E13: {F['source']} feed of {F['date']}: {F['n_evaluated']} URLs on domains never seen in "
             f"training (95 % bootstrap intervals)", fontsize=10)
fig.tight_layout()
out = os.path.join(ROOT, "reports", "figures", "fresh_feed.png")
fig.savefig(out, bbox_inches="tight", facecolor="white")
print("saved", out)
