"""Figure for experiment E15 - false alarms on real pages before and after enriching the legitimate class."""
import json
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = json.load(open(os.path.join(ROOT, "reports", "e15.json")))
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False,
                     "axes.spines.right": False, "figure.dpi": 200})
rows = [("sites_kz", "Sites, Kazakhstan list"), ("sites_ru", "Sites, Russia list"), ("sites_global", "Sites, global list"),
        ("links", "Links on curated pages"), ("unseen_domain", "Domains unseen in training"),
        ("hosting", "Project hosting (github.io ...)")]
c = [R["E14"]["C"]["subsets"][k]["bare"] * 100 for k, _ in rows] + [R["E14"]["C"]["bare"] * 100]
e = [R["E14"]["E"]["subsets"][k]["bare"] * 100 for k, _ in rows] + [R["E14"]["E"]["bare"] * 100]
labels = [n for _, n in rows] + ["All 12 613 links"]
y = np.arange(len(labels))
fig, ax = plt.subplots(figsize=(9.2, 4.8))
h = 0.36
ax.barh(y - h / 2, c, h, color="#a3acbd", label="Trained on the original corpus")
ax.barh(y + h / 2, e, h, color="#4f46e5", label="Trained on the enriched corpus (E15)")
for i, (a, b) in enumerate(zip(c, e)):
    ax.text(a + 1, i - h / 2, f"{a:.1f}", va="center", fontsize=8.5, color="#334155")
    ax.text(b + 1, i + h / 2, f"{b:.1f}", va="center", fontsize=8.5, color="#334155")
ax.set_yticks(y, labels, fontsize=9)
ax.invert_yaxis()
ax.set_xlim(0, 108)
ax.set_xlabel("False alarms of the model on legitimate links from real pages (E14 material), %")
ax.grid(axis="x", alpha=.25)
ax.legend(loc="lower right", fontsize=8.8, frameon=False)
ax.set_title("E15 - the same method retrained with 93 thousand additional legitimate URLs (threshold 0.5, no reputation layer)",
             fontsize=10, loc="left")
fig.tight_layout()
out = os.path.join(ROOT, "reports", "figures", "e15_enriched.png")
fig.savefig(out, bbox_inches="tight", facecolor="white")
print("saved", out)
