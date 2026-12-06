"""Figure for experiment E14 - false alarms on legitimate links from real web pages."""
import json
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F = json.load(open(os.path.join(ROOT, "reports", "realpages.json")))
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False,
                     "axes.spines.right": False, "figure.dpi": 200})
ACCENT, MUTED, INK = "#4f46e5", "#a3acbd", "#334155"

fig, (a1, a2) = plt.subplots(1, 2, figsize=(11.6, 4.4), gridspec_kw={"width_ratios": [1, 1.05], "wspace": 0.55})

# left: every model on the same 12.6 thousand links (the extension's scope), 95 % intervals
order = [("B4 trained on PhiUSIIL (E1)", "B4 trained on PhiUSIIL\n(the E1 setting)"),
         ("B4 LightGBM (no CSA)", "B4 LightGBM (no CSA)"),
         ("D1 char-CNN", "D1 char-CNN (no CSA)"),
         ("D2 char-CNN + CSA", "D2 char-CNN + CSA"),
         ("P SSA-CSA (proposed)", "P SSA-CSA (proposed)"),
         ("R SSA-CSA + reputation layer", "R SSA-CSA + reputation\n(deployed)")]
order = [o for o in order if o[0] in F["models"]]
vals = [F["models"][k]["fpr"] * 100 for k, _ in order]
err = [[v - F["models"][k]["ci95"][0] * 100 for (k, _), v in zip(order, vals)],
       [F["models"][k]["ci95"][1] * 100 - v for (k, _), v in zip(order, vals)]]
cols = [ACCENT if k.startswith(("P ", "R ")) else MUTED for k, _ in order]
y = range(len(order))
a1.barh(y, vals, 0.6, color=cols, xerr=err, capsize=3, ecolor=INK)
for i, v in enumerate(vals):
    a1.text(v + err[1][i] + 1.5, i, f"{v:.1f} %", va="center", fontsize=9, color=INK)
a1.set_yticks(list(y), [n for _, n in order], fontsize=8.8)
a1.set_xlim(0, 100)
a1.set_xlabel("False alarms on legitimate links, %")
a1.set_title("All models, " + f"{F['n_checked']:,}".replace(",", " ") + " links checked", fontsize=10, loc="left")
a1.grid(axis="x", alpha=.25)

# right: the deployed configuration by kind of material, any alarm vs the visible red label
S = F["subsets"]
V = {k: v for k, v in F["visible_label_R_085"].items()}
rows = [("sites: Kazakhstan list", "Sites, Kazakhstan list"),
        ("sites: Russia list", "Sites, Russia list"),
        ("sites: global list", "Sites, global list"),
        ("links on pages (external)", "Links on curated pages"),
        ("all except user-content / project hosting", "All, except project hosting"),
        ("user-content / project hosting", "Project hosting\n(github.io, vercel.app ...)")]
vals = [S[k]["R SSA-CSA + reputation layer"]["fpr"] * 100 for k, _ in rows]
ns = [S[k]["R SSA-CSA + reputation layer"]["n"] for k, _ in rows]
y = range(len(rows))
a2.barh(y, vals, 0.6, color=ACCENT)
for i, (v, n) in enumerate(zip(vals, ns)):
    a2.text(v + 1.5, i, f"{v:.1f} %  (n = {n:,})".replace(",", " "), va="center", fontsize=8.8, color=INK)
a2.set_yticks(list(y), [n for _, n in rows], fontsize=8.8)
a2.invert_yaxis()
a2.set_xlim(0, 130)
a2.set_xticks([0, 25, 50, 75, 100])
a2.set_xlabel("False alarms of the deployed configuration R, %")
a2.set_title("By kind of material", fontsize=10, loc="left")
a2.grid(axis="x", alpha=.25)
a1.invert_yaxis()
fig.suptitle("E14 - false alarms on legitimate links taken from real web pages (decision threshold 0.5)",
             fontsize=11, x=0.02, ha="left")
out = os.path.join(ROOT, "reports", "figures", "real_pages.png")
fig.savefig(out, bbox_inches="tight", facecolor="white")
print("saved", out)
