"""Export the result tables of reports/results.json as CSV files for the thesis."""
import csv
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = json.load(open(os.path.join(ROOT, "reports", "results.json")))
OUT = os.path.join(ROOT, "reports", "tables")
os.makedirs(OUT, exist_ok=True)
COLS = ["accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc", "fpr", "fnr", "mcc",
        "cfr", "cfr_scheme", "cfr_www", "cfr_path", "tp", "fp", "tn", "fn", "n"]

for block, data in R.items():
    if not isinstance(data, dict) or "tests" not in data:
        continue
    for tname, t in data["tests"].items():
        with open(os.path.join(OUT, f"{tname}.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["model"] + COLS)
            for m, v in t["models"].items():
                w.writerow([m] + [v.get(c, "") for c in COLS])
        if t.get("per_source"):
            with open(os.path.join(OUT, f"{tname}_per_source.csv"), "w", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["source", "model"] + COLS)
                for s, models in t["per_source"].items():
                    for m, v in models.items():
                        w.writerow([s, m] + [v.get(c, "") for c in COLS])
        if t.get("brand_subset"):
            with open(os.path.join(OUT, f"{tname}_brand_subset.csv"), "w", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["model"] + COLS)
                for m, v in t["brand_subset"]["models"].items():
                    w.writerow([m] + [v.get(c, "") for c in COLS])

with open(os.path.join(OUT, "corpus.csv"), "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["source", "label", "split", "n"])
    for c in R["corpus"]["by_source"]:
        w.writerow([c["source"], c["label"], c["split"], c["n"]])

# ---- additional experiments (reports/extra.json)
extra_path = os.path.join(ROOT, "reports", "extra.json")
if os.path.exists(extra_path):
    E = json.load(open(extra_path))
    if "E5_temporal" in E:
        with open(os.path.join(OUT, "E5_temporal.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["model"] + COLS)
            for k in ("baseline_B4", "proposed", "E3_model_same_test"):
                w.writerow([k] + [E["E5_temporal"][k].get(c, "") for c in COLS])
    if "E6_significance" in E:
        with open(os.path.join(OUT, "E6_significance.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["model", "metric", "mean", "ci_low", "ci_high"])
            for m, d in E["E6_significance"]["ci"].items():
                for metric, (mu, lo, hi) in d.items():
                    w.writerow([m, metric, mu, lo, hi])
            w.writerow([])
            w.writerow(["comparison", "b", "c", "chi2", "p_value"])
            for m, d in E["E6_significance"]["mcnemar"].items():
                w.writerow([m, d["b"], d["c"], d["chi2"], d["p_value"]])
    if "E7_calibration" in E:
        with open(os.path.join(OUT, "E7_calibration.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["operating_point"] + COLS)
            for k in ("threshold_default", "threshold_fpr1", "threshold_fpr05"):
                w.writerow([k] + [E["E7_calibration"][k].get(c, "") for c in COLS])
            w.writerow([])
            w.writerow(["bin_centre", "n", "mean_confidence", "observed_frequency"])
            for b in E["E7_calibration"]["reliability"]:
                w.writerow([b["bin"], b["n"], b["conf"], b["freq"]])
    if "E8_copies" in E:
        with open(os.path.join(OUT, "E8_copies.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["configuration"] + COLS + ["cfr"])
            for k, v in E["E8_copies"].items():
                w.writerow([k] + [v.get(c, "") for c in COLS] + [v.get("cfr", "")])
    if "E9_adversarial" in E:
        with open(os.path.join(OUT, "E9_adversarial.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            e9 = E["E9_adversarial"]
            b4 = e9.get("baseline_B4_attacks", {})
            w.writerow(["transformation", "share_changed", "recall_SSA_CSA", "recall_B4"])
            w.writerow(["(no attack)", "", e9["baseline_recall"]["P SSA-CSA (proposed)"],
                        b4.get("baseline_recall", "")])
            for a, row in e9["attacks"].items():
                w.writerow([a, row["changed_share"], row["P SSA-CSA (proposed)"],
                            b4.get("attacks", {}).get(a, "")])
    if "E10_errors" in E:
        with open(os.path.join(OUT, "E10_errors.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["error_type", "bucket", "n", "share", "example_url", "example_probability"])
            for key, label in (("fp_buckets", "false positive"), ("fn_buckets", "false negative")):
                for b in E["E10_errors"][key]:
                    ex = b["examples"][0] if b["examples"] else {"url": "", "p": ""}
                    w.writerow([label, b["bucket"], b["n"], b["share"], ex["url"], ex["p"]])

DL_PATH = os.path.join(ROOT, "reports", "dl.json")
if os.path.exists(DL_PATH):
    D = json.load(open(DL_PATH))
    comp = R["B_composite"]["tests"]["E3_composite"]["models"]
    with open(os.path.join(OUT, "E11_deep_baseline.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        cols = ["accuracy", "precision", "recall", "f1", "roc_auc", "fpr",
                "cfr", "cfr_scheme", "cfr_www", "cfr_path"]
        w.writerow(["model"] + cols + ["inference_ms_per_url", "parameters"])
        for name, key in (("B4 LightGBM-G1G2", None), ("P SSA-CSA (proposed)", None),
                          ("D1 char-CNN", "D1"), ("D2 char-CNN + CSA", "D2")):
            row = D.get(key) if key else comp.get(name)
            if not row:
                continue
            w.writerow([name] + [row.get(c, "") for c in cols]
                       + [row.get("inference_ms_per_url", ""), row.get("parameters", "")])

for name, fn in (("hybrid.json", "E12_hybrid.csv"), ("fresh.json", "E13_fresh_feed.csv")):
    path = os.path.join(ROOT, "reports", name)
    if not os.path.exists(path):
        continue
    J = json.load(open(path))
    with open(os.path.join(OUT, fn), "w", newline="") as fh:
        w = csv.writer(fh)
        if name == "hybrid.json":
            cols = ["accuracy", "precision", "recall", "f1", "roc_auc", "fpr", "cfr", "cfr_scheme", "cfr_www", "cfr_path"]
            w.writerow(["model"] + cols + ["w_struct", "w_ngram", "w_cnn"])
            for m, v in J["models"].items():
                wt = v.get("weights", {})
                w.writerow([m] + [v.get(c, "") for c in cols] + [wt.get("w_struct", ""), wt.get("w_ngram", ""),
                                                               wt.get("w_cnn", "")])
        else:
            w.writerow(["model", "detected", "evaluated", "recall", "ci95_low", "ci95_high", "only_proposed",
                        "only_this", "mcnemar_exact_p"])
            for m, v in J["models"].items():
                c = v.get("vs_proposed", {})
                w.writerow([m, v["detected"], J["n_evaluated"], v["recall"], v["ci95"][0], v["ci95"][1],
                            c.get("only_proposed", ""), c.get("only_this", ""), c.get("mcnemar_exact_p", "")])

rp = os.path.join(ROOT, "reports", "realpages.json")
if os.path.exists(rp):
    J = json.load(open(rp))
    short = {"P SSA-CSA (proposed)": "P", "R SSA-CSA + reputation layer": "R", "B4 LightGBM (no CSA)": "B4",
             "B4 trained on PhiUSIIL (E1)": "B4 (PhiUSIIL)", "D1 char-CNN": "D1", "D2 char-CNN + CSA": "D2"}
    with open(os.path.join(OUT, "E14_real_pages.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        models = list(J["models"])
        w.writerow(["subset", "n"] + [short.get(m, m) + " FPR %" for m in models])
        for sname, d in J["subsets"].items():
            w.writerow([sname, d[models[0]]["n"]] + [round(d[m]["fpr"] * 100, 2) for m in models])
        w.writerow(["red label of the extension (R, p >= 0.85), all links", J["visible_label_R_085"]["all"]["n"],
                    "", round(J["visible_label_R_085"]["all"]["fpr"] * 100, 2)] + [""] * (len(models) - 2))

e15 = os.path.join(ROOT, "reports", "e15.json")
if os.path.exists(e15):
    J = json.load(open(e15))
    with open(os.path.join(OUT, "E15_enriched_corpus.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["evaluation", "unified corpus", "enriched corpus"])
        for k in ("accuracy", "precision", "recall", "f1", "fpr", "roc_auc"):
            w.writerow(["E3 " + k, round(J["E3"]["C"][k] * 100, 2), round(J["E3"]["E"][k] * 100, 2)])
        for k in ("all", "scheme", "www", "path"):
            w.writerow(["CFR " + k, round(J["CFR"]["C"][k] * 100, 2), round(J["CFR"]["E"][k] * 100, 2)])
        for s, v in J["new_legit_test"].items():
            w.writerow([f"FPR on added material ({s}, n={v['n']})", round(v["C"] * 100, 2), round(v["E"] * 100, 2)])
        w.writerow(["E13 recall", round(J["E13"]["C"]["recall"] * 100, 2), round(J["E13"]["E"]["recall"] * 100, 2)])
        w.writerow(["E14 false alarms, model", round(J["E14"]["C"]["bare"] * 100, 2), round(J["E14"]["E"]["bare"] * 100, 2)])
        w.writerow(["E14 false alarms, with reputation", round(J["E14"]["C"]["rep"] * 100, 2), round(J["E14"]["E"]["rep"] * 100, 2)])
        for s, v in J["E14"]["C"]["subsets"].items():
            w.writerow([f"E14 {s} (n={v['n']})", round(v["bare"] * 100, 2), round(J["E14"]["E"]["subsets"][s]["bare"] * 100, 2)])
        w.writerow(["phishing on project hosting, E3 recall", round(J["hosting_phishing"]["C"] * 100, 2),
                    round(J["hosting_phishing"]["E"] * 100, 2)])

with open(os.path.join(OUT, "feature_importance_deployed.csv"), "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["feature", "gain"])
    w.writerows(R["B_composite"]["feature_importance"])
print("tables written to", OUT)
