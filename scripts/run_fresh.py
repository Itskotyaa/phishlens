"""
Experiment E13 — external validation on a phishing feed collected after training.

Every phishing URL used elsewhere in this work comes from feeds that existed before the
models were trained.  This experiment takes a feed downloaded afterwards, removes every
URL whose registered domain occurred anywhere in the training split, and measures the
share of the remaining — genuinely new — phishing URLs that each model detects.

A feed of phishing only measures detection (recall); false positives are measured by the
other experiments.  Because a live feed is small, every rate is reported with a 95 %
bootstrap confidence interval.

    python scripts/run_fresh.py feed1.txt [feed2.txt ...] --date 2026-09-27 --source OpenPhish
"""
import argparse
import csv
import json
import os
import sys

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from phishlens.model import SSADetector, prepare_url  # noqa: E402
from phishlens.report import final_verdict  # noqa: E402
from phishlens.reputation import ReputationLayer  # noqa: E402
from phishlens.segmenter import segment  # noqa: E402


def read_feed(path):
    out = []
    with open(path, encoding="utf-8", errors="ignore") as fh:
        rows = list(csv.reader(fh)) if path.endswith(".csv") else [[ln] for ln in fh]
    for r in rows:
        for cell in r:
            c = cell.strip().strip('"')
            if c.lower().startswith(("http://", "https://")) or ("." in c and " " not in c and len(c) > 4
                                                                   and not c.replace(".", "").isdigit()):
                if c.lower().startswith(("http://", "https://")):
                    out.append(c)
                    break
    return out


def regdom(u):
    try:
        return segment(u).registered_domain or ""
    except Exception:
        return ""


def ci(hits, n_boot=2000, seed=7):
    rng = np.random.default_rng(seed)
    hits = np.asarray(hits, dtype=float)
    if len(hits) == 0:
        return [0.0, 0.0]
    boots = rng.choice(hits, size=(n_boot, len(hits)), replace=True).mean(axis=1)
    return [float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("feeds", nargs="+")
    ap.add_argument("--date", required=True, help="download date of the feed")
    ap.add_argument("--source", required=True)
    a = ap.parse_args()

    raw = []
    for f in a.feeds:
        raw += read_feed(f)
    seen, urls = set(), []
    for u in raw:
        if u not in seen:
            seen.add(u)
            urls.append(u)
    prepared = [prepare_url(u) for u in urls]

    corpus = pd.read_csv(os.path.join(ROOT, "data", "corpus.csv.gz"), usecols=["url", "split"])
    train_dom = {regdom(prepare_url(u)) for u in corpus.loc[corpus.split == "train", "url"]}
    all_urls = set(corpus.url)
    doms = [regdom(u) for u in prepared]
    in_corpus = np.array([u in all_urls or p in all_urls for u, p in zip(urls, prepared)])
    new_dom = np.array([d not in train_dom for d in doms])
    keep = np.where(new_dom)[0]

    P = SSADetector.load(os.path.join(ROOT, "models", "ssa_csa"))
    B4 = SSADetector.load(os.path.join(ROOT, "models", "extra_b4"))
    rep = ReputationLayer.load(os.path.join(ROOT, "models", "reputation.json"))

    pP, zs, zn = P.components(prepared, prepared=True)
    pB = B4.predict_proba(prepared)
    preds = {"P SSA-CSA (proposed)": pP >= 0.5, "B4 LightGBM (no CSA)": pB >= 0.5}
    preds["R SSA-CSA + reputation layer"] = np.array(
        [final_verdict(float(p), rep.check(u))["verdict"] == "Phishing" for p, u in zip(pP, prepared)])

    # the neural models and the hybrid, when their weights are available
    try:
        import torch
        from run_charcnn import CharCNN, encode
        X = encode(prepared).long()
        zc = {}
        for v in ("D1", "D2"):
            p = os.path.join(ROOT, "models", f"charcnn_{v}.pt")
            if os.path.exists(p):
                m = CharCNN()
                m.load_state_dict(torch.load(p, weights_only=False))
                m.eval()
                with torch.no_grad():
                    zc[v] = m(X).numpy()
        if "D1" in zc:
            preds["D1 char-CNN"] = zc["D1"] > 0
        if "D2" in zc:
            preds["D2 char-CNN + CSA"] = zc["D2"] > 0
        hp = os.path.join(ROOT, "reports", "hybrid.json")
        if "D2" in zc and os.path.exists(hp):
            w = json.load(open(hp))["models"]["H SSA-CSA + D2 (hybrid)"]["weights"]
            preds["H SSA-CSA + D2 (hybrid)"] = (w["w_struct"] * zs + w["w_ngram"] * zn
                                                + w["w_cnn"] * zc["D2"] + w["b"]) > 0
    except ImportError:
        pass

    res = {"source": a.source, "date": a.date, "n_feed": len(raw), "n_unique": len(urls),
           "n_exact_in_corpus": int(in_corpus.sum()),
           "n_domain_seen_in_training": int((~new_dom).sum()),
           "n_evaluated": int(len(keep)), "models": {}}
    for name, hit in preds.items():
        h = hit[keep]
        res["models"][name] = {"recall": float(h.mean()) if len(h) else 0.0, "ci95": ci(h),
                               "detected": int(h.sum()),
                               "recall_all_unique": float(hit.mean())}
    # paired comparison with the proposed method on the same URLs (exact McNemar test)
    from scipy.stats import binomtest
    ref = preds["P SSA-CSA (proposed)"][keep]
    for name, hit in preds.items():
        if name.startswith("P "):
            continue
        h = hit[keep]
        b = int((ref & ~h).sum())          # proposed detects, the other misses
        c = int((~ref & h).sum())          # the other detects, proposed misses
        pv = binomtest(b, b + c, 0.5).pvalue if b + c else 1.0
        res["models"][name]["vs_proposed"] = {"only_proposed": b, "only_this": c, "mcnemar_exact_p": float(pv)}
    missed = [urls[i] for i in keep if not preds["P SSA-CSA (proposed)"][i]]
    res["missed_by_proposed_examples"] = missed[:25]
    out = os.path.join(ROOT, "reports", "fresh.json")
    json.dump(res, open(out, "w"), indent=1)

    print(f"{a.source}, {a.date}: {len(raw)} lines, {len(urls)} unique URLs")
    print(f"  exact URL already in corpus: {res['n_exact_in_corpus']}")
    print(f"  domain seen in training:     {res['n_domain_seen_in_training']}")
    print(f"  evaluated (new domains):     {res['n_evaluated']}\n")
    for k, v in res["models"].items():
        lo, hi = v["ci95"]
        cmp = v.get("vs_proposed")
        extra = (f"   vs P: {cmp['only_proposed']}/{cmp['only_this']}, p = {cmp['mcnemar_exact_p']:.2g}" if cmp else "")
        print(f"  {k:38s} recall {v['recall']*100:6.2f} %  [{lo*100:5.1f}–{hi*100:5.1f}]   "
              f"({v['detected']}/{res['n_evaluated']}){extra}")
    print("\nsaved", out)


if __name__ == "__main__":
    main()
