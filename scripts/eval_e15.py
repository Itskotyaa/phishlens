"""
E15 evaluation: control model (original corpus) against the model trained on the enriched
corpus, both trained by the same code with the same configuration (scripts/train_e15.py).

  E3      - the original test split of the unified corpus (quality, FPR, CFR by intervention);
  new     - the test domains of the added legitimate rows (false-positive rate);
  E13     - the phishing feed collected after training (recall on unseen domains);
  E14     - legitimate links from real pages (false alarms; domains excluded from E15 training);
  hosting - phishing of the E3 test split hosted on free project-hosting platforms (the price).
"""
import glob
import json
import os
import random
import sys

import numpy as np
import pandas as pd
from scipy.stats import binomtest
from sklearn.metrics import roc_auc_score

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from phishlens.augment import counterfactual  # noqa: E402
from phishlens.model import SSADetector, prepare_url  # noqa: E402
from phishlens.report import final_verdict  # noqa: E402
from phishlens.reputation import ReputationLayer  # noqa: E402
from phishlens.segmenter import segment  # noqa: E402
from run_fresh import ci  # noqa: E402
from run_realpages import PLATFORMS  # noqa: E402

M = {"C": SSADetector.load(os.path.join(ROOT, "models", "e15_control")),
     "E": SSADetector.load(os.path.join(ROOT, "models", "e15_enriched"))}
d = json.load(open(os.path.join(ROOT, "models", "reputation.json")))
REP = ReputationLayer(set(d["domains"]), set(d["blocked_hosts"]))     # the 2017 list, as in E14
plat = lambda h: any(h == p or h.endswith("." + p) for p in PLATFORMS)  # noqa: E731


def mcnemar(a, b):
    x, y = int((a & ~b).sum()), int((~a & b).sum())
    return {"only_first": x, "only_second": y, "p": float(binomtest(x, x + y, 0.5).pvalue) if x + y else 1.0}


def main():
    res = {}
    full = pd.read_csv(os.path.join(ROOT, "data", "corpus_e15.csv.gz"))
    test = full[(full.split == "test") & ~full.source.isin(["awesome_links", "tranco_home"])]
    urls = [prepare_url(u) for u in test.url]
    y = test.label.to_numpy() == 1
    P = {k: m.predict_proba(urls) for k, m in M.items()}
    res["E3"] = {}
    for k, p in P.items():
        pr = p >= 0.5
        tp, fp = int((pr & y).sum()), int((pr & ~y).sum())
        r = {"accuracy": float((pr == y).mean()), "precision": tp / max(1, pr.sum()), "recall": float(pr[y].mean()),
             "fpr": float(pr[~y].mean()), "roc_auc": float(roc_auc_score(y, p))}
        r["f1"] = 2 * r["precision"] * r["recall"] / (r["precision"] + r["recall"])
        res["E3"][k] = r
    res["E3"]["mcnemar"] = mcnemar((P["C"] >= 0.5) == y, (P["E"] >= 0.5) == y)
    # CFR on a fixed sample of 40,000 test URLs (same twins for both models)
    rng = np.random.default_rng(15)
    idx = rng.choice(len(urls), size=min(40_000, len(urls)), replace=False)
    su, sy = [urls[i] for i in idx], y[idx]
    res["CFR"] = {k: {} for k in M}
    for mode in ("all", "scheme", "www", "path"):
        r = random.Random(99)
        tw = [counterfactual(u, int(l), r, mode=mode) for u, l in zip(su, sy)]
        ch = np.array([a != b for a, b in zip(tw, su)])
        for k, m in M.items():
            a, b = m.predict_proba(su) >= 0.5, m.predict_proba(tw) >= 0.5
            res["CFR"][k][mode] = float((a != b)[ch].mean()) if mode != "all" else float((a != b).mean())
    # phishing on project hosting (the price of the new legitimate pages)
    hosted = np.array([plat(segment(u).host) for u in urls])
    res["hosting_phishing"] = {"n": int((hosted & y).sum()),
                               **{k: float((P[k] >= 0.5)[hosted & y].mean()) for k in M}}
    res["hosting_legit_E3"] = {"n": int((hosted & ~y).sum()),
                               **{k: float((P[k] >= 0.5)[hosted & ~y].mean()) for k in M}}
    # test domains of the added legitimate rows
    new = full[(full.split == "test") & full.source.isin(["awesome_links", "tranco_home"])]
    res["new_legit_test"] = {}
    for src, g in new.groupby("source"):
        nu = [prepare_url(u) for u in g.url]
        res["new_legit_test"][src] = {"n": len(nu), **{k: float((m.predict_proba(nu) >= 0.5).mean()) for k, m in M.items()}}
    # E13
    corpus = full[~full.source.isin(["awesome_links", "tranco_home"])]
    train_dom = set(full.reg_domain[full.split == "train"].dropna())
    fresh = []
    for f in glob.glob(os.path.join(ROOT, "data", "fresh", "*")):
        fresh += [ln.strip() for ln in open(f, encoding="utf-8", errors="ignore") if ln.startswith("http")]
    fu = [u for u in (prepare_url(x) for x in dict.fromkeys(fresh)) if (segment(u).registered_domain or "") not in train_dom]
    h = {k: m.predict_proba(fu) >= 0.5 for k, m in M.items()}
    res["E13"] = {"n": len(fu), **{k: {"recall": float(v.mean()), "ci95": ci(v)} for k, v in h.items()},
                  "mcnemar": mcnemar(h["C"], h["E"])}
    # E14
    sc = pd.read_csv(os.path.join(ROOT, "reports", "realpages_scores.csv.gz"))
    sc = sc[~sc.same_site & ~sc.local].reset_index(drop=True)
    eu = [prepare_url(u) for u in sc.url]
    res["E14"] = {"n": len(eu)}
    pe = {k: m.predict_proba(eu) for k, m in M.items()}
    for k, p in pe.items():
        bare = p >= 0.5
        rep = np.array([final_verdict(float(x), REP.check(u))["verdict"] == "Phishing" for x, u in zip(p, eu)])
        sub = {}
        for name, mask in (("sites_kz", (sc.set == "sites") & (sc.group == "kz")), ("sites_ru", (sc.set == "sites") & (sc.group == "ru")),
                           ("sites_global", (sc.set == "sites") & (sc.group == "global")), ("links", sc.set == "links"),
                           ("hosting", sc.platform), ("not_hosting", ~sc.platform),
                           ("seen_domain", sc.seen_domain), ("unseen_domain", ~sc.seen_domain)):
            m_ = mask.to_numpy()
            sub[name] = {"bare": float(bare[m_].mean()), "rep": float(rep[m_].mean()), "n": int(m_.sum())}
        res["E14"][k] = {"bare": float(bare.mean()), "bare_ci": ci(bare), "rep": float(rep.mean()), "rep_ci": ci(rep),
                         "red_label": float((rep & (p >= 0.85)).mean()), "subsets": sub}
    res["E14"]["mcnemar_bare"] = mcnemar(pe["C"] >= 0.5, pe["E"] >= 0.5)
    json.dump(res, open(os.path.join(ROOT, "reports", "e15.json"), "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
