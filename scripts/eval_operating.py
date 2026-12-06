"""
Operating point and display policy of the deployed configuration (enriched model + reputation layer).

Two deployment-level changes aimed at false alarms on legitimate sites are evaluated here; the model itself
is not retrained:

  1. the decision threshold. The training corpus is 52.5 % phishing, whereas phishing is a small minority of
     the links a user meets, so the default threshold of 0.5 leans towards alarms. Candidate thresholds are
     chosen on the validation domains of the test split (30 %, the same hash as in E7) and evaluated on the
     final domains (70 %), on the real-page material of E14 and on phishing that appeared after training;
  2. a "shared hosting" display policy (phishlens.report.shared_platform_without_brand): on platforms where
     anyone can publish under a common domain (github.io, vercel.app, blogspot.com, ...) a URL without any brand
     evidence and without lure words in the host is shown as "Caution" instead of "Elevated risk" when its score
     is below the high-risk level of 0.85; high risk is unchanged. There the URL alone cannot separate a
     personal project from a phishing kit (E14: about 98 % of such legitimate links were flagged by every model).
     A first variant that also suppressed high-risk marks lost a quarter of the recall and was rejected.

Phishing after training: the E13 feed (281 URLs) and every URL of the dated OpenPhish store first seen from
2026-09-23 (three days after the training cut-off) on a registered domain absent from the training split.

    python scripts/eval_operating.py            # writes reports/operating_point.json
"""
import glob
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from phishlens.features import FEATURE_NAMES  # noqa: E402
from phishlens.model import SSADetector, _sigmoid, feature_matrix, prepare_url  # noqa: E402
from phishlens.report import HIGH, shared_platform_without_brand  # noqa: E402
from phishlens.reputation import ReputationLayer  # noqa: E402
from phishlens.segmenter import segment  # noqa: E402

CACHE = os.path.join(ROOT, "reports", "operating_cache.npz")
OUT = os.path.join(ROOT, "reports", "operating_point.json")
FI = {k: i for i, k in enumerate(FEATURE_NAMES)}


def log(*a):
    print(f"[{datetime.now():%H:%M:%S}]", *a, flush=True)


def reg(u):
    s = segment(u)
    return s.registered_domain or s.host or ""


def score(M, urls):
    X = feature_matrix(urls, M.snm)
    zs = M.booster.predict(X[:, M._cols()], raw_score=True)
    zn = M.ngram.decision(urls)
    p = _sigmoid(M.meta["w_struct"] * zs + M.meta["w_ngram"] * zn + M.meta["b"])
    platform = X[:, FI["abused_service"]] > 0
    no_brand = (X[:, FI["bpi_score"]] <= 0) & (X[:, FI["kw_host"]] <= 0) & (X[:, FI["has_credentials"]] <= 0)
    return p, platform & no_brand, platform


def main():
    M = SSADetector.load(os.path.join(ROOT, "models", "e15_enriched"))
    REP = ReputationLayer.load(os.path.join(ROOT, "models", "reputation.json"))
    corpus = pd.read_csv(os.path.join(ROOT, "data", "corpus_e15.csv.gz"))
    train_dom = set(corpus.reg_domain[corpus.split == "train"].dropna())
    sets = {}
    te = corpus[corpus.split == "test"].reset_index(drop=True)
    sets["E3"] = ([prepare_url(u) for u in te.url], te.label.to_numpy())
    sc = pd.read_csv(os.path.join(ROOT, "reports", "realpages_scores.csv.gz"))
    sc = sc[~sc.same_site & ~sc.local].reset_index(drop=True)
    sets["E14"] = ([prepare_url(u) for u in sc.url], np.zeros(len(sc), int))
    fresh = []
    for f in glob.glob(os.path.join(ROOT, "data", "fresh", "*")):
        fresh += [ln.strip() for ln in open(f, encoding="utf-8", errors="ignore") if ln.startswith("http")]
    fu = [u for u in (prepare_url(x) for x in dict.fromkeys(fresh)) if reg(u) not in train_dom]
    sets["E13"] = (fu, np.ones(len(fu), int))
    feed = pd.read_csv(os.path.join(ROOT, "data", "feeds", "phishing_feed.csv.gz"))
    t0 = int(datetime(2026, 9, 23, tzinfo=timezone.utc).timestamp())
    fd = [prepare_url(u) for u in dict.fromkeys(feed.url[feed.first_seen >= t0])]
    fd = [u for u in fd if reg(u) not in train_dom]
    sets["FEED"] = (fd, np.ones(len(fd), int))

    if os.path.exists(CACHE):
        c = dict(np.load(CACHE, allow_pickle=True))
        if "policy_v2" not in c:
            for k, (urls, _) in sets.items():
                log("platform rule", k)
                c[k + "_neu"] = np.array([shared_platform_without_brand(u) for u in urls])
            c["policy_v2"] = np.array(1)
            np.savez_compressed(CACHE, **c)
    else:
        c = {}
        for k, (urls, _) in sets.items():
            log("scoring", k, len(urls))
            p, _, platform = score(M, urls)
            neutral = np.array([shared_platform_without_brand(u) for u in urls])
            trusted = np.array([REP.check(u)["trusted"] for u in urls])
            c[k + "_p"], c[k + "_neu"], c[k + "_plat"], c[k + "_rep"] = p, neutral, platform, trusted
        c["policy_v2"] = np.array(1)
        np.savez_compressed(CACHE, **c)

    y3 = sets["E3"][1]
    buck = np.array([int(hashlib.md5(reg(u).encode()).hexdigest()[:8], 16) % 10 for u in sets["E3"][0]])
    val, fin = buck < 3, buck >= 3
    p3, r3 = c["E3_p"], c["E3_rep"]
    neg_val = p3[val & (y3 == 0) & ~r3]
    # thresholds: default, the false-positive targets of E7 chosen on validation domains, and a grid
    cand = {"0.50 (default)": 0.5}
    for fpr in (0.02, 0.015, 0.01):
        cand[f"FPR {fpr*100:g} % on validation"] = float(np.quantile(neg_val, 1 - fpr))
    for t in (0.6, 0.7, 0.8):
        cand[f"{t:.2f}"] = t
    sites = (sc.set == "sites").to_numpy()
    kz = ((sc.set == "sites") & (sc.group == "kz")).to_numpy()
    host14 = c["E14_plat"]

    def alarm(k, t, policy):
        p, rep = c[k + "_p"], c[k + "_rep"]
        a = (p >= t) & ~rep
        if policy:
            a &= ~(c[k + "_neu"] & (p < HIGH))
        return a

    res = {"n": {k: int(len(v[0])) for k, v in sets.items()}, "thresholds": {}, "policy": {}}
    for policy in (False, True):
        for name, t in cand.items():
            a3 = alarm("E3", t, policy)
            a14 = alarm("E14", t, policy)
            r = {"threshold": round(t, 4),
                 "E3_final_fpr": float(a3[fin & (y3 == 0)].mean()), "E3_final_recall": float(a3[fin & (y3 == 1)].mean()),
                 "E3_hosting_phish_recall": float(a3[(y3 == 1) & c["E3_plat"]].mean()),
                 "E14_alarm": float(a14.mean()), "E14_sites": float(a14[sites].mean()), "E14_kz": float(a14[kz].mean()),
                 "E14_hosting": float(a14[host14].mean()),
                 "E14_red": float((a14 & (c["E14_p"] >= max(0.85, t))).mean()),
                 "E13_recall": float(alarm("E13", t, policy).mean()), "FEED_recall": float(alarm("FEED", t, policy).mean())}
            (res["policy"] if policy else res["thresholds"])[name] = r
            log(("policy " if policy else "") + name, {k: round(v * 100, 2) if k != "threshold" else v for k, v in r.items()})
    res["shares"] = {"E3_phish_on_platform": float(c["E3_plat"][y3 == 1].mean()),
                     "E3_phish_on_platform_no_brand": float((c["E3_plat"] & c["E3_neu"])[y3 == 1].mean()),
                     "E14_on_platform": float(c["E14_plat"].mean()),
                     "FEED_on_platform_no_brand": float(c["FEED_neu"].mean()),
                     "E13_on_platform_no_brand": float(c["E13_neu"].mean())}
    log(res["shares"])
    json.dump(res, open(OUT, "w"), indent=1)


if __name__ == "__main__":
    main()
