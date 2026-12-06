"""
What the refreshed reputation list changes: false alarms on real pages (E14 material) against
phishing that would be let through (E3 test phishing, E13 feed). For a fair estimate the list
is rebuilt here from the TRAINING phishing only, as the original layer was (run_experiments.py),
so no test URL influences which hosts are blocked.

    python scripts/eval_reputation.py data/ranking/tranco_current.csv.gz
"""
import glob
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
from update_reputation import build, read_ranking  # noqa: E402
from run_fresh import ci  # noqa: E402


def main():
    corpus = pd.read_csv(os.path.join(ROOT, "data", "corpus.csv.gz"))
    train_ph = corpus.url[(corpus.split == "train") & (corpus.label == 1)].tolist()
    chosen, blocked, _ = build(read_ranking(sys.argv[1]), train_ph)
    d = json.load(open(os.path.join(ROOT, "models", "reputation.json")))
    old = ReputationLayer(set(d["domains"]), set(d["blocked_hosts"]))
    new = ReputationLayer(set(d["domains"]) | set(chosen), set(d["blocked_hosts"]) | blocked)
    P = SSADetector.load(os.path.join(ROOT, "models", "ssa_csa"))

    def verdicts(urls, layer):
        p = P.predict_proba(urls)
        return np.array([final_verdict(float(pi), layer.check(u))["verdict"] == "Phishing" for pi, u in zip(p, urls)]), p

    res = {"n_new_domains": len(chosen), "n_union": len(new.domains)}
    # 1. false alarms on the E14 material
    sc = pd.read_csv(os.path.join(ROOT, "reports", "realpages_scores.csv.gz"))
    sc = sc[~sc.same_site & ~sc.local]
    urls = [prepare_url(u) for u in sc.url]
    for name, layer in (("old", old), ("new", new)):
        v, p = verdicts(urls, layer)
        res[f"e14_{name}"] = {"fpr": float(v.mean()), "ci95": ci(v), "red_label": float((v & (p >= 0.85)).mean())}
        for g in ("kz", "ru", "global"):
            m = ((sc.set == "sites") & (sc.group == g)).to_numpy()
            res[f"e14_{name}"][f"sites_{g}"] = float(v[m].mean())
        res[f"e14_{name}"]["links"] = float(v[(sc.set == "links").to_numpy()].mean())
    # 2. the E3 test set: phishing let through and legitimate false alarms
    test = corpus[corpus.split == "test"]
    tu = [prepare_url(u) for u in test.url]
    y = test.label.to_numpy() == 1
    for name, layer in (("old", old), ("new", new)):
        v, p = verdicts(tu, layer)
        res[f"e3_{name}"] = {"recall": float(v[y].mean()), "fpr": float(v[~y].mean()),
                             "phishing_trusted": int(((p >= 0.5) & ~v & y).sum()), "n_phishing": int(y.sum())}
    # 3. the E13 feed (new domains only)
    fresh = []
    for f in glob.glob(os.path.join(ROOT, "data", "fresh", "*")):
        fresh += [ln.strip() for ln in open(f, encoding="utf-8", errors="ignore") if ln.startswith("http")]
    train_dom = set(corpus.reg_domain[corpus.split == "train"].dropna())
    fu = [u for u in (prepare_url(x) for x in dict.fromkeys(fresh)) if (segment(u).registered_domain or "") not in train_dom]
    for name, layer in (("old", old), ("new", new)):
        v, _ = verdicts(fu, layer)
        res[f"e13_{name}"] = {"recall": float(v.mean()), "n": len(fu)}
    json.dump(res, open(os.path.join(ROOT, "reports", "reputation_update.json"), "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
