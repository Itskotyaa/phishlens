"""Deployed configuration (enriched model + refreshed reputation layer) on the E14 material and the E13 feed."""
import glob
import json
import os
import sys

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from phishlens.model import SSADetector, prepare_url  # noqa: E402
from phishlens.report import final_verdict  # noqa: E402
from phishlens.reputation import ReputationLayer  # noqa: E402
from phishlens.segmenter import segment  # noqa: E402

M = SSADetector.load(os.path.join(ROOT, "models", "e15_enriched"))
REP = ReputationLayer.load(os.path.join(ROOT, "models", "reputation.json"))   # merges the refreshed list
sc = pd.read_csv(os.path.join(ROOT, "reports", "realpages_scores.csv.gz"))
sc = sc[~sc.same_site & ~sc.local].reset_index(drop=True)
eu = [prepare_url(u) for u in sc.url]
p = M.predict_proba(eu)
v = np.array([final_verdict(float(x), REP.check(u))["verdict"] == "Phishing" for x, u in zip(p, eu)])
red = v & (p >= 0.85)
sites = (sc.set == "sites").to_numpy()
res = {"E14": {"n": len(eu), "fpr": float(v.mean()), "red_label": float(red.mean()), "red_label_sites": float(red[sites].mean()),
               "sites_kz": float(v[((sc.set == "sites") & (sc.group == "kz")).to_numpy()].mean()),
               "sites_ru": float(v[((sc.set == "sites") & (sc.group == "ru")).to_numpy()].mean()),
               "sites_global": float(v[((sc.set == "sites") & (sc.group == "global")).to_numpy()].mean())}}
corpus = pd.read_csv(os.path.join(ROOT, "data", "corpus_e15.csv.gz"), usecols=["url", "split", "reg_domain"])
train_dom = set(corpus.reg_domain[corpus.split == "train"].dropna())
fresh = []
for f in glob.glob(os.path.join(ROOT, "data", "fresh", "*")):
    fresh += [ln.strip() for ln in open(f, encoding="utf-8", errors="ignore") if ln.startswith("http")]
fu = [u for u in (prepare_url(x) for x in dict.fromkeys(fresh)) if (segment(u).registered_domain or "") not in train_dom]
pf = M.predict_proba(fu)
vf = np.array([final_verdict(float(x), REP.check(u))["verdict"] == "Phishing" for x, u in zip(pf, fu)])
res["E13"] = {"n": len(fu), "recall": float(vf.mean()), "recall_model": float((pf >= 0.5).mean())}
json.dump(res, open(os.path.join(ROOT, "reports", "e15_deployed.json"), "w"), indent=1)
print(json.dumps(res, indent=1))
