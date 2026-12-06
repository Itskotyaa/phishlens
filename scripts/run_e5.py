"""E5 temporal validation alone (same code as in run_extra_experiments.py), for resuming after an interruption."""
import json
import os
import sys

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import run_extra_experiments as X  # noqa: E402
from phishlens.model import SSADetector, prepare_url  # noqa: E402

corpus = pd.read_csv(os.path.join(ROOT, "data", "corpus.csv.gz"))
tr, te = corpus[corpus.split == "train"], corpus[corpus.split == "test"]
y_te = te.label.astype(int).values
p_P = np.load(os.path.join(X.PRED, "P.npy"))
X.log("E5: temporal validation")
old_ph = {"phiusiil", "phishtank2020", "openphish2025"}
new_ph = {"phishdb2026", "openphish2026"}
tr_t = tr[(tr.label == 0) | (tr.source.isin(old_ph))]
te_t = te[(te.label == 0) | (te.source.isin(new_ph))]
urls_t = [prepare_url(u) for u in te_t.url]
y_t = te_t.label.astype(int).values
cache = os.path.join(X.PRED, "E5_P.npy")
if os.path.exists(cache):
    p_t = np.load(cache)
else:
    d = SSADetector(verbose=True).fit(tr_t.url.tolist(), tr_t.label.values)
    p_t = d.predict_proba(urls_t)
    np.save(cache, p_t)
e5 = {"train_n": int(len(tr_t)), "test_n": int(len(te_t)), "proposed": X.metrics(y_t, p_t)}
cache = os.path.join(X.PRED, "E5_B4.npy")
if os.path.exists(cache):
    p_b = np.load(cache)
else:
    d2 = SSADetector(use_ngram=False, use_csa=False, use_snm=False,
                     feature_groups=["G1_global", "G2_segments"], verbose=False)
    d2.fit(tr_t.url.tolist(), tr_t.label.values)
    p_b = d2.predict_proba(urls_t)
    np.save(cache, p_b)
e5["baseline_B4"] = X.metrics(y_t, p_b)
mask = te.index.isin(te_t.index)
e5["E3_model_same_test"] = X.metrics(y_te[mask], p_P[mask])
res = json.load(open(os.path.join(X.REPORTS, "extra.json")))
res["E5_temporal"] = e5
json.dump(res, open(os.path.join(X.REPORTS, "extra.json"), "w"), indent=1)
X.log("E5 written", json.dumps({k: (v.get("recall") if isinstance(v, dict) else v) for k, v in e5.items()}))
