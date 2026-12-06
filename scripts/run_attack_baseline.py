"""
Complement to E9: the same attacker transformations applied to the baseline model B4
(LightGBM on groups G1+G2, trained on the unified corpus without counterfactual augmentation).

The baseline is retrained here and cached in models/extra_b4/ so that the comparison can be
repeated without a new training run.
"""
import importlib.util
import json
import os
import random
import sys
import time

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from phishlens.model import SSADetector, prepare_url  # noqa: E402

spec = importlib.util.spec_from_file_location("extra", os.path.join(ROOT, "scripts", "run_extra_experiments.py"))
extra = importlib.util.module_from_spec(spec)
spec.loader.exec_module(extra)

MODEL_DIR = os.path.join(ROOT, "models", "extra_b4")


def main():
    corpus = pd.read_csv(os.path.join(ROOT, "data", "corpus.csv.gz"))
    tr, te = corpus[corpus.split == "train"], corpus[corpus.split == "test"]
    if os.path.exists(os.path.join(MODEL_DIR, "config.json")):
        b4 = SSADetector.load(MODEL_DIR)
    else:
        print("training B4 baseline …", flush=True)
        b4 = SSADetector(use_ngram=False, use_csa=False, use_snm=False,
                         feature_groups=["G1_global", "G2_segments"], verbose=True)
        b4.fit(tr.url.tolist(), tr.label.values)
        b4.save(MODEL_DIR)

    te_ph = te[te.label == 1]
    urls = [prepare_url(u) for u in te_ph.url]
    rs = np.random.RandomState(2026)
    if len(urls) > 40000:
        urls = [urls[i] for i in rs.choice(len(urls), 40000, replace=False)]
    rng = random.Random(7)
    out = {"n": len(urls), "baseline_recall": round(float((b4.predict_proba(urls) >= 0.5).mean()), 5),
           "attacks": {}}
    for name, fn in extra.ATTACKS.items():
        mod = [fn(u, rng) for u in urls]
        out["attacks"][name] = round(float((b4.predict_proba(mod) >= 0.5).mean()), 5)
        print(" ", name, out["attacks"][name], flush=True)

    path = os.path.join(ROOT, "reports", "extra.json")
    res = json.load(open(path))
    res.setdefault("E9_adversarial", {})["baseline_B4_attacks"] = out
    json.dump(res, open(path, "w"), indent=1)
    print("written", time.strftime("%H:%M:%S"))


if __name__ == "__main__":
    main()
