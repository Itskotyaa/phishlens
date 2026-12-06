"""
Experiment E12 — a hybrid of the proposed method and the augmented character-level network.

Experiment E11 showed two robust models with complementary strengths: the proposed
structural method (higher quality, explainable) and the character-level network trained
with CSA (lowest flip rate).  This experiment asks whether the network, used as a third
view next to the structural and n-gram views, improves the method.

Protocol.  All base models are the ones already trained on the training split and are
used unchanged.  The blending weights of the hybrid (three coefficients and a bias) are
fitted on one half of the test split and evaluated on the other; the halves are disjoint
by registered domain, so no domain contributes to both fitting and evaluation.  Every
model, including the unchanged proposed method, is reported on the same evaluation half,
with the same held-out counterfactual interventions.  A second hybrid built from the
network trained WITHOUT augmentation isolates the contribution of CSA to the third view.

    python scripts/run_hybrid.py            # resumable: every stage is cached
"""
import hashlib
import json
import os
import random
import sys
import time

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import roc_auc_score  # noqa: E402

from phishlens.augment import counterfactual  # noqa: E402
from phishlens.model import SSADetector, prepare_url  # noqa: E402
from phishlens.segmenter import segment  # noqa: E402

CACHE = os.path.join(ROOT, "models", "hybrid_cache")
MODES = ("orig", "all", "scheme", "www", "path")
os.makedirs(CACHE, exist_ok=True)


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def test_sets():
    """Test URLs and their counterfactual twins, built exactly as in run_charcnn.py."""
    path = os.path.join(CACHE, "sets.json")
    if os.path.exists(path):
        return json.load(open(path))
    d = pd.read_csv(os.path.join(ROOT, "data", "corpus.csv.gz"), usecols=["url", "label", "split"])
    te = d[d.split == "test"].reset_index(drop=True)
    urls = [prepare_url(u) for u in te.url]
    y = te.label.astype(int).tolist()
    sets = {"orig": urls, "y": y}
    for mode in ("all", "scheme", "www", "path"):
        rng = random.Random(99)
        sets[mode] = [counterfactual(u, lbl, rng, mode=mode) for u, lbl in zip(urls, y)]
    halves = []
    for u in urls:
        try:
            dom = segment(u).registered_domain or u
        except Exception:
            dom = u
        halves.append(int(hashlib.md5(dom.encode()).hexdigest(), 16) % 2)
    sets["half"] = halves
    json.dump(sets, open(path, "w"))
    return sets


def structural_logits(sets):
    """(z_struct, z_ngram) of the deployed proposed model on every set, cached per set."""
    det = None
    out = {}
    for mode in MODES:
        p = os.path.join(CACHE, f"P_{mode}.npz")
        if not os.path.exists(p):
            det = det or SSADetector.load(os.path.join(ROOT, "models", "ssa_csa"))
            log(f"proposed model on '{mode}' ({len(sets[mode]):,} URLs) ...")
            zs_all, zn_all = [], []
            urls = sets[mode]
            for s in range(0, len(urls), 25_000):
                _, zs, zn = det.components(urls[s:s + 25_000], prepared=True)
                zs_all.append(zs)
                zn_all.append(zn)
            np.savez(p, zs=np.concatenate(zs_all), zn=np.concatenate(zn_all))
        z = np.load(p)
        out[mode] = (z["zs"], z["zn"])
    if det is not None:
        out["meta"] = det.meta
    else:
        out["meta"] = SSADetector.load(os.path.join(ROOT, "models", "ssa_csa")).meta
    return out


def network_logits(variant, sets):
    """Raw logits of a trained char-CNN on every set, cached per set."""
    import torch
    from run_charcnn import CharCNN, encode
    out = {}
    model = None
    for mode in MODES:
        p = os.path.join(CACHE, f"{variant}_{mode}.npy")
        if not os.path.exists(p):
            if model is None:
                model = CharCNN()
                model.load_state_dict(torch.load(os.path.join(ROOT, "models", f"charcnn_{variant}.pt"),
                                                 weights_only=False))
                model.eval()
            log(f"{variant} network on '{mode}' ...")
            X = encode(sets[mode])
            z = np.empty(len(X))
            with torch.no_grad():
                for s in range(0, len(X), 4096):
                    z[s:s + 4096] = model(X[s:s + 4096].long()).numpy()
            np.save(p, z)
        out[mode] = np.load(p)
    return out


def evaluate(scores, y, idx, twin_scores, changed):
    """Metrics on the rows `idx` for a decision score (>0 means phishing)."""
    yy, ss = y[idx], scores[idx]
    yh = (ss > 0).astype(int)
    tp = int(((yh == 1) & (yy == 1)).sum()); tn = int(((yh == 0) & (yy == 0)).sum())
    fp = int(((yh == 1) & (yy == 0)).sum()); fn = int(((yh == 0) & (yy == 1)).sum())
    prec = tp / max(tp + fp, 1); rec = tp / max(tp + fn, 1)
    m = {"n": int(len(idx)), "accuracy": (tp + tn) / len(idx), "precision": prec, "recall": rec,
         "f1": 2 * prec * rec / max(prec + rec, 1e-9), "fpr": fp / max(fp + tn, 1),
         "roc_auc": float(roc_auc_score(yy, ss))}
    for mode, tw in twin_scores.items():
        ch = changed[mode][idx]
        a = yh[ch]
        b = (tw[idx][ch] > 0).astype(int)
        m["cfr" if mode == "all" else f"cfr_{mode}"] = float((a != b).mean()) if ch.sum() else 0.0
    return m


def main():
    t0 = time.perf_counter()
    sets = test_sets()
    y = np.array(sets["y"])
    half = np.array(sets["half"])
    fit_idx, eval_idx = np.where(half == 0)[0], np.where(half == 1)[0]
    changed = {m: np.array([a != b for a, b in zip(sets[m], sets["orig"])]) for m in MODES[1:]}
    log(f"test split {len(y):,}: blending half {len(fit_idx):,}, evaluation half {len(eval_idx):,}")

    P = structural_logits(sets)
    D1 = network_logits("D1", sets)
    D2 = network_logits("D2", sets)
    meta = P["meta"]

    def deployed(mode):
        zs, zn = P[mode]
        return meta["w_struct"] * zs + meta["w_ngram"] * zn + meta["b"]

    res = {"protocol": "blending weights fitted on a domain-disjoint half of the test split; "
                       "all models evaluated on the other half",
           "n_fit": int(len(fit_idx)), "n_eval": int(len(eval_idx)), "models": {}}

    # the unchanged models
    res["models"]["P SSA-CSA (proposed)"] = evaluate(
        deployed("orig"), y, eval_idx, {m: deployed(m) for m in MODES[1:]}, changed)
    res["models"]["D1 char-CNN"] = evaluate(D1["orig"], y, eval_idx, {m: D1[m] for m in MODES[1:]}, changed)
    res["models"]["D2 char-CNN + CSA"] = evaluate(D2["orig"], y, eval_idx, {m: D2[m] for m in MODES[1:]}, changed)

    # the hybrids
    for name, net in (("H SSA-CSA + D2 (hybrid)", D2), ("H' SSA-CSA + D1 (hybrid, network without CSA)", D1)):
        feats = {m: np.column_stack([P[m][0], P[m][1], net[m]]) for m in MODES}
        lr = LogisticRegression(C=1.0, max_iter=1000)
        lr.fit(feats["orig"][fit_idx], y[fit_idx])
        score = {m: lr.decision_function(feats[m]) for m in MODES}
        r = evaluate(score["orig"], y, eval_idx, {m: score[m] for m in MODES[1:]}, changed)
        r["weights"] = {"w_struct": float(lr.coef_[0, 0]), "w_ngram": float(lr.coef_[0, 1]),
                        "w_cnn": float(lr.coef_[0, 2]), "b": float(lr.intercept_[0])}
        res["models"][name] = r

    res["seconds"] = round(time.perf_counter() - t0, 1)
    json.dump(res, open(os.path.join(ROOT, "reports", "hybrid.json"), "w"), indent=1)
    log("saved reports/hybrid.json")
    for k, v in res["models"].items():
        log(f"  {k:48s} acc {v['accuracy']*100:6.2f}  F1 {v['f1']*100:6.2f}  AUC {v['roc_auc']:.4f}  "
            f"FPR {v['fpr']*100:5.2f}  CFR {v['cfr']*100:6.2f}  scheme {v['cfr_scheme']*100:5.2f}")


if __name__ == "__main__":
    main()
