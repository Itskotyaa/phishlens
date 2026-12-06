"""
Full experimental study for the thesis.

Experiments
  E1  In-distribution     : train PhiUSIIL(train domains)  -> test PhiUSIIL(test domains)
  E2  Cross-dataset       : train PhiUSIIL(train domains)  -> test on 4 independent sources
  E3  Composite corpus    : train all sources (train dom.) -> test all sources (test domains)
  E4  Unseen sources      : train all sources except ISCX-benign & PhishTank-2020
                            -> test on ISCX-benign & PhishTank-2020 (test domains)

Compared models
  B1  Lexical-RF          : Random Forest on 22 classic lexical URL features
  B2  Lexical-LR          : Logistic Regression on the same 22 features
  B3  CharNgram-LR        : character 3-5-gram logistic regression
  B4  LightGBM-G1G2       : gradient boosting on global + segment features (no novel groups, no CSA)
  P   SSA-CSA (proposed)  : G1-G4 structural view + n-gram view + stacking, trained with CSA
  Ablations of P          : -CSA, -G3 (BPI), -G4 (naturalness/skeleton), struct view only, n-gram view only
  R   P + reputation layer: optional deployment layer (trusted popular domains), reported separately

Robustness metric
  CFR (Counterfactual Flip Rate): every test URL gets a twin that differs only in non-causal
  attributes (scheme, www-prefix, generic path on a bare host - the path vocabulary is HELD OUT,
  i.e. never used by the training augmentation). CFR is the share of URLs whose predicted class
  changes between the original and its twin. It is reported for all interventions together and
  separately per intervention (cfr_scheme, cfr_www, cfr_path; computed over URLs the intervention
  actually changes). A detector that relies on real phishing evidence should have CFR close to 0.

All splits are grouped by registered domain; no domain is shared between train and test.
Results are written to reports/results.json; the composite (E3) proposed model is saved
to models/ssa_csa/ and is the model used by the web application.
"""
import json
import os
import sys
import time

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import (accuracy_score, average_precision_score, confusion_matrix,  # noqa: E402
                             f1_score, matthews_corrcoef, precision_score, recall_score,
                             roc_auc_score, roc_curve)
from sklearn.pipeline import make_pipeline  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402

from phishlens.augment import augment as csa_augment  # noqa: E402
from phishlens.features import FEATURE_GROUPS, FEATURE_NAMES  # noqa: E402
from phishlens.model import (LGB_PARAMS, LGB_ROUNDS, NgramView, SSADetector, _sigmoid,  # noqa: E402
                             domain_fold, feature_matrix, prepare_url, snm_segments)
from phishlens.naturalness import SegmentNaturalnessModel  # noqa: E402
from phishlens.reputation import ReputationLayer  # noqa: E402

with open(os.path.join(ROOT, "data", "raw", "top1m_domains.txt"), encoding="utf-8") as _fh:
    TOP_DOMAINS = [ln.strip().lower() for ln in _fh if ln.strip()]

K = 3
QUICK = "--quick" in sys.argv
ONLY = next((a.split("=")[1] for a in sys.argv if a.startswith("--only=")), None)
REPORTS = os.path.join(ROOT, "reports")
CLASSIC = ["url_len", "n_dots", "n_hyphens", "n_underscores", "n_slashes", "n_qmarks", "n_equals",
           "n_amps", "n_at", "n_digits", "digit_ratio", "letter_ratio", "is_https", "has_scheme_www",
           "has_port", "is_ip", "n_subdomains", "host_len", "path_len", "query_len", "url_entropy",
           "is_shortener"]


def log(*a):
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


def metrics(y, p, thr=0.5):
    yhat = (p >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, yhat, labels=[0, 1]).ravel()
    m = {"accuracy": accuracy_score(y, yhat), "precision": precision_score(y, yhat, zero_division=0),
         "recall": recall_score(y, yhat, zero_division=0), "f1": f1_score(y, yhat, zero_division=0),
         "fpr": fp / max(fp + tn, 1), "fnr": fn / max(fn + tp, 1),
         "mcc": matthews_corrcoef(y, yhat) if len(set(y)) > 1 else 0.0,
         "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn), "n": int(len(y))}
    if len(set(y)) > 1:
        m["roc_auc"] = roc_auc_score(y, p)
        m["pr_auc"] = average_precision_score(y, p)
    return {k: (round(float(v), 5) if isinstance(v, float) else v) for k, v in m.items()}


def crossfit_features(urls, y, folds):
    X = np.zeros((len(urls), len(FEATURE_NAMES)), dtype=np.float32)
    for k in range(K):
        tr = [u for u, f, l in zip(urls, folds, y) if f != k and l == 0]
        snm_k = SegmentNaturalnessModel().fit(snm_segments(tr))
        idx = np.where(folds == k)[0]
        X[idx] = feature_matrix([urls[i] for i in idx], snm_k)
    snm = SegmentNaturalnessModel().fit(snm_segments([u for u, l in zip(urls, y) if l == 0]))
    return X, snm


def train_booster(X, y, feats, rounds=LGB_ROUNDS):
    import lightgbm as lgb
    cols = [FEATURE_NAMES.index(f) for f in feats]
    cat = ["tld_code"] if "tld_code" in feats else []
    ds = lgb.Dataset(X[:, cols], label=y, feature_name=feats, categorical_feature=cat)
    return lgb.train(LGB_PARAMS, ds, num_boost_round=rounds), cols


class Variant:
    """Training data variant (original or CSA-augmented) with cached features and n-gram view."""

    def __init__(self, name, urls, y, tests):
        self.name, self.urls, self.y = name, urls, np.asarray(y)
        self.folds = np.array([domain_fold(u, K) for u in urls])
        log(f"[{name}] features for {len(urls)} training URLs")
        self.X, self.snm = crossfit_features(urls, self.y, self.folds)
        self.Xt = {t: feature_matrix(d["urls"], self.snm) for t, d in tests.items()}
        log(f"[{name}] n-gram view")
        ng = NgramView()
        Xn = ng.transform(urls)
        self.oof_n = np.zeros(len(urls))
        for k in range(K):
            tr, te = self.folds != k, self.folds == k
            self.oof_n[te] = NgramView().fit_matrix(Xn, self.y, rows=tr).decision_rows(Xn, rows=te)
        self.ngram = ng.fit_matrix(Xn, self.y)
        del Xn
        self.zt_n = {t: self.ngram.decision(d["urls"]) for t, d in tests.items()}
        self._boost_cache = {}

    def booster(self, feats):
        key = tuple(feats)
        if key not in self._boost_cache:
            oof = np.zeros(len(self.urls))
            for k in range(K):
                tr, te = self.folds != k, self.folds == k
                b, cols = train_booster(self.X[tr], self.y[tr], feats)
                oof[te] = b.predict(self.X[te][:, cols], raw_score=True)
            b, cols = train_booster(self.X, self.y, feats)
            zt = {t: b.predict(Xt[:, cols], raw_score=True) for t, Xt in self.Xt.items()}
            self._boost_cache[key] = (oof, b, zt)
            log(f"[{self.name}] booster on {len(feats)} features trained")
        return self._boost_cache[key]

    def stacked(self, feats):
        oof_s, b, zt_s = self.booster(feats)
        meta = LogisticRegression(C=1.0).fit(np.column_stack([oof_s, self.oof_n]), self.y)
        w = {"w_struct": float(meta.coef_[0, 0]), "w_ngram": float(meta.coef_[0, 1]), "b": float(meta.intercept_[0])}
        probs = {t: _sigmoid(w["w_struct"] * zt_s[t] + w["w_ngram"] * self.zt_n[t] + w["b"]) for t in zt_s}
        return probs, b, w


def run_training_set(tag, train_df, tests, save_model_to=None, save_baseline_to=None):
    t0 = time.time()
    urls_o = [prepare_url(u) for u in train_df.url]
    y_o = train_df.label.astype(int).tolist()
    urls_a, y_a = csa_augment(urls_o, y_o, copies=2, seed=11)
    import random
    from phishlens.augment import counterfactual
    for d in tests.values():
        d["urls"] = [prepare_url(u) for u in d["df"].url]
        d["y"] = d["df"].label.astype(int).values
    # counterfactual twins of every test URL (only non-causal attributes changed)
    CF_MODES = ("all", "scheme", "www", "path")
    for t in list(tests):
        d = tests[t]
        for mode in CF_MODES:
            rng = random.Random(99)
            tw = [counterfactual(u, int(y), rng, mode=mode) for u, y in zip(d["urls"], d["y"])]
            key = t + "__cf" if mode == "all" else f"{t}__cf_{mode}"
            tests[key] = {"df": d["df"], "y": d["y"], "urls": tw,
                          "changed": np.array([a != b for a, b in zip(tw, d["urls"])])}
    V_o = Variant(f"{tag}/orig", urls_o, y_o, tests)
    V_a = Variant(f"{tag}/csa", urls_a, y_a, tests)
    all_feats = FEATURE_NAMES
    g12 = FEATURE_GROUPS["G1_global"] + FEATURE_GROUPS["G2_segments"]
    no_g3 = [f for f in all_feats if f not in FEATURE_GROUPS["G3_bpi"]]
    no_g4 = [f for f in all_feats if f not in FEATURE_GROUPS["G4_naturalness"]]
    preds = {}

    # ---- classic baselines (original data, 22 lexical features)
    cols = [FEATURE_NAMES.index(f) for f in CLASSIC]
    rf = RandomForestClassifier(n_estimators=100, max_depth=30, min_samples_leaf=3, n_jobs=-1, random_state=1)
    rf.fit(V_o.X[:, cols], V_o.y)
    preds["B1 Lexical-RF"] = {t: rf.predict_proba(V_o.Xt[t][:, cols])[:, 1] for t in tests}
    del rf                      # a deep forest on ~10^6 URLs takes gigabytes; free it at once
    import gc
    gc.collect()
    log("B1 done")
    lr = make_pipeline(StandardScaler(), LogisticRegression(C=1.0, max_iter=2000))
    lr.fit(V_o.X[:, cols], V_o.y)
    preds["B2 Lexical-LR"] = {t: lr.predict_proba(V_o.Xt[t][:, cols])[:, 1] for t in tests}
    log("B2 done")
    preds["B3 CharNgram-LR"] = {t: _sigmoid(V_o.zt_n[t]) for t in tests}
    _, b4, zt = V_o.booster(g12)
    preds["B4 LightGBM-G1G2"] = {t: _sigmoid(zt[t]) for t in tests}
    if save_baseline_to:
        base = SSADetector(use_ngram=False, use_csa=False, use_snm=False,
                           feature_groups=["G1_global", "G2_segments"], verbose=False)
        base.booster, base.meta = b4, {"w_struct": 1.0, "w_ngram": 0.0, "b": 0.0}
        base.info = {"training_set": tag, "description": "B4 LightGBM-G1G2 without CSA (shortcut-prone baseline)"}
        base.save(save_baseline_to)

    # ---- ablation without CSA first, so that the features of the original variant can be freed
    preds["A1 w/o CSA"] = V_o.stacked(all_feats)[0]
    imp_o = V_o.booster(all_feats)[1].feature_importance(importance_type="gain")
    V_o.X, V_o.Xt, V_o._boost_cache = None, None, {}
    gc.collect()
    log("A1 done, original-variant features freed")

    # ---- proposed + ablations
    p_full, b_full, w_full = V_a.stacked(all_feats)
    preds["P SSA-CSA (proposed)"] = p_full
    if save_model_to:           # save the main model immediately
        det = SSADetector(verbose=False)
        det.snm, det.booster, det.ngram, det.meta = V_a.snm, b_full, V_a.ngram, w_full
        det.info = {"n_train_urls": len(urls_o), "n_train_with_csa": len(urls_a),
                    "trained": time.strftime("%Y-%m-%d"), "training_set": tag}
        det.save(save_model_to)
        log("model saved to", save_model_to)
    preds["A2 w/o G3 (BPI)"] = V_a.stacked(no_g3)[0]
    preds["A3 w/o G4 (naturalness)"] = V_a.stacked(no_g4)[0]
    _, _, zt = V_a.booster(all_feats)
    preds["A4 structural view only"] = {t: _sigmoid(zt[t]) for t in tests}
    preds["A5 n-gram view only"] = {t: _sigmoid(V_a.zt_n[t]) for t in tests}

    # ---- deployment option: proposed model + reputation layer (built from TRAIN phishing only)
    rep = ReputationLayer.build(TOP_DOMAINS, train_df.url[train_df.label == 1].tolist())
    preds["R SSA-CSA + reputation layer"] = {}
    for t, d in tests.items():
        trusted = np.array([rep.check(u)["trusted"] for u in d["urls"]])
        preds["R SSA-CSA + reputation layer"][t] = np.where(trusted, np.minimum(p_full[t], 0.01), p_full[t])

    # ---- metrics
    res = {"train_size": len(urls_o), "train_size_csa": len(urls_a), "tests": {}}
    for t, d in tests.items():
        if "__cf" in t:
            continue
        res["tests"][t] = {"n": int(len(d["y"])), "phishing_share": float(d["y"].mean()), "models": {},
                           "per_source": {}}
        for mname, pr in preds.items():
            res["tests"][t]["models"][mname] = metrics(d["y"], pr[t])
            # Counterfactual Flip Rate: share of decisions that change when only the
            # scheme / www-prefix / presence of a generic path is changed
            flips = (pr[t] >= 0.5) != (pr[t + "__cf"] >= 0.5)
            res["tests"][t]["models"][mname]["cfr"] = round(float(flips.mean()), 5)
            res["tests"][t]["models"][mname]["cf_accuracy"] = round(float(((pr[t + "__cf"] >= 0.5) == d["y"]).mean()), 5)
            for mode in ("scheme", "www", "path"):
                k = f"{t}__cf_{mode}"
                ch = tests[k]["changed"]
                fl = ((pr[t] >= 0.5) != (pr[k] >= 0.5))[ch]
                res["tests"][t]["models"][mname][f"cfr_{mode}"] = round(float(fl.mean()), 5) if ch.any() else None
                res["tests"][t]["models"][mname][f"n_{mode}"] = int(ch.sum())
        # per-source breakdown for the main models
        src = d["df"].source.values
        for s in sorted(set(src)):
            m = src == s
            res["tests"][t]["per_source"][s] = {
                mname: metrics(d["y"][m], preds[mname][t][m]) for mname in
                ["B1 Lexical-RF", "B3 CharNgram-LR", "B4 LightGBM-G1G2", "A1 w/o CSA", "P SSA-CSA (proposed)",
                 "R SSA-CSA + reputation layer"]}
        # brand-impersonation subset: URLs that mention a brand or imitate one
        Xb = V_a.Xt[t]
        bi = [FEATURE_NAMES.index(f) for f in ("bpi_n_brands", "bpi_typosquat", "bpi_homoglyph")]
        mask = (Xb[:, bi] > 0).any(axis=1) & (Xb[:, FEATURE_NAMES.index("bpi_brand_owned")] == 0)
        res["tests"][t]["brand_subset"] = {"n": int(mask.sum()), "phishing_share": float(d["y"][mask].mean()) if mask.any() else 0,
                                           "models": {m: metrics(d["y"][mask], preds[m][t][mask]) for m in preds}} if mask.sum() > 20 else None
        # ROC curves (down-sampled)
        res["tests"][t]["roc"] = {}
        for mname in ["B1 Lexical-RF", "B2 Lexical-LR", "B3 CharNgram-LR", "B4 LightGBM-G1G2",
                      "A1 w/o CSA", "P SSA-CSA (proposed)"]:
            fpr, tpr, _ = roc_curve(d["y"], preds[mname][t])
            idx = np.unique(np.linspace(0, len(fpr) - 1, 300).astype(int))
            res["tests"][t]["roc"][mname] = [fpr[idx].round(5).tolist(), tpr[idx].round(5).tolist()]
    imp = b_full.feature_importance(importance_type="gain")
    res["feature_importance"] = sorted(
        [[n, float(v)] for n, v in zip(b_full.feature_name(), imp)], key=lambda t: -t[1])
    res["feature_importance_no_csa"] = sorted(
        [[n, float(v)] for n, v in zip(all_feats, imp_o)], key=lambda t: -t[1])
    res["meta_weights"] = w_full
    res["seconds"] = round(time.time() - t0, 1)
    return res


def main():
    corpus = pd.read_csv(os.path.join(ROOT, "data", "corpus.csv.gz"))
    prev = {}
    if ONLY and os.path.exists(os.path.join(REPORTS, "results.json")):
        with open(os.path.join(REPORTS, "results.json")) as fh:
            prev = json.load(fh)
    if QUICK:
        corpus = corpus.sample(60000, random_state=1)
    tr, te = corpus[corpus.split == "train"], corpus[corpus.split == "test"]
    results = {**prev, "created": time.strftime("%Y-%m-%d %H:%M"), "corpus": {
        "n": int(len(corpus)), "by_source": corpus.groupby(["source", "label", "split"]).size()
        .rename("n").reset_index().to_dict(orient="records")}}

    # E1 + E2 share the same training set (PhiUSIIL only)
    tests = {"E1_in_distribution": {"df": te[te.source == "phiusiil"]},
             "E2_cross_dataset": {"df": te[te.source != "phiusiil"]}}
    if ONLY in (None, "A"):
        results["A_phiusiil_train"] = run_training_set(
            "phiusiil", tr[tr.source == "phiusiil"], tests,
            save_baseline_to=None if QUICK else os.path.join(ROOT, "models", "baseline_phiusiil"))
        _dump(results)

    # E4: composite without two sources
    unseen = ["iscx_benign", "phishtank2020"]
    tests = {"E4_unseen_sources": {"df": te[te.source.isin(unseen)]}}
    if ONLY in (None, "C"):
        results["C_unseen_sources"] = run_training_set("composite_minus2", tr[~tr.source.isin(unseen)], tests)
        _dump(results)

    # E3: composite (this is the deployed model)
    tests = {"E3_composite": {"df": te}}
    if ONLY in (None, "B"):
        results["B_composite"] = run_training_set(
            "composite", tr, tests, save_model_to=None if QUICK else os.path.join(ROOT, "models", "ssa_csa"))
    if not QUICK:  # deployment reputation list: built from all phishing URLs of the corpus
        ReputationLayer.build(TOP_DOMAINS, corpus.url[corpus.label == 1].tolist()).save(
            os.path.join(ROOT, "models", "reputation.json"))
    _dump(results)
    log("ALL DONE")


def _dump(results):
    name = "results_quick.json" if QUICK else "results.json"
    with open(os.path.join(REPORTS, name), "w") as fh:
        json.dump(results, fh, indent=1)


if __name__ == "__main__":
    main()
