"""
Additional experiments for Chapter 3 of the thesis.

  E5  Temporal validation      : phishing of 2020-2024 for training -> phishing feed of 2026 for testing
  E6  Statistical significance : bootstrap confidence intervals + McNemar tests
  E7  Calibration & threshold  : reliability curve, Brier score, ECE, operating point at FPR = 1 %
  E8  Effect of the number of counterfactual draws m in {1, 2, 4}
  E9  Adversarial evasion      : seven label-preserving attacker transformations of phishing URLs
  E10 Error analysis           : automatic bucketing of false positives and false negatives

Outputs: reports/extra.json, reports/figures/*.png, reports/tables/*.csv
Usage:   python scripts/run_extra_experiments.py [--skip-train]
"""
import json
import os
import random
import re
import sys
import time

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sklearn.metrics import (accuracy_score, average_precision_score, brier_score_loss,  # noqa: E402
                             confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score)

from phishlens.augment import _rebuild, random_legit_path  # noqa: E402
from phishlens.features import FEATURE_NAMES, extract  # noqa: E402
from phishlens.model import SSADetector, prepare_url  # noqa: E402
from phishlens.segmenter import segment  # noqa: E402

REPORTS = os.path.join(ROOT, "reports")
PRED = os.path.join(REPORTS, "predictions")
os.makedirs(PRED, exist_ok=True)
SEED = 2026


def log(*a):
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


def metrics(y, p, thr=0.5):
    yhat = (p >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, yhat, labels=[0, 1]).ravel()
    m = {"accuracy": accuracy_score(y, yhat), "precision": precision_score(y, yhat, zero_division=0),
         "recall": recall_score(y, yhat, zero_division=0), "f1": f1_score(y, yhat, zero_division=0),
         "fpr": fp / max(fp + tn, 1), "fnr": fn / max(fn + tp, 1), "n": int(len(y)), "threshold": thr}
    if len(set(y)) > 1:
        m["roc_auc"] = roc_auc_score(y, p)
        m["pr_auc"] = average_precision_score(y, p)
    return {k: (round(float(v), 5) if isinstance(v, float) else v) for k, v in m.items()}


# --------------------------------------------------------------- attacks (E9)
_WORDS = ("about company news products services support catalog partners careers contacts "
          "delivery payment reviews blog help faq pricing team locations").split()
_VOW, _CON = "aeiou", "bcdfghklmnprstv"


def _natural_word(rng, n=3):
    return "".join(rng.choice(_CON) + rng.choice(_VOW) for _ in range(n))


def atk_www(u, rng):
    s = segment(u)
    if s.is_ip or s.subdomain:
        return u
    return _rebuild(s, s.scheme or "http", "www." + s.host, s.path, s.query, s.fragment)


def atk_https(u, rng):
    s = segment(u)
    return _rebuild(s, "https", s.host, s.path, s.query, s.fragment)


def atk_benign_path(u, rng):
    s = segment(u)
    extra = "/" + rng.choice(_WORDS) + "/" + rng.choice(_WORDS)
    path = (s.path.rstrip("/") + extra) if s.path not in ("", "/") else extra
    return _rebuild(s, s.scheme or "http", s.host, path, s.query, s.fragment)


def atk_tld_com(u, rng):
    s = segment(u)
    if s.is_ip or not s.registered_label or s.suffix == "com":
        return u
    host = ((s.subdomain + ".") if s.subdomain else "") + s.registered_label + ".com"
    return _rebuild(s, s.scheme or "http", host, s.path, s.query, s.fragment)


_LURE = re.compile(r"(login|signin|sign-in|verify|verification|secure|security|account|update|confirm|"
                   r"auth|webscr|password|wallet|billing|invoice|payment|unlock|suspend|support)", re.I)


def atk_drop_lures(u, rng):
    s = segment(u)
    path = _LURE.sub(lambda m: rng.choice(_WORDS), s.path)
    query = _LURE.sub(lambda m: rng.choice(_WORDS), s.query)
    host = s.host
    if not s.is_ip and s.subdomain:
        sub = _LURE.sub(lambda m: rng.choice(_WORDS), s.subdomain)
        host = sub + "." + s.registered_domain
    return _rebuild(s, s.scheme or "http", host, path, query, s.fragment)


def atk_natural_label(u, rng):
    """Attacker re-registers the campaign under a pronounceable, brand-free label."""
    s = segment(u)
    if s.is_ip or not s.registered_label:
        return u
    host = ((s.subdomain + ".") if s.subdomain else "") + _natural_word(rng) + "." + s.suffix
    return _rebuild(s, s.scheme or "http", host, s.path, s.query, s.fragment)


def atk_all(u, rng):
    for f in (atk_natural_label, atk_drop_lures, atk_tld_com, atk_benign_path, atk_https, atk_www):
        u = f(u, rng)
    return u


ATTACKS = {
    "A1 add www": atk_www,
    "A2 switch to HTTPS": atk_https,
    "A3 append benign path": atk_benign_path,
    "A4 move to .com": atk_tld_com,
    "A5 remove lure words": atk_drop_lures,
    "A6 neutral domain label": atk_natural_label,
    "A7 all combined": atk_all,
}


# --------------------------------------------------------------- helpers
def bootstrap_ci(y, p, fn, n_boot=1000, seed=SEED):
    rng = np.random.RandomState(seed)
    y, p = np.asarray(y), np.asarray(p)
    vals = []
    idx_all = np.arange(len(y))
    for _ in range(n_boot):
        idx = rng.choice(idx_all, size=len(idx_all), replace=True)
        if len(set(y[idx])) < 2:
            continue
        vals.append(fn(y[idx], p[idx]))
    lo, hi = np.percentile(vals, [2.5, 97.5])
    return round(float(np.mean(vals)), 5), round(float(lo), 5), round(float(hi), 5)


def mcnemar(y, p1, p2, thr=0.5):
    c1 = (np.asarray(p1) >= thr).astype(int) == np.asarray(y)
    c2 = (np.asarray(p2) >= thr).astype(int) == np.asarray(y)
    b = int(np.sum(c1 & ~c2))     # model 1 right, model 2 wrong
    c = int(np.sum(~c1 & c2))
    if b + c == 0:
        return {"b": b, "c": c, "chi2": 0.0, "p_value": 1.0}
    chi2 = (abs(b - c) - 1) ** 2 / (b + c)      # with continuity correction
    from math import erfc, sqrt
    p_value = erfc(sqrt(chi2 / 2))              # 1 df chi-square survival function
    return {"b": b, "c": c, "chi2": round(float(chi2), 3), "p_value": float(f"{p_value:.3e}")}


def ece(y, p, bins=10):
    y, p = np.asarray(y), np.asarray(p)
    edges = np.linspace(0, 1, bins + 1)
    total, e = len(y), 0.0
    curve = []
    for i in range(bins):
        m = (p >= edges[i]) & (p < edges[i + 1] if i < bins - 1 else p <= 1.0)
        if m.sum() == 0:
            curve.append({"bin": round((edges[i] + edges[i + 1]) / 2, 3), "n": 0, "conf": None, "freq": None})
            continue
        conf, freq = float(p[m].mean()), float(y[m].mean())
        e += m.sum() / total * abs(conf - freq)
        curve.append({"bin": round((edges[i] + edges[i + 1]) / 2, 3), "n": int(m.sum()),
                      "conf": round(conf, 4), "freq": round(freq, 4)})
    return round(float(e), 5), curve


def domain_bucket(url, mod=10):
    import hashlib
    d = segment(url).registered_domain or segment(url).host
    return int(hashlib.md5(d.encode()).hexdigest()[:8], 16) % mod


def main():
    skip_train = "--skip-train" in sys.argv
    corpus = pd.read_csv(os.path.join(ROOT, "data", "corpus.csv.gz"))
    tr, te = corpus[corpus.split == "train"], corpus[corpus.split == "test"]
    te_urls = [prepare_url(u) for u in te.url]
    y_te = te.label.astype(int).values
    path_json = os.path.join(REPORTS, "extra.json")
    res = json.load(open(path_json)) if os.path.exists(path_json) else {}
    res["created"] = time.strftime("%Y-%m-%d %H:%M")

    # ---------------------------------------------------------------- models
    P = SSADetector.load(os.path.join(ROOT, "models", "ssa_csa"))

    def get_preds(name, builder):
        f = os.path.join(PRED, f"{name}.npy")
        if os.path.exists(f):
            return np.load(f)
        det = builder()
        p = det.predict_proba(te_urls)
        np.save(f, p)
        return p

    p_P = get_preds("P", lambda: P)
    log("P predictions ready")

    if not skip_train:
        def train_b4():
            log("training B4 (composite, structural G1+G2, no CSA)")
            d = SSADetector(use_ngram=False, use_csa=False, use_snm=False,
                            feature_groups=["G1_global", "G2_segments"], verbose=True)
            return d.fit(tr.url.tolist(), tr.label.values)

        def train_a1():
            log("training A1 (full method without CSA)")
            d = SSADetector(use_csa=False, verbose=True)
            return d.fit(tr.url.tolist(), tr.label.values)

        p_B4 = get_preds("B4", train_b4)
        p_A1 = get_preds("A1", train_a1)
    else:
        p_B4, p_A1 = np.load(os.path.join(PRED, "B4.npy")), np.load(os.path.join(PRED, "A1.npy"))
    log("baseline predictions ready")

    # ------------------------------------------------- E6 significance
    log("E6: bootstrap confidence intervals and McNemar tests")
    models = {"P SSA-CSA (proposed)": p_P, "B4 LightGBM-G1G2": p_B4, "A1 w/o CSA": p_A1}
    e6 = {"ci": {}, "mcnemar": {}}
    for name, p in models.items():
        e6["ci"][name] = {
            "accuracy": bootstrap_ci(y_te, p, lambda a, b: accuracy_score(a, (b >= 0.5).astype(int))),
            "f1": bootstrap_ci(y_te, p, lambda a, b: f1_score(a, (b >= 0.5).astype(int))),
            "roc_auc": bootstrap_ci(y_te, p, roc_auc_score),
        }
    e6["mcnemar"]["P vs B4"] = mcnemar(y_te, p_P, p_B4)
    e6["mcnemar"]["P vs A1"] = mcnemar(y_te, p_P, p_A1)
    res["E6_significance"] = e6

    # ------------------------------------------------- E7 calibration & threshold
    log("E7: calibration and operating point")
    buck = np.array([domain_bucket(u) for u in te_urls])
    val, fin = buck < 3, buck >= 3          # 30 % / 70 % of test domains
    brier = float(brier_score_loss(y_te, p_P))
    e_val, curve = ece(y_te, p_P)
    # threshold at FPR = 1 % chosen on the validation part, evaluated on the final part
    neg = p_P[val][y_te[val] == 0]
    thr1 = float(np.quantile(neg, 0.99))
    neg05 = float(np.quantile(neg, 0.995))
    res["E7_calibration"] = {
        "brier": round(brier, 5), "ece": e_val, "reliability": curve,
        "threshold_default": metrics(y_te[fin], p_P[fin], 0.5),
        "threshold_fpr1": {**metrics(y_te[fin], p_P[fin], thr1), "chosen_on": "validation domains (30 %)"},
        "threshold_fpr05": metrics(y_te[fin], p_P[fin], neg05),
        "thresholds": {"fpr1": round(thr1, 4), "fpr05": round(neg05, 4)},
    }

    # ------------------------------------------------- E9 adversarial evasion
    log("E9: adversarial evasion")
    rng = random.Random(7)
    ph_idx = np.where(y_te == 1)[0]
    sample = ph_idx if len(ph_idx) <= 40000 else np.random.RandomState(SEED).choice(ph_idx, 40000, replace=False)
    base_urls = [te_urls[i] for i in sample]
    e9 = {"n": int(len(sample)), "baseline_recall": {}, "attacks": {}}
    for name, p in models.items():
        e9["baseline_recall"][name] = round(float((p[sample] >= 0.5).mean()), 5)
    for aname, fn in ATTACKS.items():
        mod = [fn(u, rng) for u in base_urls]
        changed = float(np.mean([a != b for a, b in zip(mod, base_urls)]))
        row = {"changed_share": round(changed, 4)}
        for mname, det in (("P SSA-CSA (proposed)", P),):
            row[mname] = round(float((det.predict_proba(mod) >= 0.5).mean()), 5)
        e9["attacks"][aname] = row
        log("   attack", aname, row)
    res["E9_adversarial"] = e9

    # ------------------------------------------------- E10 error analysis
    log("E10: error analysis")
    yhat = (p_P >= 0.5).astype(int)
    fp_idx = np.where((yhat == 1) & (y_te == 0))[0]
    fn_idx = np.where((yhat == 0) & (y_te == 1))[0]
    rs = np.random.RandomState(SEED)
    fp_s = rs.choice(fp_idx, min(300, len(fp_idx)), replace=False)
    fn_s = rs.choice(fn_idx, min(300, len(fn_idx)), replace=False)

    def bucket_fp(u):
        f = extract(u, P.snm)
        if f["is_ip"]:
            return "IP address host"
        if f["suffix_private"] or f["abused_service"]:
            return "shared / free hosting platform"
        if f["bpi_n_brands"] > 0 and not f["bpi_brand_owned"]:
            return "brand token on a foreign domain"
        if f["has_hex_token"] or f["has_b64_token"] or f["skel_random_tokens"] > 0:
            return "long random-looking tokens in the path"
        if f["kw_score"] >= 2:
            return "lure vocabulary in the URL"
        if f["tld_code"] == 0 or f["tld_code"] > 100:
            return "rare top-level domain"
        if f["path_ext_suspicious"]:
            return "server-side script extension in the path"
        if f["url_len"] > 110 or f["path_depth"] >= 5:
            return "very long or deep path"
        if f["snm_label_mean"] > 3.2 or f["snm_sub_mean"] > 3.2:
            return "unnatural domain or subdomain"
        if f["label_hyphens"] >= 2 or f["label_len"] >= 18:
            return "long hyphenated domain name"
        if f["skel_max_digit_run"] >= 4 or f["digit_ratio"] > 0.15:
            return "numeric identifiers in the URL"
        if f["n_subdomains"] >= 2:
            return "multi-level subdomain of a legitimate site"
        return "other"

    def bucket_fn(u):
        f = extract(u, P.snm)
        bare = f["path_depth"] <= 1 and f["query_len"] == 0
        if f["bpi_brand_owned"]:
            return "hosted on a brand-owned domain"
        if bare and f["snm_label_mean"] < 3.0 and f["bpi_n_brands"] == 0 and f["kw_score"] == 0:
            return "bare host with a natural, brand-free name"
        if bare:
            return "bare host, other"
        if f["kw_score"] == 0 and f["path_depth"] >= 2:
            return "deep path on a compromised legitimate-looking site"
        if f["snm_label_mean"] < 2.6 and f["bpi_n_brands"] == 0:
            return "natural-looking domain name with a path"
        if f["tld_code"] in (1, 2, 3):
            return "common TLD (.com/.org/.net), weak structural evidence"
        return "other"

    def summarise(idx, fn_bucket):
        buckets = {}
        for i in idx:
            b = fn_bucket(te_urls[i])
            buckets.setdefault(b, []).append(i)
        out = []
        for b, items in sorted(buckets.items(), key=lambda kv: -len(kv[1])):
            out.append({"bucket": b, "n": len(items), "share": round(len(items) / len(idx), 4),
                        "examples": [{"url": te_urls[j][:120], "p": round(float(p_P[j]), 3),
                                      "source": te.iloc[j].source} for j in items[:4]]})
        return out

    res["E10_errors"] = {
        "n_fp": int(len(fp_idx)), "n_fn": int(len(fn_idx)),
        "fp_rate": round(float(len(fp_idx) / (y_te == 0).sum()), 5),
        "fn_rate": round(float(len(fn_idx) / (y_te == 1).sum()), 5),
        "fp_buckets": summarise(fp_s, bucket_fp), "fn_buckets": summarise(fn_s, bucket_fn),
    }
    with open(os.path.join(REPORTS, "extra.json"), "w") as fh:
        json.dump(res, fh, indent=1)
    log("E6/E7/E9/E10 written")

    # ------------------------------------------------- E8 number of CSA draws
    if not skip_train:
        log("E8: number of counterfactual draws")
        sub = tr.sample(250_000, random_state=SEED)
        e8 = {}
        for m in (1, 2, 4):
            d = SSADetector(csa_copies=m, verbose=False).fit(sub.url.tolist(), sub.label.values)
            p = d.predict_proba(te_urls)
            from phishlens.augment import counterfactual
            r2 = random.Random(99)
            tw = [counterfactual(u, int(yy), r2) for u, yy in zip(te_urls, y_te)]
            p_cf = d.predict_proba(tw)
            e8[f"m={m}"] = {**metrics(y_te, p),
                            "cfr": round(float(((p >= 0.5) != (p_cf >= 0.5)).mean()), 5)}
            log("   ", m, e8[f"m={m}"])
        # reference: no augmentation at all
        d0 = SSADetector(use_csa=False, verbose=False).fit(sub.url.tolist(), sub.label.values)
        p0 = d0.predict_proba(te_urls)
        from phishlens.augment import counterfactual
        r3 = random.Random(99)
        tw0 = [counterfactual(u, int(yy), r3) for u, yy in zip(te_urls, y_te)]
        e8["m=0 (no CSA)"] = {**metrics(y_te, p0),
                              "cfr": round(float(((p0 >= 0.5) != (d0.predict_proba(tw0) >= 0.5)).mean()), 5)}
        res["E8_copies"] = e8
        with open(os.path.join(REPORTS, "extra.json"), "w") as fh:
            json.dump(res, fh, indent=1)
        log("E8 written")

        # --------------------------------------------- E5 temporal validation
        log("E5: temporal validation")
        # phishing collected up to 2025 for training; the 2026 campaigns (Phishing.Database snapshot and the
        # OpenPhish URLs first seen in 2026) for testing
        old_ph = {"phiusiil", "phishtank2020", "openphish2025"}
        new_ph = {"phishdb2026", "openphish2026"}
        tr_t = tr[(tr.label == 0) | (tr.source.isin(old_ph))]
        te_t = te[(te.label == 0) | (te.source.isin(new_ph))]
        d = SSADetector(verbose=True).fit(tr_t.url.tolist(), tr_t.label.values)
        urls_t = [prepare_url(u) for u in te_t.url]
        y_t = te_t.label.astype(int).values
        p_t = d.predict_proba(urls_t)
        e5 = {"train_n": int(len(tr_t)), "test_n": int(len(te_t)),
              "proposed": metrics(y_t, p_t)}
        d2 = SSADetector(use_ngram=False, use_csa=False, use_snm=False,
                         feature_groups=["G1_global", "G2_segments"], verbose=False)
        d2.fit(tr_t.url.tolist(), tr_t.label.values)
        e5["baseline_B4"] = metrics(y_t, d2.predict_proba(urls_t))
        # reference point: the model of E3, which has seen 2026 phishing during training
        mask = te.index.isin(te_t.index)
        e5["E3_model_same_test"] = metrics(y_te[mask], p_P[mask])
        res["E5_temporal"] = e5
        with open(os.path.join(REPORTS, "extra.json"), "w") as fh:
            json.dump(res, fh, indent=1)
        log("E5 written")

    log("ALL EXTRA EXPERIMENTS DONE")


if __name__ == "__main__":
    main()
