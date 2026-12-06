"""
Periodic retraining of the SSA-CSA detector on fresh phishing (experiment E16 and the
"Model" page of the application).

    python scripts/update_model.py                 # sync the feed, retrain, evaluate, apply if accepted
    python scripts/update_model.py --no-sync --cutoff 2026-09-20 --holdout-from 2026-09-23 --name e16_feed

Steps
  1. Sync the dated phishing feed (phishlens/feeds.py).
  2. Additions: feed URLs first seen within --window-days before the cutoff that the corpus does
     not contain; at most --cap URLs per registered domain (minus the phishing the corpus already
     has on that domain), domains of the E14 material excluded; split train/test by the same
     domain hash as the corpus.
  2b. The user's corrections (button "This is not phishing" / "Report phishing", data/history.sqlite3) are
     added as labelled examples, with guards against whitewashing: a "not phishing" mark counts only while
     the domain is still trusted by the user, never for a domain that occurs anywhere in the phishing feed
     or in the phishing of the corpus, at most --feedback-cap URLs per domain; domains of the test split and
     of the E14 material are skipped so that no evaluation set changes. They enter training only.
  3. Train a candidate with exactly the same code and configuration as the current model.
  4. Compare candidate and current model on
       fresh  - feed URLs first seen on or after --holdout-from (never used for training);
                all of them and those on domains absent from the candidate's training data;
       E3     - the test split of the original sources (accuracy, recall, FPR, ROC-AUC);
       CFR    - counterfactual flip rate on 20,000 E3 test URLs;
       E14    - false alarms on legitimate links from real pages (if the material is present).
  5. Accept the candidate only if it detects at least as much fresh phishing and does not make the
     legitimate side or the robustness worse beyond fixed tolerances; then models/current.json
     points to it and the application loads it (no restart needed).
"""
import argparse
import hashlib
import json
import os
import random
import sys
import time
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from phishlens.augment import counterfactual  # noqa: E402
from phishlens.feeds import FeedStore  # noqa: E402
from phishlens.model import SSADetector, prepare_url  # noqa: E402
from phishlens.segmenter import segment  # noqa: E402

MODELS = os.path.join(ROOT, "models")
POINTER = os.path.join(MODELS, "current.json")
ORIGINAL = {"phiusiil", "dmoz_good", "iscx_benign", "phishtank2020", "phishdb2026", "top_domains",
            "openphish2025", "openphish2026"}
TOL = {"fresh_recall": 0.005, "e3_fpr": 0.005, "e14": 0.01, "cfr": 0.02}   # allowed deterioration per update
# allowed deterioration against the anchor (the model before the first update), so that small steps that each
# pass the per-update tolerances cannot add up to a large loss over many updates
TOL_ANCHOR = {"e3_fpr": 0.005, "e14": 0.01}
TEST_SHARE = 20


def log(*a):
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


def current():
    if os.path.exists(POINTER):
        return json.load(open(POINTER))
    return {"model": "e15_enriched", "corpus": "corpus_e15.csv.gz", "data_until": "2026-09-20"}


def split_of(rd):
    return "test" if int(hashlib.md5(rd.encode()).hexdigest()[:8], 16) % 100 < TEST_SHARE else "train"


def seg(u):
    try:
        p = prepare_url(u)
        return p, segment(p)
    except Exception:  # noqa: BLE001
        return None, None


def ci(h, n=2000, seed=7):
    h = np.asarray(h, float)
    if not len(h):
        return [0.0, 0.0]
    b = np.random.default_rng(seed).choice(h, size=(n, len(h))).mean(1)
    return [float(np.percentile(b, 2.5)), float(np.percentile(b, 97.5))]


def mcnemar(a, b):
    from scipy.stats import binomtest
    x, y = int((a & ~b).sum()), int((~a & b).sum())
    return {"only_current": x, "only_candidate": y, "p": float(binomtest(x, x + y, 0.5).pvalue) if x + y else 1.0}


def e14_material():
    p = os.path.join(ROOT, "reports", "realpages_scores.csv.gz")
    if not os.path.exists(p):
        return None
    sc = pd.read_csv(p)
    return sc[~sc.same_site & ~sc.local].reset_index(drop=True)


def shared_platform(u):
    """True for URLs on a shared hosting platform (private section of the Public Suffix List)."""
    p, s = seg(u)
    return bool(s is not None and s.suffix_private)


def build_additions(corpus, feed, cutoff, window_days, cap, exclude_dom, keep_platform_share=True):
    start = (datetime.strptime(cutoff, "%Y-%m-%d") - timedelta(days=window_days)).strftime("%Y-%m-%d")
    cand = feed.between(start, cutoff)
    known = set(corpus.url)
    ph_count = corpus[corpus.label == 1].reg_domain.value_counts().to_dict()
    rows = []
    for u, t in zip(cand.url, cand.first_seen):
        p, s = seg(u)
        if p is None or not s.host or p in known or u in known:
            continue
        rd = s.registered_domain or s.host
        if rd in exclude_dom:
            continue
        rows.append((p, rd, int(t)))
    add = pd.DataFrame(rows, columns=["url", "reg_domain", "first_seen"]).drop_duplicates("url")
    add = add.sort_values(["first_seen", "url"], ascending=[False, True], kind="mergesort").reset_index(drop=True)  # newest first
    add["rank"] = add.groupby("reg_domain").cumcount()
    add = add[add["rank"] < cap - add.reg_domain.map(lambda d: ph_count.get(d, 0)).clip(upper=cap)]
    add = add.drop(columns="rank")
    info = {}
    if keep_platform_share and len(add):
        # recent phishing sits on free hosting platforms (pages.dev, github.io, vercel.app ...) far more often than
        # the phishing of the corpus, while the legitimate class has few pages of such platforms; adding them
        # unchanged would teach the model that the platform itself means phishing. The platform share of the
        # additions is therefore kept at the share in the phishing already in the corpus.
        ph = corpus[corpus.label == 1].url
        target = float(ph.sample(min(50_000, len(ph)), random_state=16).map(shared_platform).mean())
        on = add.url.map(shared_platform).to_numpy()
        n_off = int((~on).sum())
        keep_on = int(round(target / (1 - target) * n_off))
        info = {"platform_share_corpus": target, "platform_share_feed": float(on.mean()),
                "platform_rows_feed": int(on.sum()), "platform_rows_kept": min(keep_on, int(on.sum()))}
        if on.sum() > keep_on:
            plat_rows = add[on].sample(keep_on, random_state=16)
            add = pd.concat([add[~on], plat_rows])
    add["label"] = 1
    add["source"] = "feed_" + cutoff[:7].replace("-", "")
    add["split"] = [split_of(d) for d in add.reg_domain]
    return add, start, info


def build_feedback(corpus, feed, db_path, exclude_dom, cap):
    """Labelled examples from the user's corrections (see the docstring, step 2b)."""
    import sqlite3
    info = {"marks": 0, "legitimate": 0, "phishing": 0, "skipped": {}}
    empty = pd.DataFrame(columns=["url", "label", "source", "reg_domain", "split"])
    if not os.path.exists(db_path):
        return empty, info
    con = sqlite3.connect(db_path)
    try:
        rows = con.execute("SELECT id, url, domain, label FROM feedback ORDER BY id").fetchall()
        trusted = {d for (d,) in con.execute("SELECT domain FROM user_trust")}
    except sqlite3.Error:
        return empty, info
    finally:
        con.close()
    info["marks"] = len(rows)
    last = {}
    for _, u, d, lab in rows:                        # the latest mark for a URL wins
        p, sg = seg(u)
        if p is None or sg is None or not sg.host or sg.is_ip:
            continue
        last[p] = (lab, sg.registered_domain or sg.host)
    feed_dom = set()
    for u in feed.df.url:
        _, sg = seg(u)
        if sg is not None:
            feed_dom.add(sg.registered_domain or sg.host)
    corpus_ph = set(corpus.reg_domain[corpus.label == 1].dropna())
    test_dom = set(corpus.reg_domain[corpus.split == "test"].dropna())
    known = set(corpus.url)
    out, per_dom = [], {}

    def skip(why):
        info["skipped"][why] = info["skipped"].get(why, 0) + 1

    for p, (lab, rd) in last.items():
        if p in known:
            skip("already in the corpus")
        elif rd in exclude_dom or rd in test_dom:
            skip("domain of an evaluation set")
        elif lab == "legitimate" and rd not in trusted:
            skip("no longer trusted by the user")
        elif lab == "legitimate" and (rd in feed_dom or rd in corpus_ph):
            skip("domain has phishing records")
        elif per_dom.get(rd, 0) >= cap:
            skip("per-domain cap")
        else:
            per_dom[rd] = per_dom.get(rd, 0) + 1
            out.append((p, 1 if lab == "phishing" else 0, "user_feedback", rd, "train"))
            info["phishing" if lab == "phishing" else "legitimate"] += 1
    return pd.DataFrame(out, columns=["url", "label", "source", "reg_domain", "split"]), info


def logit(p):
    return float(np.log(p / (1 - p)))


def prior_shift(corpus_ref, share_new, base_info=None):
    """Log-odds by which the additions raised the prior of phishing in the training data. Subtracting it from
    the meta-learner's intercept restores the base rate the operating threshold was set for (the standard
    correction for a change of class priors), so that adding phishing does not by itself raise the false
    alarms on legitimate links. It depends only on the training data, never on test results. When the current
    model was itself corrected, its reference share is kept, so repeated updates never drift away from it."""
    ref = (base_info or {}).get("prior_correction", {}).get("ref_share")
    if ref is None:
        ref = corpus_ref[corpus_ref.split == "train"].label.mean()
    return logit(share_new) - logit(ref), float(ref)


def evaluate(models, corpus_new, feed, holdout_from, e14):
    res = {}
    train_urls = set(corpus_new.url[corpus_new.split == "train"])
    train_dom = set(corpus_new.reg_domain[corpus_new.split == "train"].dropna())
    # fresh phishing after the cutoff
    fr = feed.between(holdout_from, None)
    fu, unseen = [], []
    for u in dict.fromkeys(fr.url):
        p, s = seg(u)
        if p is None or p in train_urls:
            continue
        fu.append(p)
        unseen.append((s.registered_domain or s.host) not in train_dom)
    unseen = np.array(unseen, bool)
    hits = {k: m.predict_proba(fu) >= 0.5 for k, m in models.items()} if fu else {}
    res["fresh"] = {"from": holdout_from, "n": len(fu), "n_unseen_domains": int(unseen.sum())}
    for k, h in hits.items():
        res["fresh"][k] = {"recall": float(h.mean()), "ci95": ci(h),
                           "recall_unseen": float(h[unseen].mean()) if unseen.any() else None,
                           "ci95_unseen": ci(h[unseen])}
    if len(hits) == 2:
        res["fresh"]["mcnemar"] = mcnemar(hits["current"], hits["candidate"])
    log("fresh phishing evaluated:", len(fu), "URLs")
    # E3: test split of the original sources
    test = corpus_new[(corpus_new.split == "test") & corpus_new.source.isin(ORIGINAL)]
    urls = [prepare_url(u) for u in test.url]
    y = test.label.to_numpy() == 1
    from sklearn.metrics import roc_auc_score
    res["E3"] = {"n": len(urls)}
    P = {}
    for k, m in models.items():
        p = m.predict_proba(urls)
        P[k] = p
        pr = p >= 0.5
        tp = int((pr & y).sum())
        r = {"accuracy": float((pr == y).mean()), "precision": tp / max(1, int(pr.sum())),
             "recall": float(pr[y].mean()), "fpr": float(pr[~y].mean()), "roc_auc": float(roc_auc_score(y, p))}
        r["f1"] = 2 * r["precision"] * r["recall"] / max(1e-9, r["precision"] + r["recall"])
        res["E3"][k] = r
    if len(P) == 2:
        res["E3"]["mcnemar"] = mcnemar((P["current"] >= 0.5) == y, (P["candidate"] >= 0.5) == y)
    log("E3 evaluated")
    # test domains of the added phishing (historical feed, not used for training)
    ft = corpus_new[(corpus_new.split == "test") & corpus_new.source.str.startswith("feed_")]
    if len(ft):
        fu2 = [prepare_url(u) for u in ft.url]
        res["feed_test"] = {"n": len(fu2), **{k: float((m.predict_proba(fu2) >= 0.5).mean()) for k, m in models.items()}}
    # CFR
    rng = np.random.default_rng(15)
    idx = rng.choice(len(urls), size=min(20_000, len(urls)), replace=False)
    su, sy = [urls[i] for i in idx], y[idx]
    res["CFR"] = {k: {} for k in models}
    for mode in ("all", "scheme", "www", "path"):
        r = random.Random(99)
        tw = [counterfactual(u, int(l), r, mode=mode) for u, l in zip(su, sy)]
        ch = np.array([a != b for a, b in zip(tw, su)])
        for k, m in models.items():
            a, b = m.predict_proba(su) >= 0.5, m.predict_proba(tw) >= 0.5
            res["CFR"][k][mode] = float((a != b)[ch].mean()) if mode != "all" else float((a != b).mean())
    log("CFR evaluated")
    # E14
    if e14 is not None:
        eu = [prepare_url(u) for u in e14.url]
        res["E14"] = {"n": len(eu)}
        pe = {}
        for k, m in models.items():
            pe[k] = m.predict_proba(eu) >= 0.5
            sub = {}
            for name, mask in (("sites_kz", (e14.set == "sites") & (e14.group == "kz")),
                               ("sites_ru", (e14.set == "sites") & (e14.group == "ru")),
                               ("sites_global", (e14.set == "sites") & (e14.group == "global")),
                               ("links", e14.set == "links"), ("hosting", e14.platform)):
                mm = mask.to_numpy()
                sub[name] = float(pe[k][mm].mean())
            res["E14"][k] = {"false_alarms": float(pe[k].mean()), "ci95": ci(pe[k]), "subsets": sub}
        if len(pe) == 2:
            res["E14"]["mcnemar"] = mcnemar(pe["current"], pe["candidate"])
        log("E14 evaluated")
    return res


def decide(res, anchor=None):
    c, n = "current", "candidate"
    anchor = anchor or {}
    checks = {
        "fresh_recall": res["fresh"][n]["recall"] >= res["fresh"][c]["recall"] - TOL["fresh_recall"] if res["fresh"]["n"] else True,
        "e3_fpr": res["E3"][n]["fpr"] <= res["E3"][c]["fpr"] + TOL["e3_fpr"],
        "cfr": res["CFR"][n]["all"] <= res["CFR"][c]["all"] + TOL["cfr"],
    }
    if "E14" in res:
        checks["e14"] = res["E14"][n]["false_alarms"] <= res["E14"][c]["false_alarms"] + TOL["e14"]
    if "e3_fpr" in anchor:
        checks["anchor_e3_fpr"] = res["E3"][n]["fpr"] <= anchor["e3_fpr"] + TOL_ANCHOR["e3_fpr"]
    if "e14" in anchor and "E14" in res:
        checks["anchor_e14"] = res["E14"][n]["false_alarms"] <= anchor["e14"] + TOL_ANCHOR["e14"]
    return all(checks.values()), checks


def anchor_of(cur, res):
    """Metrics of the anchor model: kept from the pointer, or taken from the current model at the first update."""
    if cur.get("anchor"):
        return cur["anchor"]
    a = {"model": cur["model"], "e3_fpr": res["E3"]["current"]["fpr"]}
    if "E14" in res:
        a["e14"] = res["E14"]["current"]["false_alarms"]
    return a


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-sync", action="store_true")
    ap.add_argument("--cutoff", help="last day (exclusive) of phishing added to training, YYYY-MM-DD")
    ap.add_argument("--holdout-from", help="first day of the fresh evaluation set, YYYY-MM-DD")
    ap.add_argument("--holdout-days", type=int, default=7)
    ap.add_argument("--gap-days", type=int, default=3)
    ap.add_argument("--window-days", type=int, default=365)
    ap.add_argument("--cap", type=int, default=2)
    ap.add_argument("--name")
    ap.add_argument("--no-apply", action="store_true")
    ap.add_argument("--eval-only", action="store_true", help="evaluate an existing --name model")
    ap.add_argument("--no-platform-balance", action="store_true",
                    help="add the phishing of shared hosting platforms without rebalancing (variant of E16)")
    ap.add_argument("--no-prior-correction", action="store_true")
    ap.add_argument("--sync-only", action="store_true", help="only update the phishing feed")
    ap.add_argument("--no-feedback", action="store_true", help="do not use the user's corrections")
    ap.add_argument("--feedback-cap", type=int, default=3, help="user-labelled URLs per registered domain")
    ap.add_argument("--feedback-db", default=os.path.join(ROOT, "data", "history.sqlite3"))
    a = ap.parse_args()

    cur = current()
    log("current model:", cur["model"])
    feed = FeedStore(ROOT)
    if not a.no_sync:
        log("syncing the phishing feed ...")
        log("feed:", feed.sync(log=log))
    if a.sync_only:
        log("feed:", len(feed.df), "URLs, newest", feed.newest())
        return
    if feed.df.empty:
        log("the feed is empty - nothing to train on")
        sys.exit(1)
    today = datetime.now(timezone.utc).date()
    holdout_from = a.holdout_from or (today - timedelta(days=a.holdout_days)).isoformat()
    cutoff = a.cutoff or (datetime.strptime(holdout_from, "%Y-%m-%d").date() - timedelta(days=a.gap_days)).isoformat()
    name = a.name or "update_" + today.strftime("%Y%m%d")
    log(f"additions: first seen before {cutoff}; fresh evaluation: first seen on or after {holdout_from}")

    corpus = pd.read_csv(os.path.join(ROOT, "data", cur["corpus"]))
    e14 = e14_material()
    excl = set()
    if e14 is not None:
        excl = {seg(u)[1].registered_domain for u in e14.url if seg(u)[1] is not None} - {None}
    corpus_path = os.path.join(ROOT, "data", f"corpus_{name}.csv.gz")
    out_dir = os.path.join(MODELS, name)
    if a.eval_only:
        new = pd.read_csv(corpus_path)
    else:
        add, start, ainfo = build_additions(corpus, feed, cutoff, a.window_days, a.cap, excl,
                                            keep_platform_share=not a.no_platform_balance)
        if ainfo:
            log("shared hosting platforms: {:.1%} of the feed vs {:.1%} of the corpus phishing; kept {} of {} rows".format(
                ainfo["platform_share_feed"], ainfo["platform_share_corpus"], ainfo["platform_rows_kept"], ainfo["platform_rows_feed"]))
        log(f"added phishing: {len(add)} URLs on {add.reg_domain.nunique()} domains "
            f"({(add.split == 'train').sum()} train / {(add.split == 'test').sum()} test), window {start} - {cutoff}")
        fb, finfo = (pd.DataFrame(), {"used": False}) if a.no_feedback else \
            build_feedback(corpus, feed, a.feedback_db, excl, a.feedback_cap)
        if not a.no_feedback:
            log(f"user corrections: {finfo['marks']} marks -> {finfo['legitimate']} legitimate and "
                f"{finfo['phishing']} phishing examples; skipped {finfo['skipped']}")
        new = pd.concat([corpus, add.drop(columns="first_seen"), fb], ignore_index=True).sample(frac=1.0, random_state=16)
        new.to_csv(corpus_path, index=False, compression="gzip")
        tr = new[new.split == "train"]
        base_info = SSADetector.load(os.path.join(MODELS, cur["model"])).info
        log(f"training the candidate on {len(tr)} URLs (phishing share {tr.label.mean():.3f}) ...")
        t0 = time.time()
        det = SSADetector(verbose=True)
        det.fit(tr.url.tolist(), tr.label.tolist())
        shift, ref_share = (0.0, None) if a.no_prior_correction else prior_shift(corpus, float(tr.label.mean()), base_info)
        det.meta["b"] = float(det.meta["b"] - shift)
        log(f"prior correction: phishing share {ref_share} -> {tr.label.mean():.4f}, intercept shifted by {-shift:+.4f}")
        det.info = {"n_train_urls": int(len(tr)), "prior_correction": {"ref_share": ref_share,
                    "new_share": float(tr.label.mean()), "intercept_shift": -shift}, "n_train_with_csa": int(2 * len(tr)), "trained": today.isoformat(),
                    "training_set": name, "base_model": cur["model"], "feed_window": [start, cutoff],
                    "n_added_phishing": int((add.split == "train").sum()), "additions": ainfo,
                    "user_feedback": finfo}
        det.save(out_dir)
        log(f"candidate saved in {round(time.time() - t0)} s")
    models = {"current": SSADetector.load(os.path.join(MODELS, cur["model"])), "candidate": SSADetector.load(out_dir)}
    res = evaluate(models, new, feed, holdout_from, e14)
    anchor = anchor_of(cur, res)
    ok, checks = decide(res, anchor)
    rep = {"name": name, "date": today.isoformat(), "current": cur["model"], "cutoff": cutoff,
           "holdout_from": holdout_from, "window_days": a.window_days, "cap": a.cap, "tolerances": TOL,
           "anchor": anchor, "tolerances_anchor": TOL_ANCHOR, "checks": checks, "accepted": ok, "results": res}
    os.makedirs(os.path.join(ROOT, "reports"), exist_ok=True)
    json.dump(rep, open(os.path.join(ROOT, "reports", f"update_{name}.json"), "w"), indent=1)
    json.dump(rep, open(os.path.join(out_dir, "update_report.json"), "w"), indent=1)
    log("checks:", checks, "->", "ACCEPTED" if ok else "REJECTED")
    if ok and not a.no_apply:
        json.dump({"model": name, "corpus": os.path.basename(corpus_path), "data_until": cutoff,
                   "previous": cur["model"], "anchor": anchor, "applied": datetime.now().isoformat(timespec="seconds")},
                  open(POINTER, "w"), indent=1)
        log("models/current.json now points to", name)
    print(json.dumps({"accepted": ok, "checks": checks}, indent=1))


if __name__ == "__main__":
    main()
