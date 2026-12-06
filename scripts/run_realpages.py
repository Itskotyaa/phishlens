"""
Experiment E14 - false alarms on links taken from real web pages.

Accuracy on a held-out split says little about how often a detector alarms on the
legitimate links a person actually meets. This experiment measures that rate directly on
two kinds of real-world legitimate material that played no part in building the corpus:

  sites  - the Citizen Lab test lists for Kazakhstan, Russia and the global list: web sites
           that people in those countries visit (news, government, culture, hosting,
           communication...), almost all given as home pages;
  links  - every external link on 15 large curated pages (GitHub "awesome" lists and the
           Russian-language pages of free-programming-books), i.e. links exactly as they
           appear on pages people read. Links that stay on the page's own site
           (github.com) are counted separately, because the browser extension does not
           judge them (§3.19.3).

Label noise is controlled in two ways: a URL is dropped when it occurs verbatim in any
phishing source of this work, and when its exact host appears in a phishing source and
its registered domain is not a well-established one; the highest-scoring false alarms
are then reviewed by hand (reports/realpages_review.csv).

    python scripts/run_realpages.py
"""
import csv
import glob
import json
import os
import re
import sys
from collections import Counter

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from phishlens.lexicons import URL_SHORTENERS  # noqa: E402
from phishlens.model import SSADetector, prepare_url  # noqa: E402
from phishlens.report import final_verdict  # noqa: E402
from phishlens.reputation import ReputationLayer  # noqa: E402
from phishlens.segmenter import segment  # noqa: E402
from run_fresh import ci  # noqa: E402

E14 = os.path.join(ROOT, "data", "e14")
LINK = re.compile(r"https?://[^\s<>\"'`)\]]+", re.I)
# free hosting of user projects: every subdomain belongs to a different person (PSL private section)
PLATFORMS = ("github.io", "gitlab.io", "codeberg.page", "blogspot.com", "wordpress.com", "netlify.app", "vercel.app",
             "herokuapp.com", "web.app", "firebaseapp.com", "pages.dev", "workers.dev", "readthedocs.io",
             "gitbook.io", "onrender.com", "glitch.me", "repl.co", "surge.sh", "fly.dev", "railway.app",
             "notion.site", "redoc.ly", "deno.dev", "streamlit.app", "hf.space")
LOCAL = re.compile(r"^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0)")


def page_links(path):
    text = open(path, encoding="utf-8", errors="ignore").read()
    out = []
    for m in LINK.finditer(text):
        u = m.group(0).rstrip(".,;:!?*_")
        if "](" in u:
            u = u.split("](")[0]
        out.append(u)
    return out


def load():
    rows = []
    for f, region in (("tl_kz.csv", "kz"), ("tl_ru.csv", "ru"), ("tl_global.csv", "global")):
        for r in csv.DictReader(open(os.path.join(E14, f), encoding="utf-8")):
            rows.append({"url": r["url"].strip(), "set": "sites", "group": region, "category": r["category_code"]})
    for p in sorted(glob.glob(os.path.join(E14, "pages", "*.md"))):
        page = os.path.basename(p)[:-3]
        for u in page_links(p):
            rows.append({"url": u, "set": "links", "group": page, "category": ""})
    return pd.DataFrame(rows)


def main():
    df = load()
    df["prepared"] = [prepare_url(u) for u in df.url]
    seg = [segment(u) for u in df.prepared]
    df["host"] = [s.host[4:] if s.host.startswith("www.") else s.host for s in seg]
    df["regdom"] = [s.registered_domain or s.host for s in seg]
    df["bare"] = [not s.path.strip("/") and not s.query for s in seg]
    df["same_site"] = (df.set == "links") & (df.regdom == "github.com")
    df["local"] = df.host.str.match(LOCAL)
    df["platform"] = [any(h == p or h.endswith("." + p) for p in PLATFORMS) for h in df.host]

    # ---- label noise control
    corpus = pd.read_csv(os.path.join(ROOT, "data", "corpus.csv.gz"), usecols=["url", "label", "split", "reg_domain"])
    phish_urls = set(corpus.url[corpus.label == 1])
    for line in open(os.path.join(ROOT, "data", "raw", "phishdb_active.txt"), encoding="utf-8", errors="ignore"):
        phish_urls.add(line.strip())
    for f in glob.glob(os.path.join(ROOT, "data", "fresh", "*")):
        phish_urls.update(ln.strip() for ln in open(f, encoding="utf-8", errors="ignore"))
    phish_hosts = set()
    for u in phish_urls:
        try:
            h = segment(prepare_url(u)).host
            phish_hosts.add(h[4:] if h.startswith("www.") else h)
        except Exception:
            pass
    d = json.load(open(os.path.join(ROOT, "models", "reputation.json")))
    rep = ReputationLayer(set(d["domains"]), set(d["blocked_hosts"]))   # the 2017 list, no later additions
    popular = rep.domains
    df["drop_exact"] = df.url.isin(phish_urls) | df.prepared.isin(phish_urls)
    df["drop_host"] = df.host.isin(phish_hosts) & ~df.regdom.isin(popular)
    df["shortener"] = df.regdom.isin(URL_SHORTENERS)
    n_raw = len(df)
    n_drop_exact, n_drop_host = int(df.drop_exact.sum()), int((df.drop_host & ~df.drop_exact).sum())
    df = df[~df.drop_exact & ~df.drop_host].drop_duplicates(subset=["set", "prepared"]).reset_index(drop=True)
    train_legit = set(corpus.reg_domain[(corpus.split == "train") & (corpus.label == 0)].dropna())
    df["seen_domain"] = df.regdom.isin(train_legit)

    # ---- models
    P = SSADetector.load(os.path.join(ROOT, "models", "ssa_csa"))
    B4 = SSADetector.load(os.path.join(ROOT, "models", "extra_b4"))
    B4p = SSADetector.load(os.path.join(ROOT, "models", "baseline_phiusiil"))
    urls = list(df.prepared)
    pP, _zs, _zn = P.components(urls, prepared=True)
    df["p_P"] = pP
    df["p_B4"] = B4.predict_proba(urls)
    df["p_B4p"] = B4p.predict_proba(urls)
    flags = {"P SSA-CSA (proposed)": df.p_P >= 0.5,
             "R SSA-CSA + reputation layer": pd.Series([final_verdict(float(p), rep.check(u))["verdict"] == "Phishing"
                                                        for p, u in zip(pP, urls)]),
             "B4 LightGBM (no CSA)": df.p_B4 >= 0.5,
             "B4 trained on PhiUSIIL (E1)": df.p_B4p >= 0.5}
    try:
        import torch
        from run_charcnn import CharCNN, encode
        X = encode(urls).long()
        for v, name in (("D1", "D1 char-CNN"), ("D2", "D2 char-CNN + CSA")):
            path = os.path.join(ROOT, "models", f"charcnn_{v}.pt")
            if os.path.exists(path):
                m = CharCNN()
                m.load_state_dict(torch.load(path, weights_only=False))
                m.eval()
                with torch.no_grad():
                    flags[name] = pd.Series(m(X).numpy() > 0)
    except ImportError:
        pass
    SHORT = {"P SSA-CSA (proposed)": "P", "R SSA-CSA + reputation layer": "R", "B4 LightGBM (no CSA)": "B4",
             "B4 trained on PhiUSIIL (E1)": "B4p", "D1 char-CNN": "D1", "D2 char-CNN + CSA": "D2"}
    for k, v in flags.items():
        df["fa_" + SHORT[k]] = np.asarray(v, dtype=bool)
    df["fa_Rhigh"] = df.fa_R & (df.p_P >= 0.85)          # the deployed red "phishing" label

    # ---- metrics
    def rate(mask, col):
        h = df.loc[mask, col].to_numpy()
        return {"fpr": float(h.mean()) if len(h) else 0.0, "ci95": ci(h), "alarms": int(h.sum()), "n": int(len(h))}

    checked = ~df.same_site & ~df.local          # what the browser extension would actually judge
    subsets = {
        "all (as the extension checks them)": checked,
        "sites: Kazakhstan list": (df.set == "sites") & (df.group == "kz"),
        "sites: Russia list": (df.set == "sites") & (df.group == "ru"),
        "sites: global list": (df.set == "sites") & (df.group == "global"),
        "links on pages (external)": (df.set == "links") & checked,
        "home pages (bare host)": checked & df.bare,
        "deep links (path or query)": checked & ~df.bare,
        "domain seen in training": checked & df.seen_domain,
        "domain unseen in training": checked & ~df.seen_domain,
        "user-content / project hosting": checked & df.platform,
        "all except user-content / project hosting": checked & ~df.platform,
        "same-site links (not checked by the extension)": df.same_site,
    }
    res = {"n_raw": int(n_raw), "n_after_cleaning": int(len(df)), "n_checked": int(checked.sum()),
           "n_same_site": int(df.same_site.sum()), "n_pages": int(df.loc[df.set == "links", "group"].nunique()),
           "n_dropped_exact": n_drop_exact, "n_dropped_host": n_drop_host, "models": {}, "subsets": {}}
    cols = {k: "fa_" + SHORT[k] for k in flags}
    for name, col in cols.items():
        res["models"][name] = rate(checked, col)
    res["visible_label_R_085"] = {sn: rate(m, "fa_Rhigh") for sn, m in (
        ("all", checked), ("sites", checked & (df.set == "sites")), ("links", checked & (df.set == "links")),
        ("all except user-content / project hosting", checked & ~df.platform))}
    # the other side of the trade: detection of the E13 feed at the same two thresholds
    fresh = []
    for f in glob.glob(os.path.join(ROOT, "data", "fresh", "*")):
        fresh += [ln.strip() for ln in open(f, encoding="utf-8", errors="ignore") if ln.startswith("http")]
    if fresh:
        fp_ = [prepare_url(u) for u in dict.fromkeys(fresh)]
        train_dom = set(corpus.reg_domain[corpus.split == "train"].dropna())
        fp_ = [u for u in fp_ if (segment(u).registered_domain or "") not in train_dom]
        pf = P.predict_proba(fp_)
        res["e13_recall_P"] = {"0.50": float((pf >= 0.5).mean()), "0.85": float((pf >= 0.85).mean()), "n": len(fp_)}
    for sname, mask in subsets.items():
        res["subsets"][sname] = {name: rate(mask, col) for name, col in cols.items()}
    # categories of the Citizen Lab lists (deployed configuration)
    cat = {}
    for c, g in df[(df.set == "sites")].groupby("category"):
        if len(g) >= 25:
            cat[c] = {"n": int(len(g)), "fpr_P": float(g.fa_P.mean()), "fpr_R": float(g.fa_R.mean())}
    res["categories"] = dict(sorted(cat.items(), key=lambda kv: -kv[1]["n"]))
    # alarms a reader would see on each page, with and without the extension's same-site rule
    per_page = []
    for page, g in df[df.set == "links"].groupby("group"):
        per_page.append({"page": page, "links": int(len(g)), "external": int((~g.same_site).sum()),
                         "alarms_R_checked": int(g.loc[~g.same_site, "fa_R"].sum()),
                         "alarms_R_all": int(g.fa_R.sum()), "alarms_P_all": int(g.fa_P.sum())})
    res["pages"] = per_page
    # anatomy of the remaining false alarms of the deployed configuration
    fa = df[checked & df.fa_R]

    def kind(r):
        h = r.host
        if r.platform:
            return "user-content / project hosting"
        if r.shortener:
            return "URL shortener"
        if re.fullmatch(r"[\d.]+", h):
            return "IP address"
        if h.startswith("xn--") or ".xn--" in h:
            return "internationalised (punycode) domain"
        if r.bare:
            return "bare host, unknown domain"
        return "deep link, unknown domain"
    kinds = Counter(kind(r) for r in fa.itertuples())
    res["false_alarm_kinds_R"] = dict(kinds.most_common())
    # hand review file: the 60 highest-scoring false alarms of R and a random 40 of the rest
    rng = np.random.default_rng(14)
    top = fa.sort_values("p_P", ascending=False).head(60)
    rest = fa.drop(top.index)
    sample = pd.concat([top, rest.sample(min(40, len(rest)), random_state=14)])
    sample[["url", "set", "group", "category", "p_P", "p_B4", "seen_domain"]].assign(
        kind=[kind(r) for r in sample.itertuples()], review="").to_csv(
        os.path.join(ROOT, "reports", "realpages_review.csv"), index=False)
    df.drop(columns=["prepared"]).to_csv(os.path.join(ROOT, "reports", "realpages_scores.csv.gz"), index=False)
    json.dump(res, open(os.path.join(ROOT, "reports", "realpages.json"), "w"), indent=1, ensure_ascii=False)

    print(f"{n_raw} raw, {len(df)} after cleaning, {int(checked.sum())} checked, {int(df.same_site.sum())} same-site")
    for name, v in res["models"].items():
        lo, hi = v["ci95"]
        print(f"  {name:34s} FPR {v['fpr']*100:6.2f} % [{lo*100:5.2f}-{hi*100:5.2f}]  ({v['alarms']}/{v['n']})")
    for sname, d2 in res["subsets"].items():
        print(f"  {sname:48s} n={d2['P SSA-CSA (proposed)']['n']:6d}  " +
              "  ".join(f"{SHORT[k]} {v['fpr']*100:5.1f}" for k, v in d2.items()))
    print("kinds", res["false_alarm_kinds_R"])
    print("visible label (R, p>=0.85)", {k: round(v["fpr"] * 100, 2) for k, v in res["visible_label_R_085"].items()})
    print("E13 recall of P", res.get("e13_recall_P"))


if __name__ == "__main__":
    main()
