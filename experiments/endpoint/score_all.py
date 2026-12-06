import os, sys, json, glob, numpy as np, pandas as pd
from datetime import datetime, timezone
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")); sys.path.insert(0, ROOT)
from phishlens.model import SSADetector, prepare_url
from phishlens.report import shared_platform_without_brand
from phishlens.reputation import ReputationLayer
from phishlens.segmenter import segment
from phishlens.features import FEATURE_NAMES
def log(*a): print(f"[{datetime.now():%H:%M:%S}]", *a, flush=True)
def reg(u):
    s = segment(u); return s.registered_domain or s.host or ""
corpus = pd.read_csv(f"{ROOT}/data/corpus_e15.csv.gz")
train_dom = set(corpus.reg_domain[corpus.split == "train"].dropna())
te = corpus[corpus.split == "test"].reset_index(drop=True)
sets = {"E3": ([prepare_url(u) for u in te.url], te.label.to_numpy())}
sc = pd.read_csv(f"{ROOT}/reports/realpages_scores.csv.gz")
sc = sc[~sc.same_site & ~sc.local].reset_index(drop=True)
sets["E14"] = ([prepare_url(u) for u in sc.url], np.zeros(len(sc), int))
fresh = []
for f in glob.glob(f"{ROOT}/data/fresh/*"):
    fresh += [ln.strip() for ln in open(f, encoding="utf-8", errors="ignore") if ln.startswith("http")]
fu = [u for u in (prepare_url(x) for x in dict.fromkeys(fresh)) if reg(u) not in train_dom]
sets["E13"] = (fu, np.ones(len(fu), int))
feed = pd.read_csv(f"{ROOT}/data/feeds/phishing_feed.csv.gz")
t0 = int(datetime(2026, 9, 23, tzinfo=timezone.utc).timestamp())
fd = [prepare_url(u) for u in dict.fromkeys(feed.url[feed.first_seen >= t0])]
fd = [u for u in fd if reg(u) not in train_dom]
sets["FEED"] = (fd, np.ones(len(fd), int))
for k, v in sets.items(): log(k, len(v[0]))
d = json.load(open(f"{ROOT}/models/reputation.json"))
REP17 = ReputationLayer(set(d["domains"]), set(d["blocked_hosts"]))
REP26 = ReputationLayer.load(f"{ROOT}/models/reputation.json")
r = json.load(open(f"{ROOT}/models/reputation_ranked.json"))
REP26n = ReputationLayer(set(d["domains"]) | set(r["domains"]), set(d["blocked_hosts"]) | set(r["blocked_hosts"]))
models = {"P": SSADetector.load(f"{ROOT}/models/ssa_csa"), "E": SSADetector.load(f"{ROOT}/models/e15_enriched")}
out = {}
for k, (urls, y) in sets.items():
    out[k + "_y"] = y
    out[k + "_url"] = np.array(urls, dtype=object)
    for m, M in models.items():
        log("score", m, k); out[f"{k}_p{m}"] = M.predict_proba(urls)
    log("layers", k)
    out[k + "_caut"] = np.array([shared_platform_without_brand(u) for u in urls])
    out[k + "_r17"] = np.array([REP17.check(u)["trusted"] for u in urls])
    out[k + "_r26"] = np.array([REP26.check(u)["trusted"] for u in urls])
    out[k + "_r26n"] = np.array([REP26n.check(u)["trusted"] for u in urls])
    s = [segment(u) for u in urls]
    out[k + "_plat"] = np.array([bool(x.suffix_private) or (x.registered_label or "").lower() in __import__("phishlens.lexicons", fromlist=["x"]).ABUSED_SERVICES for x in s])
out["E3_source"] = te.source.to_numpy().astype(object)
out["E3_reg"] = te.reg_domain.fillna("").to_numpy().astype(object)
for col in ["set", "group", "category", "seen_domain", "bare", "platform"]:
    out["E14_" + col] = sc[col].to_numpy().astype(object)
np.savez_compressed(f"{ROOT}/experiments/endpoint/scores.npz", **out)
log("done")
