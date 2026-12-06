"""
Build the unified, de-duplicated corpus used in all experiments.

Output: data/corpus.csv.gz with columns
    url, label (1 = phishing, 0 = legitimate), source, reg_domain, split

Cleaning rules
  * canonicalisation (lower-case scheme/host, empty-path trailing slash removed)
  * exact-duplicate URLs removed; URLs that appear with both labels are dropped
  * per-registered-domain caps so that a few very large sites (wikipedia, youtube,
    one bulk phishing campaign) do not dominate a source
  * domain-grouped split: every registered domain is assigned to train or test by a
    hash, so no domain ever appears in both - this prevents the optimistic bias of
    random URL-level splits.
"""
import hashlib
import os
import random
import sys

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from phishlens.augment import ensure_scheme  # noqa: E402
from phishlens.segmenter import canonicalize, segment  # noqa: E402

RAW = os.path.join(ROOT, "data", "raw")
OUT = os.path.join(ROOT, "data", "corpus.csv.gz")
SEED = 2026
TEST_SHARE = 20  # percent of registered domains held out


def reg_domain(u: str) -> str:
    s = segment(u)
    return s.registered_domain or s.host


def cap_per_domain(df: pd.DataFrame, cap: int, seed: int = SEED) -> pd.DataFrame:
    return (df.sample(frac=1.0, random_state=seed)
              .groupby("reg_domain", group_keys=False).head(cap))


def load() -> pd.DataFrame:
    rng = random.Random(SEED)
    parts = []

    d = pd.read_csv(os.path.join(RAW, "phiusiil.csv"), usecols=["URL", "label"], encoding="utf-8-sig")
    # PhiUSIIL uses 1 = legitimate, 0 = phishing -> invert to 1 = phishing
    parts.append(pd.DataFrame({"url": d.URL, "label": 1 - d.label, "source": "phiusiil"}))

    d = pd.read_csv(os.path.join(RAW, "faizann.csv"))
    d = d[d.label == "good"]
    parts.append(pd.DataFrame({"url": [ensure_scheme(u, rng) for u in d.url.astype(str)],
                               "label": 0, "source": "dmoz_good"}))

    d = pd.read_csv(os.path.join(RAW, "benign_iscx.csv"), header=None, names=["url"])
    parts.append(pd.DataFrame({"url": d.url, "label": 0, "source": "iscx_benign"}))

    d = pd.read_csv(os.path.join(RAW, "phishtank_online_valid.csv"))
    parts.append(pd.DataFrame({"url": d.url, "label": 1, "source": "phishtank2020"}))

    with open(os.path.join(RAW, "phishdb_active.txt"), encoding="utf-8", errors="ignore") as fh:
        urls = [ln.strip() for ln in fh if ln.strip().lower().startswith(("http://", "https://"))]
    parts.append(pd.DataFrame({"url": urls, "label": 1, "source": "phishdb2026"}))

    # Home pages of well-established domains (Alexa top-1M snapshot): top-200k globally plus all
    # regional domains of the list (.kz, .uz, .by, .ua, .pl, .ru), so that the regional context
    # of the study (Kazakhstan / CIS / Poland) is represented.
    REGIONAL = (".kz", ".uz", ".by", ".ua", ".pl", ".ru")
    with open(os.path.join(RAW, "top1m_domains.txt"), encoding="utf-8") as fh:
        doms = [ln.strip().lower() for ln in fh if ln.strip()]
    sel = doms[:200_000] + [d for d in doms[200_000:] if d.endswith(REGIONAL)]
    parts.append(pd.DataFrame({"url": ["https://" + d for d in sel], "label": 0, "source": "top_domains"}))

    df = pd.concat(parts, ignore_index=True)
    df["url"] = df.url.astype(str).str.strip()
    df = df[(df.url.str.len() > 4) & (df.url.str.len() < 2000)]
    return df


def main():
    df = load()
    print("raw rows:", len(df))
    print(df.groupby(["source", "label"]).size())
    df["url"] = [canonicalize(u) for u in df.url]
    df = df.drop_duplicates(["url", "label"])
    conflict = df.groupby("url").label.nunique()
    df = df[~df.url.isin(conflict[conflict > 1].index)]
    df["reg_domain"] = [reg_domain(u) for u in df.url]
    df = df[df.reg_domain.str.len() > 0]

    caps = {"phiusiil": 10**9, "top_domains": 1, "dmoz_good": 15, "iscx_benign": 40, "phishtank2020": 20, "phishdb2026": 3}
    df = pd.concat([cap_per_domain(g, caps[s]) for s, g in df.groupby("source")], ignore_index=True)
    # keep the very large continuously-updated feed at a size comparable to the others
    pdb = df[df.source == "phishdb2026"]
    if len(pdb) > 260_000:
        df = pd.concat([df[df.source != "phishdb2026"], pdb.sample(260_000, random_state=SEED)])
    dmoz = df[df.source == "dmoz_good"]
    if len(dmoz) > 160_000:
        df = pd.concat([df[df.source != "dmoz_good"], dmoz.sample(160_000, random_state=SEED)])

    h = df.reg_domain.map(lambda x: int(hashlib.md5(x.encode()).hexdigest()[:8], 16) % 100)
    df["split"] = ["test" if v < TEST_SHARE else "train" for v in h]
    df = df.sample(frac=1.0, random_state=SEED).reset_index(drop=True)
    df.to_csv(OUT, index=False, compression="gzip")
    print("\nfinal corpus:", len(df))
    print(df.groupby(["source", "label", "split"]).size().unstack())
    print("distinct registered domains:", df.reg_domain.nunique())


if __name__ == "__main__":
    main()
