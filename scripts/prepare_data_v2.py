"""
Corpus v2: the unified corpus of prepare_data.py plus the dated history of the OpenPhish public feed.

Every row of corpus v1 is kept unchanged (same URL, label, source and split), so v1 is a subset of v2 and
the two can be compared directly. The OpenPhish history (git history of openphish/public_feed, first
seen from October 2024; phishlens/feeds.py) is added under the same cleaning rules as the other sources:

  * canonicalisation; URLs already in v1 (with any label) are skipped;
  * at most 3 URLs per registered domain, the cap used for the other continuously updated feed;
  * only URLs first seen before CUTOFF (2026-09-20), so that the phishing collected afterwards remains
    an evaluation set (experiments E13 and E16);
  * leakage control: the URLs and registered domains of the E13 feed (OpenPhish, 2026-09-27) and the
    registered domains of the E14 material (legitimate links from real pages) are excluded;
  * two sources by year, for the temporal experiment E5: openphish2025 (first seen 2024-10 ... 2025-12)
    and openphish2026 (2026-01 ... CUTOFF);
  * domain-grouped split by the same hash as v1.

    python scripts/prepare_data_v2.py        # reads data/v1/corpus.csv.gz, writes data/corpus.csv.gz
"""
import glob
import hashlib
import os
import sys
from datetime import datetime, timezone

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from phishlens.segmenter import canonicalize, segment  # noqa: E402

V1 = os.path.join(ROOT, "data", "v1", "corpus.csv.gz")
OUT = os.path.join(ROOT, "data", "corpus.csv.gz")
FEED = os.path.join(ROOT, "data", "feeds", "phishing_feed.csv.gz")
CUTOFF = "2026-09-20"
CAP = 3
SEED = 2026
TEST_SHARE = 20


def reg_domain(u):
    try:
        s = segment(u)
    except Exception:  # noqa: BLE001
        return ""
    return s.registered_domain or s.host or ""


def split_of(rd):
    return "test" if int(hashlib.md5(rd.encode()).hexdigest()[:8], 16) % 100 < TEST_SHARE else "train"


def main():
    v1 = pd.read_csv(V1)
    feed = pd.read_csv(FEED)
    cut = int(datetime.strptime(CUTOFF, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())
    y2026 = int(datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp())
    feed = feed[feed.first_seen < cut].copy()
    print("OpenPhish URLs first seen before", CUTOFF, ":", len(feed))

    # evaluation material that must stay unseen
    e13 = []
    for f in glob.glob(os.path.join(ROOT, "data", "fresh", "*")):
        e13 += [ln.strip() for ln in open(f, encoding="utf-8", errors="ignore") if ln.startswith("http")]
    e13_urls = {canonicalize(u) for u in e13}
    excl_dom = {reg_domain(u) for u in e13_urls}
    sc = os.path.join(ROOT, "reports", "realpages_scores.csv.gz")
    if os.path.exists(sc):
        e14 = pd.read_csv(sc, usecols=["url"])
        excl_dom |= {reg_domain(canonicalize(u)) for u in e14.url}
    excl_dom.discard("")
    print("excluded registered domains (E13 + E14):", len(excl_dom))

    feed["url"] = [canonicalize(u.strip()) for u in feed.url.astype(str)]
    feed = feed[(feed.url.str.len() > 4) & (feed.url.str.len() < 2000)]
    feed = feed.sort_values("first_seen").drop_duplicates("url")
    known = set(v1.url)
    n0 = len(feed)
    feed = feed[~feed.url.isin(known) & ~feed.url.isin(e13_urls)]
    print("not in v1 and not in E13:", len(feed), "of", n0)
    feed["reg_domain"] = [reg_domain(u) for u in feed.url]
    feed = feed[(feed.reg_domain.str.len() > 0) & ~feed.reg_domain.isin(excl_dom)]
    feed = feed.sample(frac=1.0, random_state=SEED).groupby("reg_domain", group_keys=False).head(CAP)
    add = pd.DataFrame({"url": feed.url, "label": 1,
                        "source": ["openphish2026" if t >= y2026 else "openphish2025" for t in feed.first_seen],
                        "reg_domain": feed.reg_domain})
    add["split"] = [split_of(d) for d in add.reg_domain]
    out = pd.concat([v1, add], ignore_index=True).sample(frac=1.0, random_state=SEED).reset_index(drop=True)
    out.to_csv(OUT, index=False, compression="gzip")
    print("\nadded:", len(add), "URLs on", add.reg_domain.nunique(), "registered domains")
    print(add.groupby(["source", "split"]).size().unstack())
    print("\ncorpus v2:", len(out), "URLs,", out.reg_domain.nunique(), "registered domains, phishing share",
          round(out.label.mean(), 4))
    print(out.groupby(["source", "label", "split"]).size().unstack())


if __name__ == "__main__":
    main()
