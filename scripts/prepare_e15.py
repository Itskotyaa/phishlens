"""
Experiment E15 - enrichment of the legitimate class (data preparation).

E14 located the remaining false alarms in classes of legitimate sites that the corpus barely
contains: free project hosting, developer documentation and APIs, and domains that became
popular after the 2017 ranking. This script adds two legitimate sources of exactly that kind
and writes data/corpus_e15.csv.gz = the unified corpus + the new rows:

  awesome_links - every external link of 656 curated "awesome" lists (the README of each list
                  referenced by sindresorhus/awesome), excluding the 14 pages used in E14;
                  at most 20 URLs per registered domain;
  tranco_home   - the home pages of the current Tranco list (top 100,000 and every .kz domain
                  of the top million) that the corpus does not yet contain.

Leakage control towards E14: every registered domain that occurs anywhere in the E14 material
(Citizen Lab lists and the 14 pages) is excluded from the new rows, so E14 remains a test on
sites the retrained model has never seen. Label noise: URLs whose host occurs in a phishing
source, shared hosting of the kind excluded from the reputation layer, shorteners, IP
addresses and local addresses are dropped; below rank 10,000 a Tranco domain with any phishing
record is dropped. The new rows are split into train and test by the same domain hash as the
corpus (20 % test).
"""
import glob
import gzip
import hashlib
import os
import re
import sys

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from phishlens.lexicons import URL_SHORTENERS  # noqa: E402
from phishlens.model import prepare_url  # noqa: E402
from phishlens.segmenter import segment  # noqa: E402
from update_reputation import SHARED_EXTRA, SHORTENERS_EXTRA, phishing_urls  # noqa: E402
from run_realpages import load as load_e14  # noqa: E402

LINK = re.compile(r"https?://[^\s<>\"'`)\]]+", re.I)
LOCAL = re.compile(r"^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0)")
CAP = 20
TEST_SHARE = 20


def split_of(rd):
    return "test" if int(hashlib.md5(rd.encode()).hexdigest()[:8], 16) % 100 < TEST_SHARE else "train"


def main():
    corpus = pd.read_csv(os.path.join(ROOT, "data", "corpus.csv.gz"))
    e14 = load_e14()
    e14_dom = {segment(prepare_url(u)).registered_domain or "" for u in e14.url}
    e14_dom.discard("")
    phish = phishing_urls()
    ph_hosts = set()
    ph_dom_count = {}
    for u in phish:
        try:
            s = segment(prepare_url(u))
        except Exception:
            continue
        h = s.host[4:] if s.host.startswith("www.") else s.host
        ph_hosts.add(h)
        if s.registered_domain:
            ph_dom_count.setdefault(s.registered_domain, set()).add(h)
    known = set(corpus.url)
    corpus_dom = set(corpus.reg_domain.dropna())
    bad_dom = SHARED_EXTRA | SHORTENERS_EXTRA | set(URL_SHORTENERS)

    def ok(u):
        try:
            p = prepare_url(u)
            s = segment(p)
        except Exception:
            return None
        h = s.host[4:] if s.host.startswith("www.") else s.host
        rd = s.registered_domain
        if not rd or s.is_ip or LOCAL.match(h) or rd in e14_dom or rd in bad_dom or h in ph_hosts:
            return None
        if len(ph_dom_count.get(rd, ())) >= 3 or p in known or u in known:
            return None
        return p, rd

    rows = []
    for f in sorted(glob.glob(os.path.join(ROOT, "data", "e15", "readmes", "*.md"))):
        for m in LINK.finditer(open(f, encoding="utf-8", errors="ignore").read()):
            u = m.group(0).rstrip(".,;:!?*_")
            if "](" in u:
                u = u.split("](")[0]
            r = ok(u)
            if r and r[1] != "github.com":
                rows.append({"url": r[0], "label": 0, "source": "awesome_links", "reg_domain": r[1]})
    aw = pd.DataFrame(rows).drop_duplicates("url")
    aw = aw.sample(frac=1.0, random_state=15).groupby("reg_domain", group_keys=False).head(CAP)

    rows = []
    with gzip.open(os.path.join(ROOT, "data", "ranking", "tranco_current.csv.gz"), "rt") as fh:
        for line in fh:
            rank, d = line.strip().split(",", 1)
            rank = int(rank)
            if rank > 100_000 and not d.endswith(".kz"):
                continue
            r = ok("https://" + d + "/")
            if not r or r[1] in corpus_dom:
                continue
            if rank > 10_000 and r[1] in ph_dom_count:
                continue
            rows.append({"url": r[0], "label": 0, "source": "tranco_home", "reg_domain": r[1]})
    tr = pd.DataFrame(rows).drop_duplicates("reg_domain")
    new = pd.concat([aw, tr], ignore_index=True)
    new = new[~new.reg_domain.isin(corpus_dom) | (new.source == "awesome_links")]
    new["split"] = [split_of(d) for d in new.reg_domain]
    out = pd.concat([corpus, new], ignore_index=True).sample(frac=1.0, random_state=15).reset_index(drop=True)
    out.to_csv(os.path.join(ROOT, "data", "corpus_e15.csv.gz"), index=False, compression="gzip")
    print(new.groupby(["source", "split"]).size().unstack())
    print("domains", new.reg_domain.nunique(), " corpus", len(corpus), "->", len(out),
          " phishing share", round(out.label.mean(), 4))


if __name__ == "__main__":
    main()
