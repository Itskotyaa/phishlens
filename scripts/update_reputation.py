"""
Refresh the reputation layer with a current popularity ranking (deployment, not evaluation).

The reputation layer of §3.20 was built from a 2017 ranking, so services that became
popular later are missing from it and the model's raw verdict reaches the user for them.
This script adds domains from a current Tranco list (research-grade ranking, hardened
against manipulation) and keeps every safeguard of the original layer:

  * global part: the first --top domains of the ranking (default 100,000);
  * regional part: every .kz domain of the top million, and the domains of the other
    regional zones of the original layer within the first --regional-top (300,000);
  * shared platforms (Public Suffix List private section and a list of further hosting,
    form, dynamic-DNS and shortener services), and any domain on which phishing occurs on
    three or more different hosts (the signature of a user-content platform), are never
    trusted;
  * below rank --strict-from (10,000) a domain is dropped if ANY phishing source of this
    work contains a URL on it; above it, as in the original layer, only the exact hosts
    with three or more phishing records are blocked.

The result is written to models/reputation_ranked.json and merged at load time with the
2017 list; the experiments keep using the 2017 list alone, so no reported result changes.

    python scripts/update_reputation.py data/ranking/tranco_current.csv.gz --list-id Q2K34 --date 2026-09-29
"""
import argparse
import csv
import glob
import gzip
import json
import os
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pandas as pd  # noqa: E402

from phishlens.lexicons import ABUSED_SERVICES, URL_SHORTENERS  # noqa: E402
from phishlens.model import prepare_url  # noqa: E402
from phishlens.segmenter import segment  # noqa: E402

# services where anyone can publish under the provider's domain, wildcard / dynamic DNS and link
# shorteners that are popular, hence ranked, yet not covered by the Public Suffix List
SHARED_EXTRA = {
    "myportfolio.com", "neocities.org", "nip.io", "sslip.io", "xip.io", "edgeone.dev", "edgeone.app", "publicvm.com",
    "contabostorage.com", "r2.dev", "telegra.ph", "bio.link", "linktr.ee", "taplink.cc", "tilda.ws", "tilda.ws",
    "myclickfunnels.com", "hsforms.com", "123formbuilder.com", "business.site", "webador.com", "jimdofree.com",
    "tripod.com", "x10.mx", "adalo.com", "square.site", "carrd.co", "webnode.page", "yolasite.com", "site123.me",
    "mystrikingly.com", "wixstudio.com", "framer.website", "gamma.site", "typedream.app", "softr.app", "glide.page",
    "duckdns.org", "no-ip.com", "ddns.net", "hopto.org", "zapto.org", "sytes.net", "serveo.net", "loca.lt",
    "trycloudflare.com", "ngrok.app", "ngrok.io", "ngrok-free.app", "dynu.net", "freeddns.org", "mooo.com",
    "crabdance.com", "us.to", "dynamic-dns.net", "dns04.com", "yourtrap.com", "mefound.com", "dnset.com",
    "ocry.com", "almostmy.com", "jetos.com", "fartit.com", "mrbasic.com", "mrbonus.com", "wikaba.com", "vizvaz.com",
}
SHORTENERS_EXTRA = {
    "cutt.ly", "tinyurl.com", "is.gd", "v.gd", "rb.gy", "shorturl.at", "t.ly", "goo.su", "n9.cl", "clck.ru", "vk.cc",
    "u.to", "qps.ru", "bit.do", "ow.ly", "buff.ly", "rebrand.ly", "tiny.cc", "s.id", "shorturl.asia", "surl.li",
    "kurl.ru", "t.co", "lnkd.in", "shorte.st", "adf.ly", "soo.gd", "rotf.lol", "qrco.de", "qrfy.com", "pstmrk.it",
    "soundestlink.com", "lflinkup.com", "urlz.fr", "l.ead.me", "linkr.it", "zpr.io", "4ever.click",
}
MAX_PHISHING_HOSTS = 3       # this many distinct phishing hosts on one domain = user-content platform

REGIONAL = (".kz", ".uz", ".kg", ".tj", ".tm", ".by", ".ua", ".ru", ".pl", ".az", ".am", ".ge", ".md")


def read_ranking(path):
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", encoding="utf-8", errors="ignore") as fh:
        for row in csv.reader(fh):
            if len(row) >= 2 and row[0].isdigit():
                yield int(row[0]), row[1].strip().lower()


def phishing_urls():
    corpus = pd.read_csv(os.path.join(ROOT, "data", "corpus.csv.gz"), usecols=["url", "label"])
    urls = list(corpus.url[corpus.label == 1])
    p = os.path.join(ROOT, "data", "raw", "phishdb_active.txt")
    if os.path.exists(p):
        urls += [ln.strip() for ln in open(p, encoding="utf-8", errors="ignore") if ln.strip()]
    for f in glob.glob(os.path.join(ROOT, "data", "fresh", "*")):
        urls += [ln.strip() for ln in open(f, encoding="utf-8", errors="ignore") if ln.startswith("http")]
    return urls


def build(ranking, phish, top=100_000, regional_top=300_000, strict_from=10_000, min_records=3):
    host_count, dom_with_phish, hosts_per_dom = Counter(), set(), {}
    for u in phish:
        try:
            s = segment(prepare_url(u))
        except Exception:
            continue
        if s.registered_domain:
            dom_with_phish.add(s.registered_domain)
            h = s.host[4:] if s.host.startswith("www.") else s.host
            host_count[h] += 1
            hosts_per_dom.setdefault(s.registered_domain, set()).add(h)
    chosen, why = {}, Counter()
    for rank, d in ranking:
        regional = d.endswith(".kz") or (rank <= regional_top and d.endswith(REGIONAL))
        if rank > top and not regional:
            continue
        s = segment("http://" + d)
        rd = s.registered_domain
        if not rd or s.suffix_private or s.is_ip:
            why["shared platform or no registrable domain"] += 1
            continue
        if s.registered_label in ABUSED_SERVICES or rd in URL_SHORTENERS or rd in SHORTENERS_EXTRA \
                or rd in SHARED_EXTRA:
            why["abused service, shared hosting or shortener"] += 1
            continue
        if len(hosts_per_dom.get(rd, ())) >= MAX_PHISHING_HOSTS:
            why["phishing on %d+ different hosts of the domain" % MAX_PHISHING_HOSTS] += 1
            continue
        if rank > strict_from and rd in dom_with_phish:
            why["phishing recorded on the domain (rank > %d)" % strict_from] += 1
            continue
        chosen.setdefault(rd, rank)
    blocked = {h for h, c in host_count.items() if c >= min_records
               and (segment("http://" + h).registered_domain in chosen)}
    return chosen, blocked, why


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ranking")
    ap.add_argument("--list-id", default="")
    ap.add_argument("--date", default="")
    ap.add_argument("--top", type=int, default=100_000)
    ap.add_argument("--regional-top", type=int, default=300_000)
    ap.add_argument("--strict-from", type=int, default=10_000)
    a = ap.parse_args()
    chosen, blocked, why = build(read_ranking(a.ranking), phishing_urls(), a.top, a.regional_top, a.strict_from)
    out = os.path.join(ROOT, "models", "reputation_ranked.json")
    meta = {"source": "Tranco", "list_id": a.list_id, "date": a.date, "top": a.top, "regional_top": a.regional_top,
            "regional_zones": list(REGIONAL), "strict_from": a.strict_from, "n_domains": len(chosen),
            "n_kz": sum(1 for d in chosen if d.endswith(".kz")), "n_blocked_hosts": len(blocked),
            "excluded": dict(why)}
    json.dump({"meta": meta, "domains": sorted(chosen), "blocked_hosts": sorted(blocked)}, open(out, "w"))
    print(json.dumps(meta, indent=1))
    print("saved", out)


if __name__ == "__main__":
    main()
