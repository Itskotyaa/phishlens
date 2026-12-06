"""
The registered domains that own a brand (input of the Brand-Position Incongruence analysis).

A brand is "owned" by a URL only if its registered domain - label AND public suffix - is one of the brand's
own domains. Checking the label alone (as in the first version of the method) let a swap of the zone pass as
ownership: paypal.xyz or roblox.com.lr received the "owned brand" evidence of paypal.com. The set is taken from
the lists of established domains that the reputation layer already uses (the 2017 ranking behind
models/reputation.json and the current Tranco list behind models/reputation_ranked.json, both of which exclude
shared hosting, dynamic DNS and domains with phishing records), restricted to registered domains whose label is
an official label of a brand in phishlens/lexicons.py. The result is frozen in phishlens/brand_domains.txt, so
that the features do not change when the reputation layer is refreshed.

    python scripts/build_brand_domains.py
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from phishlens.lexicons import BRANDS  # noqa: E402
from phishlens.segmenter import segment  # noqa: E402

OUT = os.path.join(ROOT, "phishlens", "brand_domains.txt")


def main():
    labels = set().union(*BRANDS.values())
    doms = set()
    for f in ("reputation.json", "reputation_ranked.json"):
        doms |= set(json.load(open(os.path.join(ROOT, "models", f)))["domains"])
    out = set()
    for d in doms:
        s = segment("http://" + d)
        if s.registered_domain == d and not s.suffix_private and s.registered_label.lower() in labels:
            out.add(d)
    with open(OUT, "w") as fh:
        fh.write("# registered domains owned by the brands of phishlens/lexicons.py (scripts/build_brand_domains.py)\n")
        fh.write("\n".join(sorted(out)) + "\n")
    print(len(out), "brand domains ->", OUT)


if __name__ == "__main__":
    main()
