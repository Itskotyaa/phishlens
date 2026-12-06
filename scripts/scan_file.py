"""
Scan an arbitrarily large file of URLs with the deployed SSA-CSA detector.

Unlike the Batch page of the web application (which is interactive and capped at a
few thousand URLs), this script streams the file, processes it in chunks and never
holds the whole result set in memory as Python objects at once.  It is intended for
independent validation sets of hundreds of thousands of URLs.

If the file is known to consist of phishing URLs only (or legitimate URLs only), pass
--label phishing / --label legitimate and the script reports the detection rate.
Because a detection rate measured on URLs that the model has already seen during
training is meaningless, the script additionally checks every URL against the training
corpus and reports the rate separately on the subset whose registered domain never
occurred in training.  That second number is the one that can be defended.

Examples
  python scripts/scan_file.py phish_250k.txt --label phishing --csv scan.csv
  python scripts/scan_file.py mixed.csv --csv scan.csv --no-reputation
"""
import argparse
import csv
import gzip
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from phishlens.model import SSADetector, prepare_url  # noqa: E402
from phishlens.report import configure, final_verdict  # noqa: E402
from phishlens.reputation import ReputationLayer  # noqa: E402
from phishlens.segmenter import segment  # noqa: E402

CORPUS = os.path.join(ROOT, "data", "corpus.csv.gz")


def read_urls(path):
    """Yield URLs from a .txt or .csv file, one per line, skipping a header."""
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="ignore") as fh:
        first = True
        col = 0
        for line in fh:
            line = line.rstrip("\n\r")
            if not line.strip():
                continue
            parts = next(csv.reader([line])) if ("," in line or '"' in line) else [line]
            if first:
                first = False
                low = [p.strip().lower() for p in parts]
                if any(h in ("url", "urls", "link", "domain") for h in low):
                    col = next(i for i, h in enumerate(low) if h in ("url", "urls", "link", "domain"))
                    continue
                # no header: if several columns, guess the one that looks like a URL
                if len(parts) > 1:
                    for i, p in enumerate(parts):
                        if "." in p and " " not in p.strip():
                            col = i
                            break
            if len(parts) > col:
                u = parts[col].strip().strip('"')
                if u and len(u) < 4000:
                    yield u


def training_domains():
    """Registered domains of the training split of the unified corpus."""
    if not os.path.exists(CORPUS):
        return None
    try:
        import pandas as pd
    except ImportError:
        return None
    dom = set()
    for chunk in pd.read_csv(CORPUS, usecols=["url", "split"], chunksize=200_000):
        for u in chunk.loc[chunk.split == "train", "url"]:
            try:
                dom.add(segment(prepare_url(u)).registered_domain)
            except Exception:
                pass
    return dom


def main():
    ap = argparse.ArgumentParser(description="Scan a large URL file with the SSA-CSA detector")
    ap.add_argument("file", help="text or CSV file with one URL per line (.gz accepted)")
    ap.add_argument("--csv", help="write per-URL results to this CSV file")
    ap.add_argument("--label", choices=["phishing", "legitimate"],
                    help="ground-truth label of the whole file, enables the detection-rate report")
    ap.add_argument("--chunk", type=int, default=20_000, help="URLs per processing chunk")
    ap.add_argument("--limit", type=int, default=0, help="stop after this many URLs (0 = no limit)")
    _e15 = os.path.join(ROOT, "models", "e15_enriched")
    ap.add_argument("--model", default=_e15 if os.path.exists(os.path.join(_e15, "config.json"))
                    else os.path.join(ROOT, "models", "ssa_csa"),
                    help="model directory (default: the model of experiment E15; models/ssa_csa = reference model)")
    ap.add_argument("--no-reputation", action="store_true",
                    help="pure model verdict, without the trusted-domain layer")
    ap.add_argument("--keep-duplicates", action="store_true", help="do not drop repeated URLs")
    ap.add_argument("--no-overlap-check", action="store_true",
                    help="skip the comparison against the training corpus")
    a = ap.parse_args()

    print(f"loading the model from {os.path.relpath(a.model, ROOT)} ...", flush=True)
    det = SSADetector.load(a.model)
    configure(os.path.join(ROOT, "models", "settings.json"))
    rep = None if a.no_reputation else ReputationLayer.load(os.path.join(ROOT, "models", "reputation.json"))

    train_dom = None
    if not a.no_overlap_check:
        print("indexing the training corpus (once, ~30 s) ...", flush=True)
        train_dom = training_domains()
        if train_dom is None:
            print("  corpus not available - the overlap report will be skipped")
        else:
            print(f"  {len(train_dom):,} registered domains seen in training".replace(",", " "))

    writer = fh_out = None
    if a.csv:
        fh_out = open(a.csv, "w", newline="", encoding="utf-8")
        writer = csv.writer(fh_out)
        writer.writerow(["url", "phishing_probability", "verdict", "risk_level",
                         "structural_logit", "ngram_logit", "domain_seen_in_training"])

    seen = set()
    n = n_dup = n_phish = 0
    n_new = n_new_phish = 0
    levels = {}
    t0 = time.perf_counter()
    buf = []

    def flush(buf):
        nonlocal n, n_phish, n_new, n_new_phish, n_dup
        if not buf:
            return
        prepared = [prepare_url(u) for u in buf]
        p, zs, zn = det.components(prepared, prepared=True)
        for u, up, pi, za, zb in zip(buf, prepared, p, zs, zn):
            rc = rep.check(u) if rep else None
            v = final_verdict(float(pi), rc, u)
            fresh = None
            if train_dom is not None:
                try:
                    fresh = segment(up).registered_domain not in train_dom
                except Exception:
                    fresh = None
            n += 1
            levels[v["label"]] = levels.get(v["label"], 0) + 1
            if v["verdict"] == "Phishing":
                n_phish += 1
            if fresh:
                n_new += 1
                if v["verdict"] == "Phishing":
                    n_new_phish += 1
            if writer:
                writer.writerow([u, f"{pi:.5f}", v["verdict"], v["label"],
                                 f"{za:.3f}", f"{zb:.3f}",
                                 "" if fresh is None else ("no" if fresh else "yes")])
        done = n
        rate = done / max(time.perf_counter() - t0, 1e-9)
        print(f"  {done:>9,} URLs   {rate:8.0f} URL/s   phishing so far {n_phish/done*100:5.2f} %"
              .replace(",", " "), flush=True)

    print("scanning ...", flush=True)
    for u in read_urls(a.file):
        if not a.keep_duplicates:
            if u in seen:
                n_dup += 1
                continue
            seen.add(u)
        buf.append(u)
        if len(buf) >= a.chunk:
            flush(buf)
            buf = []
        if a.limit and n + len(buf) >= a.limit:
            break
    flush(buf)
    if fh_out:
        fh_out.close()

    dt = time.perf_counter() - t0
    print("\n" + "=" * 64)
    print(f"URLs analysed            {n:,}".replace(",", " "))
    if n_dup:
        print(f"duplicates skipped       {n_dup:,}".replace(",", " "))
    print(f"time                     {dt:.1f} s  ({n/max(dt,1e-9):.0f} URL/s, {dt/max(n,1)*1000:.2f} ms per URL)")
    print(f"classified as phishing   {n_phish:,} ({n_phish/max(n,1)*100:.2f} %)".replace(",", " "))
    print(f"classified as legitimate {n-n_phish:,} ({(n-n_phish)/max(n,1)*100:.2f} %)".replace(",", " "))
    print("\nby risk level")
    for k, v in sorted(levels.items(), key=lambda kv: -kv[1]):
        print(f"  {k:<16} {v:>9,}  {v/max(n,1)*100:5.2f} %".replace(",", " "))

    if a.label:
        print("\n" + "-" * 64)
        if a.label == "phishing":
            print(f"detection rate (recall) on the whole file      {n_phish/max(n,1)*100:.2f} %")
            if train_dom is not None:
                print(f"URLs on domains never seen in training        {n_new:,}".replace(",", " "))
                if n_new:
                    print(f"detection rate on those domains only          {n_new_phish/n_new*100:.2f} %"
                          "   <-- the defensible number")
        else:
            print(f"false positive rate on the whole file          {n_phish/max(n,1)*100:.2f} %")
            if train_dom is not None and n_new:
                print(f"false positive rate on unseen domains only     {n_new_phish/n_new*100:.2f} %"
                      "   <-- the defensible number")
    if a.csv:
        print(f"\nsaved {a.csv}")


if __name__ == "__main__":
    main()
