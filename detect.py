"""
Command-line phishing detector (SSA-CSA).

Examples
  python detect.py https://github.com/login "http://paypal.com.verify-account.xyz/signin"
  python detect.py -f urls.txt --csv results.csv
  python detect.py -e "http://secure-kaspi-bank.online/login"      # detailed explanation
"""
import argparse
import csv
import os
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from phishlens.model import SSADetector  # noqa: E402
from phishlens.report import build, configure, final_verdict  # noqa: E402
from phishlens.reputation import ReputationLayer  # noqa: E402

RED, GREEN, YELLOW, DIM, BOLD, RESET = "\033[91m", "\033[92m", "\033[93m", "\033[2m", "\033[1m", "\033[0m"
if os.name == "nt":
    os.system("")  # enable ANSI colours in the Windows console


def main():
    ap = argparse.ArgumentParser(description="Phishing detection from URL structure (SSA-CSA)")
    ap.add_argument("urls", nargs="*", help="URLs to check")
    ap.add_argument("-f", "--file", help="text/CSV file with one URL per line")
    ap.add_argument("-e", "--explain", action="store_true", help="print a detailed explanation")
    ap.add_argument("--csv", help="write results to this CSV file")
    _e15 = os.path.join(ROOT, "models", "e15_enriched")
    ap.add_argument("--model", default=_e15 if os.path.exists(os.path.join(_e15, "config.json"))
                    else os.path.join(ROOT, "models", "ssa_csa"),
                    help="model directory (default: the model of experiment E15; models/ssa_csa = reference model)")
    ap.add_argument("--no-reputation", action="store_true", help="pure ML verdict (disable the trusted-domain layer)")
    a = ap.parse_args()

    urls = list(a.urls)
    if a.file:
        with open(a.file, encoding="utf-8", errors="ignore") as fh:
            urls += [ln.strip().split(",")[0] for ln in fh if ln.strip() and not ln.lower().startswith("url")]
    if not urls:
        ap.print_help()
        return
    if len(urls) > 2000:
        print(f"note: {len(urls)} URLs were given. This utility prints one line per URL; for large\n"
              f"      files use  python scripts/scan_file.py {a.file or '<file>'} --csv results.csv\n"
              f"      which streams the file, reports a summary and checks the training overlap.\n")
    det = SSADetector.load(a.model)
    configure(os.path.join(ROOT, "models", "settings.json"))
    rep = None if a.no_reputation else ReputationLayer.load(os.path.join(ROOT, "models", "reputation.json"))
    t0 = time.perf_counter()
    probs = det.predict_proba(urls)
    dt = (time.perf_counter() - t0) * 1000
    rows = []
    for u, p in zip(urls, probs):
        rc = rep.check(u) if rep else None
        r = final_verdict(float(p), rc, u)
        col = RED if r["verdict"] == "Phishing" else YELLOW if r["verdict"] == "Uncertain" else GREEN
        print(f"{col}{BOLD}{r['verdict']:<10}{RESET} {p*100:6.2f}%  {DIM}{r['label']:<13}{RESET} {u}")
        rows.append([u, f"{p:.5f}", r["verdict"], r["label"]])
        if a.explain:
            rp = build(det.explain(u), rc)
            for f in rp["findings"]:
                mark = {"bad": RED + "  ✗", "warn": YELLOW + "  !", "info": DIM + "  i", "good": GREEN + "  ✓"}[f["level"]]
                detail = f["detail"].replace("<b>", "").replace("</b>", "")
                print(f"{mark} {f['title']}{RESET}{DIM} — {detail}{RESET}")
            print(f"{DIM}  top model contributions (log-odds):{RESET}")
            for c in rp["contributions"][:6]:
                sign = RED + "+" if c["contribution"] > 0 else GREEN + "−"
                print(f"    {sign}{abs(c['contribution']):.2f}{RESET} {c['label']} = {c['value']:.3g}")
            print()
    print(f"{DIM}{len(urls)} URL(s) in {dt:.1f} ms{RESET}")
    if a.csv:
        with open(a.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["url", "phishing_probability", "verdict", "risk_level"])
            w.writerows(rows)
        print(f"saved {a.csv}")


if __name__ == "__main__":
    main()
