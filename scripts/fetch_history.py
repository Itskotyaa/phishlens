"""
Download the whole history of the OpenPhish public feed on a slow or unstable connection.

A plain `git clone` of the repository (about 12,000 commits, ~15 MB) has to succeed in one piece; on a slow
link it breaks off and everything is lost. This script starts from a shallow clone and deepens it step by
step (`git fetch --deepen`), so a broken step costs only that step and is simply retried. When the clone is
complete, the history is imported into the dated feed store (data/feeds/phishing_feed.csv.gz).

    python scripts/fetch_history.py [--step 300] [--retries 50]
    python scripts/fetch_history.py --bundle data/feeds/openphish.bundle

When even that is too slow, the repository can be brought as a git bundle (one file made with
`git bundle create openphish.bundle --all` from a clone elsewhere): it is cloned locally, pointed back at
GitHub and brought up to date with an ordinary pull, which downloads only the newest commits.
"""
import argparse
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from phishlens.feeds import REPO, FeedStore, remove_tree  # noqa: E402

REPO_DIR = os.path.join(ROOT, "data", "feeds", "openphish_repo")


def log(*a):
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


def git(*args, timeout=900):
    return subprocess.run(["git", "-C", REPO_DIR, *args], capture_output=True, text=True, timeout=timeout)


def commits():
    r = git("rev-list", "--count", "HEAD")
    return int(r.stdout.strip()) if r.returncode == 0 else 0


def shallow():
    return git("rev-parse", "--is-shallow-repository").stdout.strip() == "true"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--step", type=int, default=300, help="commits per deepening step")
    ap.add_argument("--retries", type=int, default=50)
    ap.add_argument("--bundle", help="git bundle with the repository history")
    ap.add_argument("--fresh", action="store_true",
                    help="download the whole repository again in one clone; the old copy is kept until it succeeds")
    a = ap.parse_args()
    if not shutil.which("git"):
        log("git is not installed")
        sys.exit(1)
    if a.bundle:
        if not os.path.exists(a.bundle):
            log("bundle not found:", a.bundle)
            sys.exit(1)
        check = subprocess.run(["git", "bundle", "list-heads", a.bundle], capture_output=True, text=True)
        if check.returncode != 0:
            log("the bundle is damaged:", check.stderr.strip())
            sys.exit(1)
        remove_tree(REPO_DIR)
        subprocess.run(["git", "clone", "-q", a.bundle, REPO_DIR], check=True, timeout=900)
        git("remote", "set-url", "origin", REPO)
        log(f"repository restored from the bundle: {commits()} commits")
    if a.fresh:
        tmp = REPO_DIR + "_new"
        remove_tree(tmp)
        log("downloading the whole repository in one clone ...")
        t0 = time.time()
        r = subprocess.run(["git", "clone", "-q", REPO, tmp], capture_output=True, text=True, timeout=3600)
        if r.returncode != 0:
            remove_tree(tmp)
            log("the clone failed after", round(time.time() - t0), "s:", (r.stderr.strip().splitlines() or [""])[-1])
            log("the existing copy of the history is unchanged")
            sys.exit(1)
        size = sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(tmp) for f in fs)
        log(f"downloaded {size / 1e6:.1f} MB in {time.time() - t0:.0f} s "
            f"({size / 1e3 / max(1e-9, time.time() - t0):.0f} KB/s)")
        remove_tree(REPO_DIR)
        os.rename(tmp, REPO_DIR)
    ok = os.path.exists(os.path.join(REPO_DIR, ".git")) and git("rev-parse", "--verify", "-q", "HEAD").returncode == 0
    if not ok:
        remove_tree(REPO_DIR)
        for attempt in range(a.retries):
            r = subprocess.run(["git", "clone", "-q", "--depth", "1", REPO, REPO_DIR], capture_output=True,
                               text=True, timeout=900)
            if r.returncode == 0:
                break
            log("shallow clone failed, retrying:", r.stderr.strip().splitlines()[-1:] or "")
            remove_tree(REPO_DIR)
            time.sleep(5)
        else:
            sys.exit(1)
    log(f"start: {commits()} commits, shallow = {shallow()}")
    failures, t0 = 0, time.time()
    while shallow():
        n0 = commits()
        r = git("fetch", "-q", f"--deepen={a.step}")
        if r.returncode != 0:
            failures += 1
            log(f"step failed ({failures}/{a.retries}):", (r.stderr.strip().splitlines() or [""])[-1])
            if failures >= a.retries:
                log("giving up; run the script again to continue from here")
                sys.exit(1)
            time.sleep(5)
            continue
        n1 = commits()
        log(f"{n1} commits (+{n1 - n0}), {round(time.time() - t0)} s")
        if n1 == n0:
            break
    log(f"history complete: {commits()} commits")
    st = FeedStore(ROOT)
    before = len(st.df)
    n = st.sync_git(log=log)          # repository is complete: pulls the newest commits and imports everything
    st.save()
    log(f"feed store: {before} -> {len(st.df)} URLs ({n} new), newest {st.newest()}")
    if a.bundle:
        os.remove(a.bundle)          # the repository now holds everything the bundle had


if __name__ == "__main__":
    main()
