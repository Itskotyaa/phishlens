"""
Dated store of fresh phishing URLs for periodic retraining.

Every URL is kept with the moment it was first seen (Unix time, UTC). Sources:

  * the OpenPhish public feed - the 300 newest phishing URLs, republished twice a day in the
    GitHub repository openphish/public_feed; its git history goes back to October 2024, so a
    clone gives about 380 thousand dated URLs at once;
  * the current snapshot of the same feed (one HTTP request, used when git is not available);
  * text files placed in data/fresh/ (one URL per line; the date is taken from the file name,
    e.g. openphish_2026-09-27.txt, or from the file's modification time).

The store is data/feeds/phishing_feed.csv.gz with the columns url, first_seen, source.
"""
from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone

import pandas as pd

REPO = "https://github.com/openphish/public_feed"
RAW = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
DATE_IN_NAME = re.compile(r"(\d{4}-\d{2}-\d{2})")


class FeedStore:
    def __init__(self, root: str):
        self.root = root
        self.dir = os.path.join(root, "data", "feeds")
        self.path = os.path.join(self.dir, "phishing_feed.csv.gz")
        os.makedirs(self.dir, exist_ok=True)
        if os.path.exists(self.path):
            self.df = pd.read_csv(self.path)
        else:
            self.df = pd.DataFrame({"url": pd.Series(dtype=str), "first_seen": pd.Series(dtype="int64"),
                                    "source": pd.Series(dtype=str)})

    # ------------------------------------------------------------------ adding
    def add(self, items, source: str) -> int:
        """items: iterable of (url, first_seen). Keeps the earliest date of every URL."""
        new = pd.DataFrame(list(items), columns=["url", "first_seen"])
        if new.empty:
            return 0
        new["url"] = new.url.str.strip()
        new = new[new.url.str.match(r"^https?://", case=False)]
        new["source"] = source
        before = set(self.df.url)
        df = pd.concat([self.df, new], ignore_index=True).sort_values("first_seen")
        self.df = df.drop_duplicates("url", keep="first").reset_index(drop=True)
        return int(len(set(self.df.url) - before))

    def save(self):
        self.df.to_csv(self.path, index=False, compression="gzip")

    # ------------------------------------------------------------------ sources
    def sync_git(self, log=print) -> int:
        """Clone or update the OpenPhish repository and import its dated history.

        When the store already holds the history, only the commits since its newest entry are downloaded
        (a shallow clone), which takes seconds even on a slow connection; the full history (about 15 MB) is
        cloned only into an empty store."""
        if not shutil.which("git"):
            raise RuntimeError("git is not installed")
        repo = os.path.join(self.dir, "openphish_repo")
        ok = os.path.exists(os.path.join(repo, ".git")) and subprocess.run(
            ["git", "-C", repo, "rev-parse", "--verify", "-q", "HEAD"], capture_output=True).returncode == 0
        if os.path.exists(repo) and not ok:
            remove_tree(repo)      # an interrupted clone
        if ok:
            log("updating the OpenPhish repository ...")
            subprocess.run(["git", "-C", repo, "pull", "-q"], check=True, timeout=1800)
        else:
            cmd = ["git", "clone", "-q"]
            if len(self.df):
                since = datetime.fromtimestamp(int(self.df.first_seen.max()) - 3 * 86400, timezone.utc)
                cmd.append("--shallow-since=" + since.strftime("%Y-%m-%d"))
                log(f"cloning the OpenPhish repository since {since:%Y-%m-%d} ...")
            else:
                log("cloning the full OpenPhish history (about 15 MB) ...")
            subprocess.run(cmd + [REPO, repo], check=True, timeout=1800)
        out = subprocess.run(["git", "-C", repo, "log", "--reverse", "--format=C %ct", "-p", "--unified=0",
                              "--", "feed.txt"], check=True, capture_output=True, text=True,
                             encoding="utf-8", errors="ignore").stdout
        items, t = [], None
        for line in out.splitlines():
            if line.startswith("C "):
                t = int(line[2:])
            elif line.startswith("+http") and t is not None:
                items.append((line[1:].strip(), t))
        n = self.add(items, "openphish")
        log(f"OpenPhish history: {len(items)} records, {n} new URLs")
        return n

    def sync_snapshot(self, log=print) -> int:
        """Download the current 300 URLs of the OpenPhish feed (no git needed)."""
        req = urllib.request.Request(RAW, headers={"User-Agent": "PhishLens"})
        with urllib.request.urlopen(req, timeout=60) as r:
            text = r.read().decode("utf-8", "ignore")
        now = int(time.time())
        n = self.add(((u, now) for u in text.splitlines() if u.strip()), "openphish")
        log(f"OpenPhish snapshot: {n} new URLs")
        return n

    def import_folder(self, folder: str | None = None, log=print) -> int:
        folder = folder or os.path.join(self.root, "data", "fresh")
        total = 0
        for f in sorted(glob.glob(os.path.join(folder, "*.txt"))):
            m = DATE_IN_NAME.search(os.path.basename(f))
            t = int(datetime.strptime(m.group(1), "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()) if m \
                else int(os.path.getmtime(f))
            with open(f, encoding="utf-8", errors="ignore") as fh:
                total += self.add(((u.strip(), t) for u in fh if u.startswith("http")), "file:" + os.path.basename(f))
        log(f"local files: {total} new URLs")
        return total

    def sync(self, log=print) -> dict:
        """Best effort: full history via git, otherwise the current snapshot; then local files."""
        res = {}
        try:
            res["git"] = self.sync_git(log)
        except Exception as e:  # noqa: BLE001
            log(f"git history not available ({e}); downloading the current snapshot")
            try:
                res["snapshot"] = self.sync_snapshot(log)
            except Exception as e2:  # noqa: BLE001
                log(f"snapshot not available ({e2})")
        res["files"] = self.import_folder(log=log)
        self.save()
        res["total"] = int(len(self.df))
        res["newest"] = self.newest()
        return res

    # ------------------------------------------------------------------ queries
    def newest(self) -> str | None:
        if self.df.empty:
            return None
        return datetime.fromtimestamp(int(self.df.first_seen.max()), timezone.utc).strftime("%Y-%m-%d %H:%M")

    def between(self, start: str | None = None, end: str | None = None) -> pd.DataFrame:
        df = self.df
        if start:
            df = df[df.first_seen >= _ts(start)]
        if end:
            df = df[df.first_seen < _ts(end)]
        return df


def remove_tree(path):
    """shutil.rmtree that also removes read-only files (git marks its objects read-only on Windows)."""
    import stat

    def fix(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)
    if not os.path.exists(path):
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=fix)
    else:
        shutil.rmtree(path, onerror=fix)


def _ts(day: str) -> int:
    return int(datetime.strptime(day[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())

