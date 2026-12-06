"""
Model management for the web interface: which model is active, the reports of past updates,
and one background job at a time (feed sync or retraining) run as a separate process with
scripts/update_model.py, so the server keeps answering while a candidate is being trained.
"""
from __future__ import annotations

import glob
import json
import os
import subprocess
import sys
import threading
import time

from .feeds import FeedStore


class ModelManager:
    def __init__(self, root: str, default_model: str):
        self.root = root
        self.models = os.path.join(root, "models")
        self.pointer = os.path.join(self.models, "current.json")
        self.log_path = os.path.join(root, "reports", "update_log.txt")
        self.default_model = default_model
        self.proc: subprocess.Popen | None = None
        self.job: dict = {}
        self.lock = threading.Lock()

    # ------------------------------------------------------------------ active model
    def current(self) -> dict:
        if os.path.exists(self.pointer):
            try:
                cur = json.load(open(self.pointer, encoding="utf-8"))
                if os.path.exists(os.path.join(self.models, cur["model"], "config.json")):
                    return cur
            except (ValueError, KeyError, OSError):
                pass
        return {"model": self.default_model}

    def model_dir(self) -> str:
        return os.path.join(self.models, self.current()["model"])

    def rollback(self) -> dict | None:
        cur = self.current()
        prev = cur.get("previous")
        if not prev or not os.path.exists(os.path.join(self.models, prev, "config.json")):
            return None
        old = {}
        rep = os.path.join(self.models, prev, "update_report.json")
        if os.path.exists(rep):            # the previous model was itself an update: restore its pointer
            r = json.load(open(rep, encoding="utf-8"))
            old = {"previous": r.get("current"), "data_until": r.get("cutoff"),
                   "corpus": f"corpus_{prev}.csv.gz"}
        if cur.get("anchor") and prev != cur["anchor"].get("model"):
            old["anchor"] = cur["anchor"]
        new = {"model": prev, **{k: v for k, v in old.items() if v}, "applied": time.strftime("%Y-%m-%dT%H:%M:%S"),
               "rolled_back_from": cur["model"]}
        json.dump(new, open(self.pointer, "w", encoding="utf-8"), indent=1)
        return new

    # ------------------------------------------------------------------ reports
    def reports(self) -> list[dict]:
        out = []
        for f in glob.glob(os.path.join(self.root, "reports", "update_*.json")):
            try:
                r = json.load(open(f, encoding="utf-8"))
            except (ValueError, OSError):
                continue
            if "results" in r:
                r["_mtime"] = os.path.getmtime(f)
                out.append(r)
        return sorted(out, key=lambda r: r["_mtime"], reverse=True)

    def feed_info(self) -> dict:
        try:
            st = FeedStore(self.root)
        except Exception:  # noqa: BLE001
            return {"total": 0, "newest": None}
        return {"total": int(len(st.df)), "newest": st.newest(), "last_7_days": int(
            (st.df.first_seen >= time.time() - 7 * 86400).sum()) if len(st.df) else 0}

    # ------------------------------------------------------------------ background job
    def start(self, kind: str) -> bool:
        with self.lock:
            if self.running():
                return False
            args = [sys.executable, os.path.join(self.root, "scripts", "update_model.py")]
            if kind == "sync":
                args.append("--sync-only")
            os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
            fh = open(self.log_path, "w", encoding="utf-8")
            env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1"}
            self.proc = subprocess.Popen(args, cwd=self.root, stdout=fh, stderr=subprocess.STDOUT, env=env)
            self.job = {"kind": kind, "started": time.time(), "model_before": self.current()["model"]}
            return True

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def status(self) -> dict:
        tail = ""
        if os.path.exists(self.log_path):
            with open(self.log_path, encoding="utf-8", errors="ignore") as fh:
                tail = "".join(fh.readlines()[-14:])
        st = {"running": self.running(), "log": tail, **self.job}
        if self.proc is not None and not st["running"]:
            st["returncode"] = self.proc.returncode
        if st.get("started"):
            st["elapsed"] = int(time.time() - st["started"])
        return st
