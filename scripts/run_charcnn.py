"""
Experiment E11 — deep-learning baseline: a character-level convolutional network.

The network follows the URLNet family (Le et al., 2018): the URL is treated as a raw
character sequence, embedded, passed through parallel convolutions of several widths,
max-pooled over time and classified by a small fully-connected head.  No hand-designed
features, no segmentation, no Public Suffix List.

Two variants are trained on exactly the same domain-grouped split as every other model
in this work, with an identical budget, so that the comparison between them is fair:

  D1  char-CNN                — conventional training on the raw training split;
  D2  char-CNN + CSA          — identical network and budget, trained on the
                                counterfactually augmented training set.

D2 tests whether Counterfactual Structural Augmentation is a property of the proposed
feature space or a general training procedure that transfers to an unrelated model
class.  Both variants are evaluated with the same metrics and the same held-out
counterfactual vocabulary as the structural models, so the numbers are comparable with
Tables 3.5-3.7 of the thesis.

Training is checkpointed after every chunk of work, so a run interrupted by a machine
going away resumes where it stopped:

    python scripts/run_charcnn.py --only D1                 # run to completion
    python scripts/run_charcnn.py --only D1 --budget 100    # train ~100 s, then save and exit
    python scripts/run_charcnn.py --only D1 --status        # what is done so far
"""
import argparse
import json
import os
import random
import sys
import time

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import torch  # noqa: E402
import torch.nn as nn  # noqa: E402
from sklearn.metrics import roc_auc_score  # noqa: E402

from phishlens.augment import augment, counterfactual  # noqa: E402
from phishlens.model import prepare_url  # noqa: E402

torch.set_num_threads(max(1, os.cpu_count() or 1))

MAXLEN = 128
# printable ASCII without space; index 0 = padding, 1 = out-of-vocabulary
ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!$&'()*+,;=%<>\"\\^`{|}"
STOI = {c: i + 2 for i, c in enumerate(ALPHABET)}
VOCAB = len(ALPHABET) + 2
CKPT_DIR = os.path.join(ROOT, "models", "charcnn")


def encode(urls) -> torch.Tensor:
    """Characters -> fixed-length integer sequence (lower-cased, right-padded)."""
    out = np.zeros((len(urls), MAXLEN), dtype=np.uint8)      # the alphabet fits in a byte
    for i, u in enumerate(urls):
        for j, ch in enumerate(u[:MAXLEN].lower()):
            out[i, j] = STOI.get(ch, 1)
    return torch.from_numpy(out)


class CharCNN(nn.Module):
    def __init__(self, emb: int = 32, filters: int = 96, widths=(3, 4, 5), drop: float = 0.3):
        super().__init__()
        self.emb = nn.Embedding(VOCAB, emb, padding_idx=0)
        self.convs = nn.ModuleList([nn.Conv1d(emb, filters, w, padding=w // 2) for w in widths])
        self.drop = nn.Dropout(drop)
        self.fc1 = nn.Linear(filters * len(widths), 128)
        self.fc2 = nn.Linear(128, 1)

    def forward(self, x):
        h = self.emb(x).transpose(1, 2)                       # B x emb x L
        h = torch.cat([c(h).relu().amax(dim=2) for c in self.convs], dim=1)
        h = self.drop(h)
        return self.fc2(self.drop(self.fc1(h).relu())).squeeze(1)


@torch.no_grad()
def predict(model, X, batch=4096):
    model.eval()
    out = np.empty(len(X), dtype=np.float64)
    for s in range(0, len(X), batch):
        out[s:s + batch] = torch.sigmoid(model(X[s:s + batch].long())).numpy()
    return out


def metrics(y, p, thr=0.5):
    yh = (p >= thr).astype(int)
    tp = int(((yh == 1) & (y == 1)).sum())
    tn = int(((yh == 0) & (y == 0)).sum())
    fp = int(((yh == 1) & (y == 0)).sum())
    fn = int(((yh == 0) & (y == 1)).sum())
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    return {"accuracy": (tp + tn) / len(y), "precision": prec, "recall": rec,
            "f1": 2 * prec * rec / max(prec + rec, 1e-9),
            "fpr": fp / max(fp + tn, 1), "roc_auc": float(roc_auc_score(y, p)),
            "tp": tp, "tn": tn, "fp": fp, "fn": fn}


# ------------------------------------------------------------------ training data cache
def build_inputs(variant, seed, copies, subsample):
    """Encoded training tensors for a variant, cached on disk so a resumed run is cheap."""
    path = os.path.join(CKPT_DIR, f"train_{variant}.pt")
    if os.path.exists(path):
        blob = torch.load(path, weights_only=False)
        return blob["X"], blob["y"]
    d = pd.read_csv(os.path.join(ROOT, "data", "corpus.csv.gz"), usecols=["url", "label", "split"])
    tr = d[d.split == "train"]
    if subsample and len(tr) > subsample:
        tr = tr.sample(subsample, random_state=seed)
    urls = [prepare_url(u) for u in tr.url]
    labels = tr.label.astype(int).tolist()
    if variant == "D2":
        urls, labels = augment(urls, labels, copies=copies, seed=seed)
    X, y = encode(urls), torch.tensor(labels, dtype=torch.float32)
    os.makedirs(CKPT_DIR, exist_ok=True)
    torch.save({"X": X, "y": y}, path)
    return X, y


def build_test():
    """Encoded test set and its counterfactual twins, cached on disk."""
    path = os.path.join(CKPT_DIR, "test.pt")
    if os.path.exists(path):
        blob = torch.load(path, weights_only=False)
        return blob["X"], blob["y"], blob["twins"], blob["source"]
    d = pd.read_csv(os.path.join(ROOT, "data", "corpus.csv.gz"), usecols=["url", "label", "split", "source"])
    te = d[d.split == "test"].reset_index(drop=True)
    urls = [prepare_url(u) for u in te.url]
    y = te.label.astype(int).values
    twins = {}
    for mode in ("all", "scheme", "www", "path"):
        rng = random.Random(99)
        tw = [counterfactual(u, int(lbl), rng, mode=mode) for u, lbl in zip(urls, y)]
        twins[mode] = {"X": encode(tw), "changed": np.array([a != b for a, b in zip(tw, urls)])}
    X = encode(urls)
    os.makedirs(CKPT_DIR, exist_ok=True)
    torch.save({"X": X, "y": y, "twins": twins, "source": te.source.tolist()}, path)
    return X, y, twins, te.source.tolist()


# ------------------------------------------------------------------ checkpointed training
def state_path(variant):
    return os.path.join(CKPT_DIR, f"{variant}.state")


def load_state(variant, model, opt):
    p = state_path(variant)
    if not os.path.exists(p):
        return {"epoch": 0, "cursor": 0, "seen": 0, "loss_sum": 0.0, "train_seconds": 0.0, "order": None}
    blob = torch.load(p, weights_only=False)
    model.load_state_dict(blob["model"])
    opt.load_state_dict(blob["opt"])
    return blob["meta"]


def save_state(variant, model, opt, meta):
    os.makedirs(CKPT_DIR, exist_ok=True)
    torch.save({"model": model.state_dict(), "opt": opt.state_dict(), "meta": meta},
               state_path(variant) + ".tmp")
    os.replace(state_path(variant) + ".tmp", state_path(variant))


def train_slice(variant, model, opt, X, y, *, epochs, batch, budget):
    """Train for at most `budget` seconds, then checkpoint. Returns True when finished."""
    meta = load_state(variant, model, opt)
    lossf = nn.BCEWithLogitsLoss()
    n = len(X)
    t_start = time.perf_counter()
    model.train()
    while meta["epoch"] < epochs:
        if meta["order"] is None:
            g = torch.Generator().manual_seed(1000 + meta["epoch"])
            meta["order"] = torch.randperm(n, generator=g).tolist()
            meta["cursor"] = meta["seen"] = 0
            meta["loss_sum"] = 0.0
        order = torch.tensor(meta["order"])
        while meta["cursor"] < n:
            idx = order[meta["cursor"]:meta["cursor"] + batch]
            opt.zero_grad()
            loss = lossf(model(X[idx].long()), y[idx])
            loss.backward()
            opt.step()
            meta["loss_sum"] += loss.item() * len(idx)
            meta["seen"] += len(idx)
            meta["cursor"] += len(idx)
            if budget and time.perf_counter() - t_start >= budget:
                meta["train_seconds"] += time.perf_counter() - t_start
                save_state(variant, model, opt, meta)
                pct = meta["cursor"] / n * 100
                print(f"  {variant} epoch {meta['epoch']+1}/{epochs} {pct:5.1f} %  "
                      f"loss {meta['loss_sum']/max(meta['seen'],1):.4f}  "
                      f"(total {meta['train_seconds']/60:.1f} min)", flush=True)
                return False
        print(f"  {variant} epoch {meta['epoch']+1} complete, mean loss "
              f"{meta['loss_sum']/max(meta['seen'],1):.4f}", flush=True)
        meta["epoch"] += 1
        meta["order"] = None
    meta["train_seconds"] += time.perf_counter() - t_start
    save_state(variant, model, opt, meta)
    return True


def evaluate(variant, model, epochs, batch):
    Xte, yte, twins, sources = build_test()
    t0 = time.perf_counter()
    p = predict(model, Xte)
    infer_ms = (time.perf_counter() - t0) / len(yte) * 1000
    m = metrics(yte, p)
    base = (p >= 0.5).astype(int)
    cfr = {}
    for mode, tw in twins.items():
        q = (predict(model, tw["X"]) >= 0.5).astype(int)
        ch = tw["changed"]
        cfr[mode] = float((base[ch] != q[ch]).mean()) if ch.sum() else 0.0
    meta = torch.load(state_path(variant), weights_only=False)["meta"]
    m.update({"cfr": cfr["all"], "cfr_scheme": cfr["scheme"], "cfr_www": cfr["www"],
              "cfr_path": cfr["path"], "train_seconds": round(meta["train_seconds"], 1),
              "inference_ms_per_url": round(infer_ms, 4),
              "parameters": sum(q.numel() for q in model.parameters()),
              "epochs": epochs, "batch": batch, "maxlen": MAXLEN})
    src = np.array(sources)
    m["per_source"] = {s: {"n": int((src == s).sum()),
                           "accuracy": float(((p[src == s] >= .5).astype(int) == yte[src == s]).mean())}
                       for s in sorted(set(sources))}
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--batch", type=int, default=1024)
    ap.add_argument("--lr", type=float, default=2e-3)
    ap.add_argument("--copies", type=int, default=2, help="counterfactual draws for D2")
    ap.add_argument("--subsample", type=int, default=0, help="cap the training split (0 = use all)")
    ap.add_argument("--only", default="", help="D1 or D2")
    ap.add_argument("--budget", type=float, default=0, help="seconds of training per invocation (0 = run to the end)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--status", action="store_true", help="report progress and exit")
    a = ap.parse_args()

    torch.manual_seed(a.seed)
    np.random.seed(a.seed)
    random.seed(a.seed)
    res_path = os.path.join(ROOT, "reports", "dl.json")
    res = json.load(open(res_path)) if os.path.exists(res_path) else {}

    if a.status:
        for v in ("D1", "D2"):
            if v in res:
                print(f"{v}: done — accuracy {res[v]['accuracy']*100:.2f} %, CFR {res[v]['cfr']*100:.2f} %")
            elif os.path.exists(state_path(v)):
                meta = torch.load(state_path(v), weights_only=False)["meta"]
                print(f"{v}: epoch {meta['epoch']+1}/{a.epochs}, {meta['train_seconds']/60:.1f} min trained")
            else:
                print(f"{v}: not started")
        return

    for variant in [v for v in ("D1", "D2") if not a.only or v == a.only]:
        if variant in res:
            print(f"{variant} already evaluated, skipping")
            continue
        X, y = build_inputs(variant, a.seed, a.copies, a.subsample)
        model = CharCNN()
        opt = torch.optim.Adam(model.parameters(), lr=a.lr)
        finished = train_slice(variant, model, opt, X, y,
                               epochs=a.epochs, batch=a.batch, budget=a.budget)
        if not finished:
            return                                    # resume on the next invocation
        print(f"  {variant} training complete, evaluating ...", flush=True)
        m = evaluate(variant, model, a.epochs, a.batch)
        res[variant] = m
        json.dump(res, open(res_path, "w"), indent=1)
        torch.save(model.state_dict(), os.path.join(ROOT, "models", f"charcnn_{variant}.pt"))
        print(f"  {variant}: accuracy {m['accuracy']*100:.2f} %   F1 {m['f1']*100:.2f} %   "
              f"AUC {m['roc_auc']:.4f}   FPR {m['fpr']*100:.2f} %   CFR {m['cfr']*100:.2f} %", flush=True)

    print("saved", res_path)


if __name__ == "__main__":
    main()
