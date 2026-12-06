"""
SSA-CSA hybrid phishing detector.

Architecture (two complementary views of the URL + a stacking meta-learner):

    URL --canonicalise--> segments
        |-- View A: Segment-wise Structural Analysis (80 features, groups G1-G4)
        |           -> gradient-boosted decision trees (LightGBM)
        |-- View B: character n-grams (3-5) of the scheme-less URL, feature hashing
        |           -> L2-regularised logistic regression
        '-- Meta-learner: logistic regression over the logits of A and B, trained on
                          out-of-fold predictions (domain-grouped K-fold)

Training data is expanded by Counterfactual Structural Augmentation (augment.py),
and the Segment Naturalness Model is cross-fitted so that no URL is scored by a
language model that has seen it.

The model is stored in version-independent formats (LightGBM text model, NumPy
arrays, JSON) so that it can be loaded with any recent scikit-learn/LightGBM.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import time
from multiprocessing import Pool

import numpy as np

from .augment import augment as csa_augment
from .augment import ensure_scheme
from .features import FEATURE_GROUPS, FEATURE_LABELS, FEATURE_NAMES, brand_analysis, extract
from .naturalness import SegmentNaturalnessModel
from .segmenter import canonicalize, segment

N_FEATURES_HASH = 2 ** 20
NGRAM_RANGE = (3, 5)
TLD_INDEX = FEATURE_NAMES.index("tld_code")

LGB_PARAMS = dict(
    objective="binary", learning_rate=0.07, num_leaves=127, min_data_in_leaf=40,
    feature_fraction=0.85, bagging_fraction=0.85, bagging_freq=1, lambda_l2=1.0,
    max_cat_to_onehot=8, cat_smooth=20, max_bin=127, verbose=-1, num_threads=0, seed=7,
)
LGB_ROUNDS = 500


# ------------------------------------------------------------------ helpers
def strip_scheme(u: str) -> str:
    i = u.find("://")
    return u[i + 3:] if 0 <= i < 12 else u


def prepare_url(u: str) -> str:
    return canonicalize(ensure_scheme(u))


def _logit(p):
    p = np.clip(p, 1e-6, 1 - 1e-6)
    return np.log(p / (1 - p))


def _sigmoid(z):
    return 1.0 / (1.0 + np.exp(-z))


def domain_fold(u: str, k: int) -> int:
    s = segment(u)
    d = s.registered_domain or s.host
    return int(hashlib.md5(d.encode()).hexdigest()[:8], 16) % k


def snm_segments(urls, labels=None) -> dict:
    host, path = [], []
    for i, u in enumerate(urls):
        if labels is not None and labels[i] != 0:
            continue
        s = segment(u)
        if s.is_ip:
            continue
        host.append(s.registered_label)
        sub = s.subdomain
        sub = sub[4:] if sub.startswith("www.") else ("" if sub == "www" else sub)
        if sub:
            host.append(sub)
        pq = (s.path + ("?" + s.query if s.query else "")).lower()
        if pq:
            path.append(pq)
    return {"host": host, "path": path}


_WORKER_SNM = None


def _init_worker(arrays):
    global _WORKER_SNM
    _WORKER_SNM = SegmentNaturalnessModel.from_arrays(arrays) if arrays is not None else None


def _feat_chunk(urls):
    out = np.empty((len(urls), len(FEATURE_NAMES)), dtype=np.float32)
    for i, u in enumerate(urls):
        f = extract(u, _WORKER_SNM)
        out[i] = [f[k] for k in FEATURE_NAMES]
    return out


def feature_matrix(urls, snm: SegmentNaturalnessModel | None, processes: int | None = None) -> np.ndarray:
    urls = list(urls)
    if len(urls) < 5000:
        _init_worker(snm.to_arrays() if snm else None)
        return _feat_chunk(urls)
    processes = processes or max(1, (os.cpu_count() or 2))
    chunks = [urls[i:i + 5000] for i in range(0, len(urls), 5000)]
    with Pool(processes, initializer=_init_worker, initargs=(snm.to_arrays() if snm else None,)) as pool:
        mats = pool.map(_feat_chunk, chunks)
    return np.vstack(mats)


# ------------------------------------------------------------------ n-gram view
class NgramView:
    def __init__(self, alpha: float = 2e-7, epochs: int = 15):
        from sklearn.feature_extraction.text import HashingVectorizer
        self.alpha, self.epochs = alpha, epochs
        self.vec = HashingVectorizer(analyzer="char", ngram_range=NGRAM_RANGE, n_features=N_FEATURES_HASH,
                                     alternate_sign=False, norm="l2", lowercase=True, binary=True)
        self.coef = None
        self.intercept = 0.0

    def fit(self, urls, y):
        # logistic regression optimised with SGD (log-loss) - same model family as
        # liblinear LR, ~12x faster on 10^6 hashed n-gram features with equal ROC-AUC
        from sklearn.linear_model import SGDClassifier
        X = self.transform(urls)
        clf = SGDClassifier(loss="log_loss", alpha=self.alpha, max_iter=self.epochs, tol=None,
                            random_state=3, average=False)
        clf.fit(X, y)
        self.coef = clf.coef_.ravel().astype(np.float32)
        self.intercept = float(clf.intercept_[0])
        return self

    def fit_matrix(self, X, y, rows=None, chunk: int = 100_000):
        """Fit on (a row subset of) a pre-computed hashed matrix, in chunks.

        Chunked partial_fit keeps the peak memory low: slicing a 10^6 x 2^20 sparse
        matrix with a boolean mask would otherwise copy gigabytes.
        """
        import numpy as _np
        from sklearn.linear_model import SGDClassifier
        idx = _np.arange(X.shape[0]) if rows is None else _np.where(rows)[0]
        y = _np.asarray(y)
        clf = SGDClassifier(loss="log_loss", alpha=self.alpha, max_iter=1, tol=None, random_state=3,
                            learning_rate="optimal")
        rng = _np.random.RandomState(3)
        for epoch in range(self.epochs):
            order = idx[rng.permutation(len(idx))]
            for i in range(0, len(order), chunk):
                part = _np.sort(order[i:i + chunk])
                clf.partial_fit(X[part], y[part], classes=[0, 1])
        self.coef = clf.coef_.ravel().astype(np.float32)
        self.intercept = float(clf.intercept_[0])
        return self

    def decision_rows(self, X, rows=None, chunk: int = 200_000) -> np.ndarray:
        idx = np.arange(X.shape[0]) if rows is None else np.where(rows)[0]
        out = np.empty(len(idx))
        for i in range(0, len(idx), chunk):
            part = idx[i:i + chunk]
            out[i:i + len(part)] = np.asarray(X[part] @ self.coef + self.intercept).ravel()
        return out

    def transform(self, urls, chunk: int = 200_000):
        """Hashed n-gram matrix. Large inputs are built in two passes (count, then fill a preallocated
        CSR matrix), so the peak memory is the matrix itself plus one chunk instead of twice the matrix."""
        import scipy.sparse as sp
        urls = list(urls)
        if len(urls) <= chunk:
            X = self.vec.transform([strip_scheme(u) for u in urls])
            X.data = X.data.astype(np.float32)
            return X
        bounds = list(range(0, len(urls), chunk))
        nnz = [self.vec.transform([strip_scheme(u) for u in urls[i:i + chunk]]).nnz for i in bounds]
        data = np.empty(sum(nnz), dtype=np.float32)
        indices = np.empty(sum(nnz), dtype=np.int32)
        indptr = np.empty(len(urls) + 1, dtype=np.int64)
        indptr[0] = 0
        pos = 0
        for i, n in zip(bounds, nnz):
            X = self.vec.transform([strip_scheme(u) for u in urls[i:i + chunk]])
            data[pos:pos + n] = X.data
            indices[pos:pos + n] = X.indices
            indptr[i + 1:i + 1 + X.shape[0]] = X.indptr[1:] + pos
            pos += n
            del X
        return sp.csr_matrix((data, indices, indptr), shape=(len(urls), N_FEATURES_HASH))

    def decision_matrix(self, X) -> np.ndarray:
        return np.asarray(X @ self.coef + self.intercept).ravel()

    def decision(self, urls) -> np.ndarray:
        X = self.transform(urls)
        return np.asarray(X @ self.coef + self.intercept).ravel()

    def char_contributions(self, url: str) -> list[float]:
        """Distribute each n-gram's contribution over the characters it covers
        (mapped back from the masked lexical text onto the original URL)."""
        from sklearn.feature_extraction import FeatureHasher
        text = strip_scheme(url)
        # map positions of `text` to positions of `url`
        seg = segment(url)
        body_off = len(url) - len(strip_scheme(url))
        pos_map: list[list[int]] = []
        if "registered_label" in seg.spans and "\u00a7" in text and not seg.is_ip:
            la, lb = seg.spans["registered_label"]
            k = text.index("\u00a7")
            for j in range(len(text)):
                if j < k:
                    pos_map.append([body_off + j])
                elif j == k:
                    pos_map.append(list(range(la, lb)))
                else:
                    pos_map.append([lb + (j - k - 1)])
        else:
            pos_map = [[body_off + j] for j in range(len(text))]
        low = text.lower()
        grams, pos = [], []
        for n in range(NGRAM_RANGE[0], NGRAM_RANGE[1] + 1):
            for i in range(len(low) - n + 1):
                grams.append(low[i:i + n])
                pos.append((i, n))
        contrib = [0.0] * len(url)
        if not grams:
            return contrib
        uniq = sorted(set(grams))
        norm = 1.0 / math.sqrt(len(uniq))  # binary + l2 norm
        hasher = FeatureHasher(n_features=N_FEATURES_HASH, input_type="string", alternate_sign=False)
        idx = hasher.transform([[g] for g in uniq]).indices
        w = {g: float(self.coef[j]) * norm for g, j in zip(uniq, idx)}
        cnt: dict[str, int] = {}
        for g in grams:
            cnt[g] = cnt.get(g, 0) + 1
        for g, (i, n) in zip(grams, pos):
            share = w[g] / cnt[g] / n
            for k in range(i, i + n):
                targets = pos_map[k] if k < len(pos_map) else []
                for t in targets:
                    if 0 <= t < len(contrib):
                        contrib[t] += share / len(targets)
        return contrib


# ------------------------------------------------------------------ full model
class SSADetector:
    """Segment-wise Structural Analysis with Counterfactual Structural Augmentation."""

    def __init__(self, use_struct=True, use_ngram=True, use_csa=True, use_snm=True,
                 feature_groups=None, csa_ratio=1.0, csa_copies=2, k_folds=3, lgb_rounds=LGB_ROUNDS, verbose=True):
        self.use_struct, self.use_ngram, self.use_csa, self.use_snm = use_struct, use_ngram, use_csa, use_snm
        self.feature_groups = feature_groups or list(FEATURE_GROUPS.keys())
        self.csa_ratio, self.csa_copies = csa_ratio, csa_copies
        self.k_folds, self.lgb_rounds, self.verbose = k_folds, lgb_rounds, verbose
        self.snm: SegmentNaturalnessModel | None = None
        self.booster = None
        self.ngram: NgramView | None = None
        self.meta = {"w_struct": 1.0, "w_ngram": 0.0, "b": 0.0}
        self.info: dict = {}

    # ---------------------------------------------------------------- utils
    def _log(self, *a):
        if self.verbose:
            print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)

    @property
    def active_features(self) -> list[str]:
        feats = [f for g in self.feature_groups for f in FEATURE_GROUPS[g]]
        if not self.use_snm:
            feats = [f for f in feats if not f.startswith("snm_")]
        return feats

    def _cols(self):
        return [FEATURE_NAMES.index(f) for f in self.active_features]

    def _train_booster(self, X, y):
        import lightgbm as lgb
        cols = self._cols()
        feats = self.active_features
        cat = ["tld_code"] if "tld_code" in feats else []
        ds = lgb.Dataset(X[:, cols], label=y, feature_name=feats, categorical_feature=cat, free_raw_data=True)
        return lgb.train(LGB_PARAMS, ds, num_boost_round=self.lgb_rounds)

    # ---------------------------------------------------------------- fit
    def fit(self, urls, y):
        t0 = time.time()
        urls = [prepare_url(u) for u in urls]
        y = list(map(int, y))
        if self.use_csa:
            urls, y = csa_augment(urls, y, copies=self.csa_copies, seed=11)
            self._log(f"CSA: training set expanded to {len(urls)} URLs")
        y = np.asarray(y)
        folds = np.array([domain_fold(u, self.k_folds) for u in urls])
        oof_s = np.zeros(len(urls))
        oof_n = np.zeros(len(urls))
        X = None

        if self.use_struct:
            X = np.zeros((len(urls), len(FEATURE_NAMES)), dtype=np.float32)
            if self.use_snm:
                # cross-fitting: each fold is scored by an SNM trained on the other folds' legit URLs
                for k in range(self.k_folds):
                    tr = [u for u, f, l in zip(urls, folds, y) if f != k and l == 0]
                    snm_k = SegmentNaturalnessModel().fit(snm_segments(tr))
                    idx = np.where(folds == k)[0]
                    X[idx] = feature_matrix([urls[i] for i in idx], snm_k)
                    self._log(f"features fold {k}: {len(idx)} URLs")
                self.snm = SegmentNaturalnessModel().fit(snm_segments([u for u, l in zip(urls, y) if l == 0]))
            else:
                X = feature_matrix(urls, None)
                self._log("features computed (no SNM)")

        # out-of-fold predictions for the stacking meta-learner
        need_meta = self.use_struct and self.use_ngram
        if need_meta:
            for k in range(self.k_folds):
                tr, te = folds != k, folds == k
                b = self._train_booster(X[tr], y[tr])
                oof_s[te] = b.predict(X[te][:, self._cols()], raw_score=True)
                ng = NgramView().fit([u for u, m in zip(urls, tr) if m], y[tr])
                oof_n[te] = ng.decision([u for u, m in zip(urls, te) if m])
                self._log(f"OOF fold {k} done")
            from sklearn.linear_model import LogisticRegression
            Z = np.column_stack([oof_s, oof_n])
            meta = LogisticRegression(C=1.0).fit(Z, y)
            self.meta = {"w_struct": float(meta.coef_[0, 0]), "w_ngram": float(meta.coef_[0, 1]),
                         "b": float(meta.intercept_[0])}
            self._log("meta-learner:", self.meta)
        elif self.use_ngram:
            self.meta = {"w_struct": 0.0, "w_ngram": 1.0, "b": 0.0}
        else:
            self.meta = {"w_struct": 1.0, "w_ngram": 0.0, "b": 0.0}

        if self.use_struct:
            self.booster = self._train_booster(X, y)
            self._log("final LightGBM trained")
        if self.use_ngram:
            self.ngram = NgramView().fit(urls, y)
            self._log("final n-gram model trained")
        self.info.update({"n_train": int(len(urls)), "train_seconds": round(time.time() - t0, 1),
                          "phishing_share": float(y.mean())})
        return self

    # ---------------------------------------------------------------- predict
    def components(self, urls, prepared=False):
        urls = list(urls) if prepared else [prepare_url(u) for u in urls]
        zs = np.zeros(len(urls))
        zn = np.zeros(len(urls))
        if self.use_struct:
            X = feature_matrix(urls, self.snm)
            zs = self.booster.predict(X[:, self._cols()], raw_score=True)
        if self.use_ngram:
            zn = self.ngram.decision(urls)
        z = self.meta["w_struct"] * zs + self.meta["w_ngram"] * zn + self.meta["b"]
        return _sigmoid(z), zs, zn

    def predict_proba(self, urls):
        return self.components(urls)[0]

    # ---------------------------------------------------------------- explain
    def explain(self, url: str, top_k: int = 10) -> dict:
        u = prepare_url(url)
        seg = segment(u)
        f = extract(u, self.snm, seg)
        p, zs, zn = self.components([u], prepared=True)
        out = {"url": u, "probability": float(p[0]), "struct_logit": float(zs[0]),
               "ngram_logit": float(zn[0]), "segments": seg.as_dict(), "spans": seg.spans,
               "brand": brand_analysis(seg), "features": {k: float(v) for k, v in f.items()}}
        if self.use_struct:
            x = np.array([[f[k] for k in FEATURE_NAMES]], dtype=np.float32)[:, self._cols()]
            contrib = self.booster.predict(x, pred_contrib=True)[0]
            names = self.active_features
            pairs = sorted(zip(names, contrib[:-1] * self.meta["w_struct"]), key=lambda t: -abs(t[1]))
            out["contributions"] = [{"feature": n, "label": FEATURE_LABELS.get(n, n), "value": float(f[n]),
                                     "contribution": float(c)} for n, c in pairs[:top_k] if abs(c) > 1e-4]
            out["base_value"] = float(contrib[-1])
        if self.use_ngram:
            cc = self.ngram.char_contributions(u)
            out["char_contrib"] = [c * self.meta["w_ngram"] for c in cc]
        if self.snm is not None:
            out["char_surprise"] = self._char_surprise(u, seg)
        return out

    def _char_surprise(self, u, seg):
        vals = [0.0] * len(u)
        for key, st in (("subdomain", "host"), ("registered_label", "host"), ("path", "path"), ("query", "path")):
            if key in seg.spans:
                a, b = seg.spans[key]
                text = u[a:b]
                if key == "subdomain":
                    text = text[:-1]
                if key == "query":
                    a, text = a + 1, text[1:]
                cs = self.snm.char_surprise(text, st)
                for i, v in enumerate(cs):
                    if a + i < len(vals):
                        vals[a + i] = v
        return vals

    # ---------------------------------------------------------------- persistence
    def save(self, directory: str, extra_info: dict | None = None):
        os.makedirs(directory, exist_ok=True)
        cfg = {"use_struct": self.use_struct, "use_ngram": self.use_ngram, "use_csa": self.use_csa,
               "use_snm": self.use_snm, "feature_groups": self.feature_groups, "meta": self.meta,
               "feature_names": FEATURE_NAMES, "info": {**self.info, **(extra_info or {})},
               "ngram": {"range": NGRAM_RANGE, "n_features": N_FEATURES_HASH}}
        with open(os.path.join(directory, "config.json"), "w") as fh:
            json.dump(cfg, fh, indent=2)
        arrays = {}
        if self.snm is not None:
            arrays.update(self.snm.to_arrays())
        if self.ngram is not None:
            arrays["ngram_coef"] = self.ngram.coef.astype(np.float16)
            arrays["ngram_intercept"] = np.array([self.ngram.intercept])
        np.savez_compressed(os.path.join(directory, "arrays.npz"), **arrays)
        if self.booster is not None:
            self.booster.save_model(os.path.join(directory, "lightgbm.txt"))

    @classmethod
    def load(cls, directory: str) -> "SSADetector":
        import lightgbm as lgb
        with open(os.path.join(directory, "config.json")) as fh:
            cfg = json.load(fh)
        m = cls(use_struct=cfg["use_struct"], use_ngram=cfg["use_ngram"], use_csa=cfg["use_csa"],
                use_snm=cfg["use_snm"], feature_groups=cfg["feature_groups"], verbose=False)
        m.meta, m.info = cfg["meta"], cfg.get("info", {})
        arrays = np.load(os.path.join(directory, "arrays.npz"))
        if "snm_host" in arrays:
            m.snm = SegmentNaturalnessModel.from_arrays(arrays)
        if m.use_ngram:
            m.ngram = NgramView()
            m.ngram.coef = arrays["ngram_coef"].astype(np.float32)
            m.ngram.intercept = float(arrays["ngram_intercept"][0])
        if m.use_struct:
            m.booster = lgb.Booster(model_file=os.path.join(directory, "lightgbm.txt"))
        return m
