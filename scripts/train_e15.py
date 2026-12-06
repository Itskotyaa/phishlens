"""E15 training: the same SSA-CSA configuration, trained by the same code on the original
corpus (control, models/e15_control) and on the enriched corpus (models/e15_enriched).
Each model is skipped when it already exists, so the script can be resumed."""
import os
import sys
import time

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from phishlens.model import SSADetector  # noqa: E402

for name, path in (("e15_control", "corpus.csv.gz"), ("e15_enriched", "corpus_e15.csv.gz")):
    out = os.path.join(ROOT, "models", name)
    if os.path.exists(os.path.join(out, "config.json")):
        print(name, "exists, skipped", flush=True)
        continue
    df = pd.read_csv(os.path.join(ROOT, "data", path))
    tr = df[df.split == "train"]
    t0 = time.time()
    print(name, "training on", len(tr), "URLs", flush=True)
    det = SSADetector(verbose=True)
    det.fit(tr.url.tolist(), tr.label.tolist())
    det.info = {"n_train_urls": int(len(tr)), "n_train_with_csa": int(2 * len(tr)),
                "trained": time.strftime("%Y-%m-%d"), "training_set": name}
    det.save(out)
    print(name, "saved in", round(time.time() - t0), "s", flush=True)
