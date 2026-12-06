# PhishLens

PhishLens decides whether a link is a phishing link from the text of the URL alone. It does not open the page, query DNS or WHOIS, or call external blacklists, so it runs fully offline and the URL never leaves the machine. A decision takes about a millisecond and comes with an explanation.

The repository contains the detector (the SSA-CSA method), a local web application with a REST API, a Chrome extension that marks dangerous links on any page before the user clicks, the trained models, and the scripts used for the experiments of the master's thesis "Development of a Method for Phishing Detection Using URL Structure Analysis" (L.N. Gumilyov Eurasian National University, Astana) and of the related journal manuscripts.

A Russian version of this description, with more detail on the user interface, is in [README.ru.md](README.ru.md).

## Quick start

Python 3.10 or newer is required.

```bash
python -m venv .venv
.venv\Scripts\activate            # Windows; on macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

The application opens at http://127.0.0.1:5000. On Windows, `run_windows.bat` does the same in one step, and `run_mac_linux.sh` on macOS and Linux. Internet access is needed only for the first installation of the dependencies.

The interface is available in English, Russian and Kazakh and has a light and a dark theme. Its pages cover single-URL analysis with a feature-level explanation and a PDF report, checking all links in an e-mail or SMS text or a saved `.eml` file, decoding QR codes from an image, batch checks of URL lists, a robustness lab that compares the model with a baseline trained without augmentation, the method description, the experiment results, the local check history and model management.

## Command line

```bash
python detect.py https://github.com/login "http://paypal.com.verify-account.xyz/signin"
python detect.py -e "http://secure-kaspi-bank.online/login"     # with a detailed explanation
python detect.py -f urls.txt --csv results.csv                  # a file with one URL per line
python scripts/scan_file.py phish.txt --label phishing --csv results.csv   # streaming scanner for large files
```

## REST API

```bash
curl -s http://127.0.0.1:5000/api/v1/scan -H "Content-Type: application/json" \
  -d '{"urls":["http://paypal.com.verify-id.xyz/login"]}'
```

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/health` | server status and model identification |
| `POST /api/v1/scan` | up to 1000 URLs per request |
| `POST /api/v1/explain` | one URL with the full explanation |
| `POST /api/v1/extract` | links found in a message text, each with a verdict |
| `POST /api/v1/eml` | a saved `.eml` message: sender, authentication results, links, attachments, QR codes |
| `POST /api/v1/qr` | an image: every QR code in it, each link with a verdict |
| `POST /api/v1/feedback` | a "not phishing" or "phishing" mark for a link |
| `GET /api/v1/trusted`, `DELETE /api/v1/trusted/<domain>` | the personal list of trusted domains |

## Browser extension

The `extension/` folder is a Manifest V3 extension for Chrome and other Chromium browsers. Load it through `chrome://extensions`, "Developer mode", "Load unpacked". The extension talks only to the local server at `http://127.0.0.1:5000`. It checks links that lead to other sites, marks risky ones on the page, lets the user check a single link or the QR codes visible on the screen, and records "not phishing" corrections in the personal trusted list.

## Method

SSA-CSA stands for Segment-wise Structural Analysis with Counterfactual Structural Augmentation.

1. The URL is canonicalised and split into segments with the Public Suffix List, including its private section (`github.io`, `firebaseapp.com` and similar platforms).
2. A structural view computes 80 features in four groups and scores them with LightGBM: global lexical features, segment structure, Brand-Position Incongruence (where a brand name appears relative to the real owner of the domain) and Segment Naturalness (a Markov model of legitimate segments, cross-fitted).
3. A lexical view applies a logistic regression to hashed character 3- to 5-grams.
4. A meta-learner combines the out-of-fold predictions of both views.
5. Counterfactual Structural Augmentation replaces each training URL with two copies in which attributes that do not cause phishing (scheme, `www`, a typical path on a bare host) are resampled independently of the label. The Counterfactual Flip Rate measures how often decisions change under such edits.
6. At deployment, an optional domain reputation layer, a rule for shared hosting platforms (caution mode) and the decision threshold control false alarms. These layers do not take part in the machine-learning metrics.

## Repository layout

```
app.py                      web application (Flask) and REST API
detect.py                   command-line detector
phishlens/                  segmentation, features, model, explanations, reports, e-mail and QR parsing
extension/                  Chrome extension (Manifest V3)
templates/, static/         web interface
models/ssa_csa/             model trained on the original corpus
models/e15_enriched/        deployed model, trained on the corpus enriched with legitimate URLs
models/baseline_phiusiil/   baseline without augmentation (robustness lab and demo)
models/reputation*.json     domain lists of the reputation layer
models/settings.json        decision threshold and caution mode
reports/                    results of the thesis experiments, tables and figures
scripts/                    data preparation, training, experiments, figures
scripts/windows/            link collection and runtime measurements on the laptop
experiments/endpoint/       scripts and results of the endpoint evaluation (see its README)
data/public_suffix_list.dat Public Suffix List snapshot used by the segmenter
```

## Data

The training corpus and the downloaded phishing feeds are not included, because several sources do not allow redistribution. The corpus can be rebuilt from the public sources with `scripts/download_data.py`, `scripts/prepare_data.py` and `scripts/prepare_e15.py`. The sources are PhiUSIIL (UCI, 2024), the DMOZ-based legitimate URL corpus, ISCX-URL-2016, home pages of top-ranked domains, PhishTank and Phishing.Database. The real-page links used to measure false alarms are in `reports/realpages_scores.csv.gz` together with the model scores.

## Reproducing the experiments

```bash
python scripts/run_experiments.py     # thesis experiments E1-E4, results in reports/results.json
python scripts/make_figures.py        # figures in reports/figures/
python scripts/export_tables.py       # tables in reports/tables/
```

The endpoint evaluation (factorial analysis of the decision layers, threshold selection, adaptive attacks, feedback poisoning, independent phishing sources, drift and shared platforms) is described in [experiments/endpoint/README.md](experiments/endpoint/README.md).

## Citation

If you use this code, please cite the master's thesis:

Zhaparov, A. Development of a Method for Phishing Detection Using URL Structure Analysis. Master's thesis, L.N. Gumilyov Eurasian National University, Astana, Kazakhstan, 2026. Supervisor: Z.M. Tashenova.

## License

MIT, see [LICENSE](LICENSE). The Public Suffix List in `data/` is distributed under the Mozilla Public License 2.0.

## Author

Adil Zhaparov, Institute of Digital Sciences and Artificial Intelligence, L.N. Gumilyov Eurasian National University. ORCID [0009-0005-3813-7488](https://orcid.org/0009-0005-3813-7488).
