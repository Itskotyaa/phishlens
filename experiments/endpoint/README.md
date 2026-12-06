# Endpoint evaluation

Scripts and result files of the evaluation of the deployed detector at the browser endpoint: the factorial analysis of the decision layers, threshold selection on validation domains, calibration, fixed and adaptive attacker transformations, the feedback-poisoning simulation, independent phishing sources, nine weeks of drift and young legitimate sites on shared hosting platforms.

All scripts are run from the repository root, for example `python experiments/endpoint/score_all.py`.

| Script | Result | Content |
|---|---|---|
| `score_all.py` | `scores.npz` | scores of models P and E with and without the reputation layers on all evaluation sets; the other scripts read this file |
| `analyze.py` | | shared definitions: alarm rules of each configuration, the validation split by registered domain, the exact McNemar test and Wilson intervals |
| `adaptive.py` | `adaptive.json` | fixed transformations and a greedy white-box adaptive attacker |
| `feedback_sim.py` | `feedback_sim.json` | poisoning of the user feedback loop |
| `eval_newset.py` | `newset.json` | links collected from new pages after the pipeline was frozen |
| `eval_tests2.py` | `tests2.json` | OpenPhish history (drift) and Show HN projects on shared platforms |
| `eval_indep.py` | `indep.json` | PhishStats, Phishunt and CERT Polska |
| `policy_variant.py` | `policy_variant.json` | caution mode extended to high scores |

`score_all.py` needs the training corpus (`data/corpus_e15.csv.gz`) and the downloaded feeds in `data/feeds/` and `data/fresh/`, which are not in the repository (see the main README). The independent sources are downloaded with `scripts/windows/fetch_newdata.py` and `scripts/windows/fetch_newdata2.py` into `scripts/windows/newdata/`; the new-page links are collected with `scripts/windows/collect_links.py`. The JSON files here are the results reported in the manuscript. The summary files `factorial.json` (factorial decomposition of false alarms), `thresholds.json` (threshold choice on validation domains), `calib_E.json` (calibration), `single_edit.json` (single-edit transformations) and `showhn_suffix.json` (Show HN alarms by platform) were computed from `scores.npz` with the definitions in `analyze.py`.
