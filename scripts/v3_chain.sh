#!/bin/bash
# corpus v2, BPI ownership by registered domain (v3 of the features): resumable chain of every experiment that
# depends on group G3; every step leaves a .done marker in reports/v3_steps
cd "$(dirname "$0")/.."
L=reports/v3_steps
step() { name=$1; shift; [ -f $L/$name.done ] && return 0
  echo "[$(date +%H:%M)] start $name" >> $L/chain.log
  if "$@" >> $L/$name.log 2>&1; then touch $L/$name.done; echo "[$(date +%H:%M)] done $name" >> $L/chain.log
  else echo "[$(date +%H:%M)] FAILED $name" >> $L/chain.log; exit 1; fi; }
clear_caches() { rm -f reports/predictions/P.npy reports/predictions/A1.npy reports/predictions/E5_P.npy \
  models/hybrid_cache/P_*.npz reports/operating_cache.npz; rm -rf models/e15_control models/e15_enriched; }
step clear clear_caches
step exp python3 -u scripts/run_experiments.py
step extra python3 -u scripts/run_extra_experiments.py
step e5 python3 -u scripts/run_e5.py
step hybrid python3 -u scripts/run_hybrid.py
step fresh python3 -u scripts/run_fresh.py data/fresh/openphish_2026-09-27.txt --date 2026-09-27 --source OpenPhish
step realpages python3 -u scripts/run_realpages.py
step reputation python3 -u scripts/eval_reputation.py data/ranking/tranco_current.csv.gz
step train_e15 python3 -u scripts/train_e15.py
step eval_e15 python3 -u scripts/eval_e15.py
step deployed python3 -u scripts/eval_deployed.py
step operating python3 -u scripts/eval_operating.py
echo "[$(date +%H:%M)] CHAIN_DONE" >> $L/chain.log
