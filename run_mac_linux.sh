#!/usr/bin/env bash
# PhishLens - first run creates a virtual environment and installs dependencies
cd "$(dirname "$0")" || exit 1

if [ ! -x .venv/bin/python ]; then
  echo "=== PhishLens: first run, preparing the environment (needs internet, 2-5 min) ==="
  python3 -m venv .venv || { echo "Python 3.10+ is required (https://www.python.org/downloads/)"; exit 1; }
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/python -m pip install -r requirements.txt || { echo "Could not install dependencies"; exit 1; }
fi

echo "Starting PhishLens on http://127.0.0.1:5000  (Ctrl+C to stop)"
( sleep 8; (open http://127.0.0.1:5000 2>/dev/null || xdg-open http://127.0.0.1:5000 2>/dev/null) ) &
exec .venv/bin/python app.py
