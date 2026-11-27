#!/usr/bin/env bash
# macOS / Linux launcher:  ./run.sh
set -euo pipefail
cd "$(dirname "$0")"
[ -d venv ] || python3 -m venv venv
# shellcheck disable=SC1091
source venv/bin/activate
pip install --quiet -r requirements.txt
python manage.py bootstrap
echo "Starting at http://127.0.0.1:5000 (Ctrl+C to stop)"
python app.py
