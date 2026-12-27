#!/usr/bin/env bash
# Install everything and build the dashboard. Safe to run again after an update.
source "$(dirname "$0")/common.sh"

PYTHON=""
for candidate in python3 python py; do
  if "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then PYTHON=$candidate; break; fi
done
[ -n "$PYTHON" ] || { echo "Python 3.11 or newer is required: https://www.python.org/downloads/" >&2; exit 1; }
node -e 'const [a,b]=process.versions.node.split(".").map(Number); process.exit(a>20||(a===20&&b>=9)?0:1)' 2>/dev/null \
  || { echo "Node.js 20.9 or newer is required: https://nodejs.org/" >&2; exit 1; }

[ -d .venv ] || "$PYTHON" -m venv .venv
# Before anything is changed. A first installation has no psutil yet, and nothing that could run.
if "$BIN/python" -c 'import psutil' 2>/dev/null; then "$BIN/python" scripts/running.py >&2 || exit 1; fi
# update.sh reads this file. Without it, or with another version in it, the installation is not finished.
rm -f .venv/installed
version="$(git rev-parse HEAD 2>/dev/null || true)"
echo "Step 1 of 2: installing the backend and the agent."
"$BIN/python" -m pip install --quiet --disable-pip-version-check -e packages/security-core -e 'backend[dev]' -e 'agents/windows[dev]' \
  && "$BIN/python" -c 'import sentinel_core, sentinel_agent.cli, sentinel_backend.cli' \
  || { echo "NOT FINISHED: the backend and the agent could not be installed. The reason is above. Check your internet connection and run this again." >&2; exit 1; }
echo "Step 2 of 2: building the dashboard. This can take a few minutes."
(cd dashboard && npm ci --no-audit --no-fund && npm run build) \
  || { echo "NOT FINISHED: the dashboard could not be built. The reason is above. Run this again." >&2; exit 1; }
echo
if [[ "$BIN" == */Scripts ]]; then "$BIN/sentinel-agent" autostart resume || echo; fi
"$BIN/python" -P -m sentinel_backend.desktop resume || echo "ATTENTION: SENTINEL X is not running. The reason is above." >&2
echo "$version" >.venv/installed
echo "Ready. Start SENTINEL X with its icon, or with: bash scripts/start.sh"
if [[ "$BIN" == */Scripts ]]; then echo "No icon yet? This makes one: bash scripts/icon.sh"; fi
