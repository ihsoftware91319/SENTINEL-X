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
"$BIN/python" -m pip install --quiet --disable-pip-version-check -e packages/security-core -e 'backend[dev]' -e 'agents/windows[dev]'
(cd dashboard && npm ci --no-audit --no-fund && npm run build)
echo
echo "Ready. Start SENTINEL X with: bash scripts/start.sh"
