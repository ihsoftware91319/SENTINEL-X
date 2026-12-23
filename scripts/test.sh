#!/usr/bin/env bash
# Every check that CI runs. Use --fast to skip the browser test.
source "$(dirname "$0")/common.sh"
"$BIN/ruff" check backend scripts agents/windows packages
"$BIN/ruff" format --check backend scripts agents/windows packages
(cd backend && "$BIN/python" -m pytest -q)
(cd agents/windows && "$BIN/python" -m pytest -q)
"$BIN/python" scripts/build_catalog.py
git diff --exit-code -- docs/FEATURE_MATRIX.md backend/sentinel_backend/data/catalog.json \
  || { echo "Generated files were out of date. Commit the new versions." >&2; exit 1; }
cd dashboard
npm run typecheck
npm test
npm run build
[ "${1:-}" = "--fast" ] || npm run e2e -- --trace off
