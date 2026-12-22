#!/usr/bin/env bash
# Start the backend, which also serves the dashboard.
source "$(dirname "$0")/common.sh"
[ -f dashboard/out/index.html ] || { echo "Run scripts/setup.sh first." >&2; exit 1; }
exec "$BIN/sentinel-backend" serve
