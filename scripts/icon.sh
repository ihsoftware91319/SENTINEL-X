#!/usr/bin/env bash
# Windows: an icon that starts and opens SENTINEL X without a window, also when you sign in.
# Usage: scripts/icon.sh [on|off|status|start|stop]
source "$(dirname "$0")/common.sh"
[ -f dashboard/out/index.html ] || { echo "Run scripts/setup.sh first." >&2; exit 1; }
git=()
if command -v cygpath >/dev/null; then git=(--git "$(cygpath -w /)"); fi
exec "$BIN/python" -P -m sentinel_backend.desktop "${1:-on}" ${git[@]+"${git[@]}"}
