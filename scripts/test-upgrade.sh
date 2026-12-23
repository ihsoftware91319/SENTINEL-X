#!/usr/bin/env bash
# Update a copy of the last version without the shared rules package, the way INSTALLATION.md says.
# Needs the full git history. Works in a temporary folder and touches nothing else.
set -euo pipefail
OLD=9f9a160 # 0.5.0
SOURCE="$(cd "$(dirname "$0")/.." && pwd)"
NEW="$(git -C "$SOURCE" rev-parse HEAD)"
WORK="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT

git clone --quiet "$SOURCE" "$WORK/project"
cd "$WORK/project"
git checkout --quiet "$OLD"
bash scripts/setup.sh
source scripts/common.sh
export SENTINEL_AGENT_DIR="$WORK/agent" SENTINEL_DATA_DIR="$WORK/data" SENTINEL_PORT=8799

# Forgotten windows: the old programs are still running while the new version is installed.
"$BIN/sentinel-backend" serve >"$WORK/backend.log" 2>&1 &
backend=$!
"$BIN/sentinel-agent" enroll < <(sleep 900) >"$WORK/agent.log" 2>&1 & # waits for a code
agent=$!
sleep 8
kill -0 "$backend" && kill -0 "$agent" || { cat "$WORK"/*.log; exit 1; }
git checkout --quiet "$NEW"

for program in "sentinel-agent status" "sentinel-backend serve"; do
  if out="$("$BIN/"$program 2>&1)"; then echo "$program worked without setup.sh" >&2; exit 1; fi
  echo "$out"
  grep -q "bash scripts/setup.sh" <<<"$out"
  if grep -q Traceback <<<"$out"; then exit 1; fi
done

bash scripts/setup.sh
"$BIN/sentinel-agent" --version
"$BIN/sentinel-agent" status
"$BIN/sentinel-backend" --help >/dev/null
echo "The update from $OLD works."
