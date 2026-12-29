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

# Forgotten windows: the old programs are still running when the update starts.
"$BIN/sentinel-backend" serve >"$WORK/backend.log" 2>&1 &
backend=$!
"$BIN/sentinel-agent" enroll < <(sleep 900) >"$WORK/agent.log" 2>&1 & # waits for a code
agent=$!
# Python loads files while a program starts. A slow start would otherwise load the new version's files.
for _ in $(seq 60); do curl -s -o /dev/null "http://127.0.0.1:$SENTINEL_PORT/" && break; sleep 1; done
sleep 8
kill -0 "$backend" && kill -0 "$agent" || { cat "$WORK"/*.log; exit 1; }
git checkout --quiet "$NEW"

for program in "sentinel-agent status" "sentinel-backend serve"; do
  if out="$("$BIN/"$program 2>&1)"; then echo "$program worked without setup.sh" >&2; exit 1; fi
  echo "$out"
  grep -q "bash scripts/setup.sh" <<<"$out"
  if grep -q Traceback <<<"$out"; then exit 1; fi
done

# Setup must refuse and name both, and must not have touched anything.
before="$("$BIN/python" -m pip list --disable-pip-version-check)"
if out="$(bash scripts/setup.sh 2>&1)"; then echo "setup.sh ignored the running programs" >&2; exit 1; fi
echo "$out"
grep -q "The server and dashboard" <<<"$out" || { cat "$WORK/backend.log"; exit 1; }
grep -q "The agent" <<<"$out"
[ "$before" = "$("$BIN/python" -m pip list --disable-pip-version-check)" ]

if [ "$BIN" = "$PWD/.venv/Scripts" ]; then # the commands that setup.sh shows
  taskkill //F //T //IM sentinel-backend.exe
  taskkill //F //T //IM sentinel-agent.exe
else
  kill "$backend" "$agent"
fi
sleep 3

# The agent that starts by itself may keep running.
quiet="$BIN/pythonw"
[ -e "$quiet.exe" ] || quiet="$BIN/python"
"$quiet" -c 'import psutil, httpx, cryptography.x509, time; time.sleep(900)' &
sleep 3

bash scripts/setup.sh
"$BIN/sentinel-agent" --version
"$BIN/sentinel-agent" status
"$BIN/sentinel-backend" --help >/dev/null
echo "The update from $OLD works."

# The update from the Start menu, while a server without a window runs. Two folders play GitHub.
git clone --quiet --bare "$SOURCE" "$WORK/github"
git -C "$WORK/github" update-ref refs/heads/main "$NEW"
git clone --quiet --branch main "$WORK/github" "$WORK/author"
echo "A newer version." >>"$WORK/author/README.md"
git -C "$WORK/author" -c user.name=test -c user.email=test@example.invalid commit --quiet -am "Newer"
git -C "$WORK/author" push --quiet origin main
git remote set-url origin "$WORK/github"
git checkout --quiet -B main "$NEW"

"$BIN/python" - <<'PY'
from sentinel_backend.config import Settings
from sentinel_backend.db import Database
from sentinel_backend.models import User
from sentinel_backend.security import hash_password, utcnow

settings = Settings()
db = Database(settings.db_url)
db.migrate()
with db.write() as s:
    s.add(User(username="o", password_hash=hash_password("x" * 12), role="owner", created_at=utcnow()))
PY
icon() { "$BIN/python" -P -m sentinel_backend.desktop "$@"; }
runs() { icon status | grep -q "yes, without a window"; }
icon start
trap 'icon stop || true; kill $(jobs -p) 2>/dev/null || true' EXIT
runs

echo "mine" >>README.md
if out="$(bash scripts/update.sh </dev/null 2>&1)"; then echo "update.sh ignored a changed file" >&2; exit 1; fi
grep -q "STOPPED" <<<"$out"
runs
git checkout --quiet README.md

# A version that GitHub did not sign is refused, and the server keeps running.
if out="$(bash scripts/update.sh </dev/null 2>&1)"; then echo "an unsigned version was installed" >&2; exit 1; fi
echo "$out"
grep -q "was not signed by GitHub" <<<"$out"
[ "$(git rev-parse HEAD)" = "$NEW" ]
runs
# A real merge of this project carries the signature. This one brought 0.21.0.
source scripts/signature.sh
signed_by_github 747c189
if signed_by_github 747c189^2; then echo "a commit without a signature passed" >&2; exit 1; fi

# The code arrives, but its installation fails half way.
mkdir "$WORK/broken"
printf '#!/bin/sh\necho "no connection" >&2\nexit 1\n' >"$WORK/broken/npm"
chmod +x "$WORK/broken/npm"
if out="$(PATH="$WORK/broken:$PATH" bash scripts/update.sh --unsigned </dev/null 2>&1)"; then echo "$out"; echo "a failed update looked fine" >&2; exit 1; fi
grep -q "Stopped SENTINEL X for the update" <<<"$out"
grep -q "NOT FINISHED" <<<"$out"

# A second window while the first still installs. This pip waits for a yes and changes nothing.
"$BIN/python" -m pip uninstall pytest < <(sleep 900) >/dev/null 2>&1 &
pip=$!
sleep 5
if out="$(bash scripts/update.sh --unsigned </dev/null 2>&1)"; then echo "$out"; echo "two updates ran at once" >&2; exit 1; fi
grep -q "another update, setup or dashboard build is running" <<<"$out"
kill "$pip"
sleep 3

# The next update finishes it, although there is no newer version.
out="$(bash scripts/update.sh --unsigned </dev/null 2>&1)" || { echo "$out"; exit 1; }
grep -q "installation was not finished. Finishing it now" <<<"$out"
tail -8 <<<"$out"
grep -q "runs again, without a window" <<<"$out"
tail -1 README.md | grep -q "A newer version"
runs
bash scripts/update.sh --unsigned </dev/null | grep -q "already have the newest version"
icon stop
if runs; then echo "stop did not stop it" >&2; exit 1; fi
echo "The update from the Start menu works."
