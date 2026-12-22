# Shared by the other scripts. Works in Git Bash on Windows and in Linux shells.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
if [ -d .venv/Scripts ] || [[ "${OSTYPE:-}" == msys* ]]; then BIN=.venv/Scripts; else BIN=.venv/bin; fi
BIN="$PWD/$BIN"
export NEXT_TELEMETRY_DISABLED=1
