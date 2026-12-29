#!/usr/bin/env bash
# Get the newest version and install it. "Update SENTINEL X" in the Start menu runs this.
# Everything is inside a function, because git replaces this file while it runs.
update() {
  set -euo pipefail
  cd "$(dirname "${BASH_SOURCE[0]}")/.."
  echo "Looking for a new version."
  if [ "$(git branch --show-current)" != main ] || [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    echo "STOPPED: this folder is not on the main version, or files in it were changed. Nothing was changed." >&2
    git status --short --branch --untracked-files=no >&2
    return 1
  fi
  git fetch --quiet origin main || { echo "STOPPED: the new version could not be fetched. Check your internet connection." >&2; return 1; }
  if [ "$(git rev-parse HEAD)" = "$(git rev-parse FETCH_HEAD)" ] && [ "${1:-}" != --again ]; then
    if [ "$(cat .venv/installed 2>/dev/null)" = "$(git rev-parse HEAD)" ]; then
      echo "You already have the newest version."
      return 0
    fi
    # The code is merged before it is installed, and a closed window or a lost connection can come between.
    echo "You have the newest version, but its installation was not finished. Finishing it now."
  fi
  if [ "$(git rev-parse HEAD)" != "$(git rev-parse FETCH_HEAD)" ] && [ "${1:-}" != --unsigned ]; then
    source scripts/signature.sh
    signed_by_github FETCH_HEAD && signed=0 || signed=$?
    if [ "$signed" = 1 ]; then
      echo "STOPPED: the new version was not signed by GitHub, so it may not come from the project. Nothing was changed." >&2
      return 1
    elif [ "$signed" != 0 ]; then
      echo "STOPPED: it could not be checked who made the new version. Nothing was changed. Try again later." >&2
      echo "To install it without this check, open Git Bash in this folder and run: bash scripts/update.sh --unsigned" >&2
      return 1
    fi
    echo "The new version is signed by GitHub."
  fi
  git merge --quiet --ff-only FETCH_HEAD || { echo "STOPPED: the new version does not fit this folder. Nothing was changed." >&2; return 1; }
  bash scripts/setup.sh
}
finish() {
  ( update "$@" ) && code=0 || code=$?
  # Opened from the Start menu, the window would close before anyone could read it.
  if [ -t 0 ]; then echo; read -rp "Press Enter to close this window." _ || true; fi
  exit "$code"
}
finish "$@"
