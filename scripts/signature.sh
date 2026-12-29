# Whether a commit was signed by GitHub, which signs every merge that it makes. Sourced by update.sh.
# It keeps out a version that somebody pushed past GitHub's merge, or that was swapped on the way.
# It cannot notice somebody who took over the GitHub account itself.

GITHUB_KEY=https://github.com/web-flow.gpg
GITHUB_SIGNER=968479A1AFF927E37D1A566BB5690EEEBB952194

# Usage: signed_by_github COMMIT. 0: yes, 1: no, 2: it could not be checked.
signed_by_github() (
  set +e
  command -v gpg >/dev/null || { echo "gpg is missing. It comes with Git for Windows." >&2; return 2; }
  GNUPGHOME="$(mktemp -d)"
  export GNUPGHOME
  trap 'rm -rf "$GNUPGHOME"' EXIT
  chmod 700 "$GNUPGHOME"
  curl -fsS --proto '=https' --max-time 30 -o "$GNUPGHOME/github.asc" "$GITHUB_KEY" \
    && gpg --batch --quiet --import "$GNUPGHOME/github.asc" 2>/dev/null \
    && gpg --batch --with-colons --list-keys "$GITHUB_SIGNER" >/dev/null 2>&1 \
    || { echo "The key of GitHub could not be fetched, or it is not the one that is expected." >&2; return 2; }
  # Taken apart here instead of with "git verify-commit", which on Windows hands gpg a folder name that it does not understand.
  # What was signed is the commit without its signature, which stands in the lines of the header that begin with a space.
  git cat-file commit "$1" >"$GNUPGHOME/commit" || return 2
  sed -n '1,/^$/{s/^gpgsig //p;s/^ //p}' "$GNUPGHOME/commit" >"$GNUPGHOME/signature"
  sed '1,/^$/{/^gpgsig /d;/^ /d}' "$GNUPGHOME/commit" >"$GNUPGHOME/signed"
  # The status lines are for programs. The fingerprint in them decides, not a name that anyone can choose.
  gpg --batch --status-fd 1 --verify "$GNUPGHOME/signature" "$GNUPGHOME/signed" 2>/dev/null | grep -q "^\[GNUPG:\] VALIDSIG $GITHUB_SIGNER " && return 0
  return 1
)
