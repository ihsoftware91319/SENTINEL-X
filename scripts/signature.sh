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
  # The status lines are for programs. The fingerprint in them decides, not a name that anyone can choose.
  git -c gpg.format=openpgp -c gpg.program=gpg verify-commit --raw "$1" 2>&1 | grep -q "^\[GNUPG:\] VALIDSIG $GITHUB_SIGNER " && return 0
  return 1
)
