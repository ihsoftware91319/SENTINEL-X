"""SENTINEL X central backend."""

from importlib.util import find_spec

__version__ = "0.10.0"

# Checked here because everything else in this package needs it. After `git pull` alone the code is
# new while the installed parts are still old.
if find_spec("sentinel_core") is None:
    raise SystemExit(
        "The SENTINEL X update is not finished: a part of it is not installed yet.\n"
        "In the project folder run: bash scripts/setup.sh\n"
        'Wait until it says "Ready", then try again.'
    )
