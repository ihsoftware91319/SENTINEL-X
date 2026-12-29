"""Whether a password is in known leaks, without this code ever seeing the password.

The browser turns the password into a fingerprint (SHA-1) and sends the first 5 of its 40
characters. Pwned Passwords answers with every leaked fingerprint that starts the same, usually
several hundred, and the browser looks for the full one itself. Neither this computer's backend nor
the service learns which password was meant, or whether it was found.
"""

import re

import httpx

from ..errors import ApiError
from ..state import AppState

URL = "https://api.pwnedpasswords.com/range/"
MAX_BYTES = 1_000_000
_LINE = re.compile(r"([0-9A-F]{35}):(\d{1,12})")


def look_up(state: AppState, prefix: str) -> dict[str, int]:
    down = ApiError(502, "no_answer", "Pwned Passwords did not answer. Are you online?")
    try:
        with (
            httpx.Client(
                transport=state.leaks_transport, timeout=15, follow_redirects=False,
                # Padding: every answer has a similar length, so its size gives nothing away.
                headers={"Add-Padding": "true", "User-Agent": "sentinel-x"},
            ) as http,
            http.stream("GET", URL + prefix) as response,
        ):  # fmt: skip
            if response.status_code == 429:
                raise ApiError(429, "too_many", "Pwned Passwords asks for a short break. Wait.")
            if response.status_code != 200:
                raise down
            body = b""
            for part in response.iter_bytes():
                body += part
                if len(body) > MAX_BYTES:
                    raise down
    except httpx.HTTPError as exc:
        raise down from exc
    lines = body.decode("ascii", "replace").split()
    found = [_LINE.fullmatch(line.strip().upper()) for line in lines]
    # An answer that is not understood must never read as "not leaked".
    if not found or not all(found):
        raise ApiError(502, "bad_answer", "Pwned Passwords answered something unexpected.")
    # The padding has a count of 0.
    return {m[1]: int(m[2]) for m in found if m and int(m[2])}
