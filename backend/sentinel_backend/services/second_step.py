"""The second step at sign-in: a code from an app on the phone (TOTP, RFC 6238), or a spare one.

The app and this backend share a secret, and both turn it and the current time into the same six
digits. Nothing is sent to anyone for that. The secret is stored encrypted with `server.key`.
"""

import base64
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta
from urllib.parse import quote

from ..models import User
from ..security import ServerKey, new_enrollment_code, normalize_code

STEP = 30
# One step either way, because the clock of a phone is rarely exact.
DRIFT = (0, -1, 1)
SPARE = 8
PENDING = timedelta(minutes=10)
_PURPOSE = "second-step"


def new_secret() -> str:
    """160 bits, spelled the way authenticator apps want it."""
    return base64.b32encode(secrets.token_bytes(20)).decode()


def link(secret: str, username: str) -> str:
    """What the square code on the screen says to the app."""
    return f"otpauth://totp/SENTINEL%20X:{quote(username)}?secret={secret}&issuer=SENTINEL%20X"


def code_at(secret: str, counter: int) -> str:
    # SHA-1 is what the apps support. As a MAC with a random key it is still sound.
    mac = hmac.new(base64.b32decode(secret), counter.to_bytes(8, "big"), hashlib.sha1).digest()
    start = mac[-1] & 15
    return f"{(int.from_bytes(mac[start : start + 4], 'big') & 0x7FFFFFFF) % 10**6:06}"


def matching(secret: str, typed: str, now: datetime) -> int | None:
    """The time step that this code belongs to, or None."""
    typed = typed.replace(" ", "")
    current = int(now.timestamp()) // STEP
    found = None
    for d in DRIFT:
        if hmac.compare_digest(code_at(secret, current + d).encode(), typed.encode()):
            found = current + d
    return found


def turn_on(key: ServerKey, user: User, secret: str, step: int) -> list[str]:
    """Returns the spare codes. They are shown once and stored only as a MAC."""
    spare = [new_enrollment_code() for _ in range(SPARE)]
    user.second_step = key.seal(_PURPOSE, secret)
    user.second_step_used = step
    user.spare_codes = [_spare(key, user, c) for c in spare]
    return spare


def turn_off(user: User) -> None:
    user.second_step, user.second_step_used, user.spare_codes = None, None, None


def _spare(key: ServerKey, user: User, code: str) -> str:
    return key.mac("spare-code", f"{user.id}|{normalize_code(code)}".encode())


def accept(key: ServerKey, user: User, typed: str, now: datetime) -> str | None:
    """Use a code up. Says which kind it was, or None when it is wrong or was used before."""
    if user.second_step is None:
        return None
    step = matching(key.unseal(_PURPOSE, user.second_step), typed, now)
    if step is not None:
        # Somebody who looks over the shoulder must not be able to use the same code again.
        if user.second_step_used is not None and step <= user.second_step_used:
            return None
        user.second_step_used = step
        return "app"
    wanted, left = _spare(key, user, typed), list(user.spare_codes or [])
    if any(hmac.compare_digest(wanted, c) for c in left):
        user.spare_codes = [c for c in left if c != wanted]
        return "spare"
    return None
