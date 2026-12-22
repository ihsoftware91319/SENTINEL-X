"""Who is calling, and are they allowed to?

Each check uses its own short transaction and hands back a plain value, so a handler never
holds the SQLite write lock while authentication needs it.
"""

import base64
import binascii
import re
import time
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated

from fastapi import Depends, Header, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ..errors import ApiError, too_many
from ..models import Device, RequestNonce, User, UserSession
from ..security import canonical_request, hash_token, load_device_key, utcnow, verify_signature
from ..security import verify_password as _verify_password
from ..services.audit import Actor
from ..state import AppState

COOKIE = "sentinel_session"
_NONCE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


def get_state(request: Request) -> AppState:
    return request.app.state.sentinel


State = Annotated[AppState, Depends(get_state)]


def client_ip(request: Request) -> str:
    # Deliberately ignores X-Forwarded-For: there is no trusted proxy in this design.
    return request.client.host if request.client else "unknown"


def origin_allowed(state: AppState, origin: str | None, host: str | None) -> bool:
    if origin is None:
        return True
    scheme = "https" if state.settings.tls_enabled else "http"
    return origin == f"{scheme}://{host}" or origin in state.settings.dev_origin_list


def check_csrf(
    request: Request,
    state: State,
    x_sentinel_request: Annotated[str | None, Header()] = None,
) -> None:
    """A cross-site page cannot set a custom header without a CORS grant, which is never given."""
    if request.method in ("GET", "HEAD"):
        return
    origin = request.headers.get("origin")
    if x_sentinel_request != "1" or not origin_allowed(state, origin, request.headers.get("host")):
        raise ApiError(403, "csrf", "Request did not come from the SENTINEL X dashboard.")


@dataclass(frozen=True)
class Principal:
    user_id: str
    username: str
    role: str
    session_id: str
    ip: str

    @property
    def actor(self) -> Actor:
        return Actor("user", self.user_id, self.username, self.ip)


def resolve_session(state: AppState, token: str | None, ip: str) -> Principal | None:
    if not token:
        return None
    now = utcnow()
    idle = timedelta(minutes=state.settings.session_idle_minutes)
    with state.db.read() as db:
        row = db.execute(
            select(UserSession, User)
            .join(User, User.id == UserSession.user_id)
            .where(UserSession.token_hash == hash_token(token))
        ).first()
        if row is None:
            return None
        session, user = row
        if now >= session.expires_at or now - session.last_seen_at > idle:
            return None
        principal = Principal(user.id, user.username, user.role, session.id, ip)
        stale = now - session.last_seen_at > timedelta(seconds=60)
    if stale:
        with state.db.write() as db:
            fresh = db.get(UserSession, principal.session_id)
            if fresh is None:
                return None
            fresh.last_seen_at = now
    return principal


def current_user(
    request: Request, state: State, _: Annotated[None, Depends(check_csrf)]
) -> Principal:
    principal = resolve_session(state, request.cookies.get(COOKIE), client_ip(request))
    if principal is None:
        raise ApiError(401, "not_signed_in", "Sign in to continue.")
    return principal


CurrentUser = Annotated[Principal, Depends(current_user)]


def current_owner(user: CurrentUser) -> Principal:
    if user.role != "owner":
        raise ApiError(403, "owner_only", "Only the owner can do this.")
    return user


Owner = Annotated[Principal, Depends(current_owner)]


def confirm_password(state: AppState, user: Principal, password: str) -> None:
    """Step-up check for critical actions."""
    key = f"confirm:{user.user_id}"
    if wait := state.login_limit.hit(key):
        raise too_many(wait)
    with state.db.read() as db:
        row = db.get(User, user.user_id)
        password_hash = row.password_hash if row else None
    if not _verify_password(password_hash, password):
        raise ApiError(403, "wrong_password", "That password is not correct.")
    state.login_limit.reset(key)


# --- Devices -----------------------------------------------------------------------------


@dataclass(frozen=True)
class SignedRequest:
    device_id: str
    timestamp: str
    nonce: str
    signature: bytes
    message: bytes


async def signed_request(
    request: Request,
    state: State,
    x_sentinel_device: Annotated[str, Header(max_length=36)],
    x_sentinel_timestamp: Annotated[str, Header(pattern=r"^\d{1,12}$")],
    x_sentinel_nonce: Annotated[str, Header(max_length=64)],
    x_sentinel_signature: Annotated[str, Header(max_length=256)],
) -> SignedRequest:
    if abs(time.time() - int(x_sentinel_timestamp)) > state.settings.clock_skew_seconds:
        raise ApiError(
            401, "clock_skew", "The device clock differs too much from the server clock."
        )
    if not _NONCE.match(x_sentinel_nonce):
        raise ApiError(401, "bad_signature", "Malformed nonce.")
    try:
        signature = base64.b64decode(x_sentinel_signature, validate=True)
    except (binascii.Error, ValueError):
        raise ApiError(401, "bad_signature", "Malformed signature.") from None
    message = canonical_request(
        x_sentinel_device,
        request.method,
        request.url.path,
        x_sentinel_timestamp,
        x_sentinel_nonce,
        await request.body(),
    )
    return SignedRequest(
        x_sentinel_device, x_sentinel_timestamp, x_sentinel_nonce, signature, message
    )


Signed = Annotated[SignedRequest, Depends(signed_request)]


def current_device(request: Request, state: State, signed: Signed) -> Actor:
    """Authenticate an enrolled device and burn its nonce."""
    with state.db.read() as db:
        device = db.get(Device, signed.device_id)
    # The same answer for unknown and forged, so device ids cannot be probed.
    if device is None or not verify_signature(
        load_device_key(device.public_key), signed.signature, signed.message
    ):
        raise ApiError(401, "bad_signature", "The request signature is not valid.")
    if device.status == "revoked":
        raise ApiError(403, "device_revoked", "This device has been revoked.")
    try:
        with state.db.write() as db:
            db.add(RequestNonce(device_id=device.id, nonce=signed.nonce, seen_at=utcnow()))
    except IntegrityError:
        raise ApiError(401, "replayed", "This request was already received.") from None
    return Actor("device", device.id, device.name, client_ip(request))


CurrentDevice = Annotated[Actor, Depends(current_device)]
