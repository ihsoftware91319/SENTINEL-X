"""The encrypted vault. Everything needs the owner, and everything but its state an open vault."""

import errno
import logging
import shutil
from collections.abc import Iterator
from datetime import timedelta
from typing import Annotated
from urllib.parse import quote, unquote

from fastapi import APIRouter, Header, Request
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from ..errors import ApiError, too_many
from ..models import User
from ..schemas import (
    ConfirmIn,
    VaultCodeOut,
    VaultCreateIn,
    VaultItemOut,
    VaultOut,
    VaultPasswordIn,
    VaultUnlockIn,
)
from ..security import utcnow, verify_password
from ..services import audit, vault
from ..state import AppState
from .deps import Owner, Principal, State, confirm_password

router = APIRouter(prefix="/vault", tags=["vault"])
log = logging.getLogger("sentinel.vault")

_STATUS = {
    vault.Missing: (404, "not_found"), vault.Locked: (423, "vault_locked"),
    vault.WrongSecret: (403, "wrong_password"), vault.Damaged: (409, "vault_damaged"),
    vault.TooLarge: (413, "too_large"),
}  # fmt: skip


def answer(exc: vault.VaultError | OSError) -> ApiError:
    if isinstance(exc, vault.VaultError):
        status, code = _STATUS.get(type(exc), (409, "vault"))
        return ApiError(status, code, str(exc))
    if exc.errno == errno.ENOSPC:
        return ApiError(507, "disk_full", "There is not enough free space on this computer.")
    log.error("the vault folder could not be used: %s", type(exc).__name__)
    return ApiError(
        409, "vault_busy", "Windows or another program is using this file. Try again in a moment."
    )


def _note(state: AppState, user: Principal, action: str, ok: bool = True) -> None:
    """Never the name of a file: the audit log is not encrypted."""
    with state.db.write() as db:
        audit.record(
            db, state.key, user.actor, f"vault.{action}", outcome="success" if ok else "denied"
        )
    state.hub.publish("vault")


def _limit(state: AppState, user: Principal) -> str:
    key = f"vault:{user.user_id}"
    if wait := state.login_limit.hit(key):
        raise too_many(wait)
    return key


def _another_password(state: AppState, user: Principal, password: str) -> None:
    with state.db.read() as db:
        known = db.get_one(User, user.user_id).password_hash
    if verify_password(known, password):
        raise ApiError(
            409, "same_password", "Choose another password than the one you sign in with."
        )


@router.get("")
def read(user: Owner, state: State) -> VaultOut:
    v = state.vault
    if not v.folder.exists:
        return VaultOut(state="none", folder=str(v.folder.path), max_bytes=vault.MAX_FILE)
    out = VaultOut(state="locked", folder=str(v.folder.path), max_bytes=vault.MAX_FILE)
    try:
        master = v.key(user.session_id, use=False)
        out.items = [VaultItemOut.model_validate(i) for i in v.folder.items(master)]
        out.locks_at = utcnow() + timedelta(seconds=v.seconds_left())
        out.state = "open"
    except vault.Locked:
        pass
    return out


@router.post("", status_code=201)
def create(data: VaultCreateIn, user: Owner, state: State) -> VaultCodeOut:
    _another_password(state, user, data.password)
    try:
        with state.vault.changing:
            master, code = state.vault.folder.create(data.password)
    except (vault.VaultError, OSError) as exc:
        raise answer(exc) from None
    state.vault.open(master, user.session_id)
    _note(state, user, "created")
    return VaultCodeOut(recovery_code=code)


def _open(state: AppState, user: Principal, secret: str, recovery: bool) -> bytes:
    key = _limit(state, user)
    try:
        master = state.vault.folder.unlock(secret, recovery)
    except vault.WrongSecret as exc:
        _note(state, user, "opened", ok=False)
        raise answer(exc) from None
    except (vault.VaultError, OSError) as exc:
        raise answer(exc) from None
    state.login_limit.reset(key)
    return master


@router.post("/unlock", status_code=204)
def unlock(data: VaultUnlockIn, user: Owner, state: State) -> None:
    state.vault.open(_open(state, user, data.password, False), user.session_id)
    _note(state, user, "opened")


@router.post("/lock", status_code=204)
def lock(user: Owner, state: State) -> None:
    if state.vault.lock():
        _note(state, user, "locked")


@router.post("/password")
def change_password(data: VaultPasswordIn, user: Owner, state: State) -> VaultCodeOut:
    """With the old password or the recovery code. Both are replaced."""
    _another_password(state, user, data.new_password)
    master = _open(state, user, data.secret, data.recovery)
    try:
        with state.vault.changing:
            code = state.vault.folder.change_password(master, data.new_password)
    except (vault.VaultError, OSError) as exc:
        raise answer(exc) from None
    state.vault.open(master, user.session_id)
    _note(state, user, "recovered" if data.recovery else "password_changed")
    return VaultCodeOut(recovery_code=code)


@router.post("/set-aside", status_code=204)
def set_aside(data: ConfirmIn, user: Owner, state: State) -> None:
    """For someone who lost both the password and the code. Deletes nothing."""
    confirm_password(state, user, data.password)
    try:
        with state.vault.changing:
            state.vault.set_aside()
    except (vault.VaultError, OSError) as exc:
        raise answer(exc) from None
    _note(state, user, "set_aside")


@router.post("/files", status_code=201)
async def add_file(
    request: Request,
    user: Owner,
    state: State,
    # In a header, because addresses of requests end up in the server's log.
    x_sentinel_name: Annotated[str, Header(min_length=1, max_length=8000)],
    content_length: Annotated[int, Header(ge=0)],
    content_type: Annotated[str, Header(max_length=200)] = "application/octet-stream",
) -> VaultItemOut:
    """The body is the file itself. It is encrypted while it arrives, and never stored otherwise."""
    v, writer = state.vault, None
    try:
        master = v.key(user.session_id)
        if content_length > vault.MAX_FILE:
            raise vault.TooLarge("This file is larger than 2 GB.")
        if shutil.disk_usage(v.folder.path).free < content_length + 200 * 1024**2:
            raise OSError(errno.ENOSPC, "")
        writer = vault.Writer(v.folder, master, unquote(x_sentinel_name), content_type)
        async for data in request.stream():
            v.touch()
            await run_in_threadpool(writer.add, data)
        item = await run_in_threadpool(writer.finish)
    except ClientDisconnect:
        raise ApiError(400, "interrupted", "The transfer was interrupted.") from None
    except (vault.VaultError, OSError) as exc:
        raise answer(exc) from None
    finally:
        if writer:
            await run_in_threadpool(writer.discard)
    await run_in_threadpool(_note, state, user, "file_added")
    return VaultItemOut.model_validate(item)


@router.get("/files/{file_id}")
def take_out(file_id: str, user: Owner, state: State) -> StreamingResponse:
    """Decrypted while it is sent. A damaged piece ends the download instead of being handed out."""
    v = state.vault
    try:
        item = v.folder.describe(v.key(user.session_id), file_id)
        pieces = v.folder.read(item)
        first = next(pieces)
    except (vault.VaultError, OSError) as exc:
        raise answer(exc) from None
    _note(state, user, "file_taken")

    def rest() -> Iterator[bytes]:
        yield first
        for piece in pieces:
            v.touch()
            yield piece

    name = quote(item.name or "", safe="")
    return StreamingResponse(
        rest(),
        # Never the type the file claims, so that a page from the vault cannot run in the dashboard.
        media_type="application/octet-stream",
        headers={
            "Content-Length": str(item.size),
            "Content-Disposition": f"attachment; filename*=UTF-8''{name}",
        },
    )


@router.delete("/files/{file_id}", status_code=204)
def delete_file(file_id: str, user: Owner, state: State) -> None:
    v = state.vault
    try:
        v.key(user.session_id)
        v.folder.delete(file_id)
    except (vault.VaultError, OSError) as exc:
        raise answer(exc) from None
    _note(state, user, "file_deleted")
