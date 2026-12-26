import contextlib
import logging
from pathlib import Path
from typing import Annotated, Any

import anyio
from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from .. import __version__
from ..config import fingerprint_of
from ..models import AuditLog
from ..schemas import AuditOut, AuditPage, AuditVerification, SystemOut
from ..services import audit
from ..state import AppState
from .deps import COOKIE, CurrentUser, Owner, State, origin_allowed, resolve_session

router = APIRouter()
log = logging.getLogger("sentinel.live")


@router.get("/catalog", tags=["system"])
def catalog(_: CurrentUser, state: State) -> dict[str, Any]:
    """Every planned feature with its honest build state."""
    return state.catalog


@router.get("/audit", tags=["audit"])
def audit_log(
    _: CurrentUser,
    state: State,
    before: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    target_id: Annotated[str | None, Query(max_length=64)] = None,
) -> AuditPage:
    query = select(AuditLog).order_by(AuditLog.seq.desc()).limit(limit + 1)
    if before:
        query = query.where(AuditLog.seq < before)
    if target_id:
        query = query.where(AuditLog.target_id == target_id)
    with state.db.read() as db:
        rows = list(db.scalars(query))
    more = len(rows) > limit
    rows = rows[:limit]
    return AuditPage(
        items=[AuditOut.model_validate(r) for r in rows],
        next_before=rows[-1].seq if more else None,
    )


@router.get("/audit/verify", tags=["audit"])
def verify_audit(_: Owner, state: State) -> AuditVerification:
    with state.db.read() as db:
        return AuditVerification.model_validate(audit.verify(db, state.key))


@router.get("/system", tags=["system"])
def system(_: Owner, state: State) -> SystemOut:
    s = state.settings
    address = state.door.address if state.door else None
    url = state.db.engine.url
    path = Path(url.database) if url.get_backend_name() == "sqlite" and url.database else None
    # Recent writes live in the -wal file until SQLite folds them into the main one.
    files = [path, path.with_name(path.name + "-wal")] if path else []
    return SystemOut(
        version=__version__,
        listen=f"{'https' if s.tls_enabled else 'http'}://{s.host}:{s.port}",
        tls=s.tls_enabled,
        tls_fingerprint=s.tls_fingerprint,
        phone_address=f"{address}:{s.phone_port}" if address else None,
        phone_fingerprint=fingerprint_of(s.phone_cert) if address else None,
        phone_problem=state.door.problem if state.door else None,
        database=url.get_backend_name(),
        database_bytes=sum(p.stat().st_size for p in files if p.exists()) if files else None,
        data_dir=str(s.data_dir),
        heartbeat_interval_seconds=s.heartbeat_interval_seconds,
        heartbeat_retention_days=s.heartbeat_retention_days,
        change_retention_days=s.change_retention_days,
        event_retention_days=s.event_retention_days,
        session_idle_minutes=s.session_idle_minutes,
        session_absolute_hours=s.session_absolute_hours,
    )


@router.websocket("/live")
async def live(ws: WebSocket) -> None:
    """Tells dashboards which data to refetch. The client never sends anything meaningful."""
    state: AppState = ws.app.state.sentinel
    token = ws.cookies.get(COOKIE)
    ip = ws.client.host if ws.client else "unknown"

    async def signed_in() -> bool:
        return await run_in_threadpool(resolve_session, state, token, ip) is not None

    # Browsers do not apply CORS to WebSockets, so the origin is checked here.
    if not origin_allowed(state, ws.headers.get("origin"), ws.headers.get("host")):
        return await ws.close(4403)
    if not await signed_in():
        return await ws.close(4401)
    await ws.accept()
    queue = state.hub.subscribe()

    async def push(scope: anyio.CancelScope) -> None:
        try:
            while True:
                try:
                    with anyio.fail_after(30):
                        event = await queue.get()
                except TimeoutError:
                    # Also notices sign-out and revoked sessions on an otherwise idle socket.
                    if not await signed_in():
                        await ws.close(4401)
                        return
                    event = {"topic": "ping"}
                await ws.send_json(event)
        except (WebSocketDisconnect, RuntimeError):
            log.debug("dashboard disconnected while an event was being sent")
        finally:
            scope.cancel()

    try:
        async with anyio.create_task_group() as tasks:
            tasks.start_soon(push, tasks.cancel_scope)
            # Incoming messages are ignored; reading is how a disconnect becomes visible.
            with contextlib.suppress(WebSocketDisconnect):
                while True:
                    await ws.receive_text()
            tasks.cancel_scope.cancel()
    finally:
        state.hub.unsubscribe(queue)
