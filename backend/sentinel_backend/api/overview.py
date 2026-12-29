"""Across all modules: search, what is new, and whether SENTINEL X itself works."""

from fastapi import APIRouter
from sqlalchemy import select

from ..models import Device, User
from ..schemas import DeviceDiagnostics, DiagnosticsOut, NoticesOut, SearchIn, SearchOut, SeenIn
from ..security import utcnow
from ..services import diagnostics, notices, search
from .deps import CurrentUser, Owner, State

router = APIRouter(tags=["overview"])


# Not GET: addresses of requests are written to the server's log, and what you look for is private.
@router.post("/search")
def find(data: SearchIn, _: CurrentUser, state: State) -> SearchOut:
    with state.db.read() as db:
        return search.search(db, data.text)


@router.get("/notices")
def list_notices(user: CurrentUser, state: State) -> NoticesOut:
    with state.db.read() as db:
        return notices.read(db, state.settings, user.user_id, utcnow())


@router.post("/notices/seen", status_code=204)
def seen(data: SeenIn, user: CurrentUser, state: State) -> None:
    """Everything up to this moment is no longer new. The findings themselves stay as they are."""
    with state.db.write() as db:
        row = db.get_one(User, user.user_id)
        upto = min(data.as_of, utcnow())
        if row.notices_seen_at is None or upto > row.notices_seen_at:
            row.notices_seen_at = upto


@router.get("/diagnostics")
def run_diagnostics(_: Owner, state: State) -> DiagnosticsOut:
    now = utcnow()
    with state.db.read() as db:
        found = db.scalars(
            select(Device).where(Device.status == "active").order_by(Device.enrolled_at)
        ).all()
        return DiagnosticsOut(
            at=now,
            server=diagnostics.server(state, db),
            devices=[
                DeviceDiagnostics(
                    device_id=d.id, checks=diagnostics.device(db, d, state.settings, now)
                )
                for d in found
            ],
        )
