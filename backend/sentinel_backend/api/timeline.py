"""What happened in a period: to look at, as a report, and as a file of evidence."""

import hashlib
from datetime import datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Query
from pydantic import AwareDatetime
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..errors import ApiError
from ..models import AuditLog, Device
from ..schemas import (
    FileCheckIn,
    FileCheckOut,
    PeriodIn,
    ReportIn,
    ReportOut,
    SavedFileOut,
    TimelineOut,
)
from ..security import utcnow
from ..services import audit, timeline
from .deps import CurrentUser, Owner, Principal, State

router = APIRouter(tags=["timeline"])

LONGEST = timedelta(days=92)
SAVED = {"report.saved": "report", "evidence.saved": "evidence"}


def _known(db: Session, device_id: str | None) -> None:
    if device_id and db.get(Device, device_id) is None:
        raise ApiError(404, "not_found", "That device does not exist.")


def _bounded(start: datetime, end: datetime) -> None:
    if not timedelta(0) < end - start <= LONGEST:
        raise ApiError(422, "bad_period", "Choose a period of at most 92 days.")


@router.get("/timeline")
def read_timeline(
    _: CurrentUser,
    state: State,
    start: AwareDatetime,
    end: AwareDatetime,
    device_id: Annotated[str | None, Query(max_length=36)] = None,
) -> TimelineOut:
    """Findings, changes, decisions and access, newest first, and the times without reports."""
    _bounded(start, end)
    with state.db.read() as db:
        _known(db, device_id)
        return timeline.read(db, state.settings, start, end, utcnow(), device_id)


@router.get("/report")
def preview(
    _: CurrentUser,
    state: State,
    days: Annotated[int, Query(ge=1, le=90)] = 7,
    device_id: Annotated[str | None, Query(max_length=36)] = None,
) -> ReportOut:
    now = utcnow()
    with state.db.read() as db:
        _known(db, device_id)
        html = timeline.write(db, state.settings, now - timedelta(days=days), now, device_id)
    return ReportOut(html=html)


def save_with_fingerprint(
    state: State, user: Principal, action: str, name: str, content: str,
    start: datetime, end: datetime,
) -> SavedFileOut:  # fmt: skip
    """Remember the fingerprint in the audit log, so that the file can be checked later."""
    sha256 = hashlib.sha256(content.encode()).hexdigest()
    with state.db.write() as db:
        audit.record(
            db, state.key, user.actor, action,
            detail={"sha256": sha256, "start": start.isoformat(), "end": end.isoformat()},
        )  # fmt: skip
    state.hub.publish("audit")
    return SavedFileOut(name=name, content=content, sha256=sha256)


@router.post("/report")
def save_report(data: ReportIn, user: Owner, state: State) -> SavedFileOut:
    now = utcnow()
    start = now - timedelta(days=data.days)
    with state.db.read() as db:
        _known(db, data.device_id)
        html = timeline.write(db, state.settings, start, now, data.device_id)
    name = f"sentinel-x-report-{now.astimezone():%Y-%m-%d-%H%M}.html"
    return save_with_fingerprint(state, user, "report.saved", name, html, start, now)


@router.post("/evidence")
def save_evidence(data: PeriodIn, user: Owner, state: State) -> SavedFileOut:
    _bounded(data.start, data.end)
    now = utcnow()
    with state.db.read() as db:
        _known(db, data.device_id)
        body = timeline.bundle(db, state.settings, data.start, data.end, now, data.device_id)
    name = f"sentinel-x-evidence-{now.astimezone():%Y-%m-%d-%H%M}.json"
    return save_with_fingerprint(state, user, "evidence.saved", name, body, data.start, data.end)


@router.post("/files/check")
def check_file(data: FileCheckIn, _: Owner, state: State) -> FileCheckOut:
    """Whether a file with this fingerprint was saved here. The file itself is never sent."""
    with state.db.read() as db:
        intact = audit.verify(db, state.key).ok
        rows = db.scalars(
            select(AuditLog).where(AuditLog.action.in_(SAVED)).order_by(AuditLog.seq.desc())
        )
        row = next((r for r in rows if r.detail.get("sha256") == data.sha256), None)
        if row is None:
            return FileCheckOut(known=False, log_intact=intact)
        return FileCheckOut(
            known=True, kind=SAVED[row.action], made_at=row.at, start=row.detail["start"],
            end=row.detail["end"], log_intact=intact,
        )  # fmt: skip
