"""Incidents: related events the owner handles together. Nothing here changes a device."""

from typing import Annotated

from fastapi import APIRouter, Query
from sentinel_core.events import LEVELS, incident_title
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..errors import ApiError
from ..models import (
    Device,
    EventState,
    Incident,
    IncidentEvent,
    IncidentNote,
    SecurityEvent,
    ThreatLevel,
)
from ..schemas import IncidentCloseIn, IncidentOut, IncidentPage, NoteIn, NoteOut
from ..security import utcnow
from ..services import audit, detection, incidents
from .deps import CurrentUser, Owner, Principal, State

router = APIRouter(tags=["incidents"])

MAX_NOTES = 200


def _events(db: Session, incident_id: int) -> list[SecurityEvent]:
    return list(
        db.scalars(
            select(SecurityEvent)
            .join(IncidentEvent, IncidentEvent.event_id == SecurityEvent.id)
            .where(IncidentEvent.incident_id == incident_id)
            .order_by(SecurityEvent.first_at, SecurityEvent.id)
        )
    )


def _describe(db: Session, incident: Incident) -> IncidentOut:
    events = _events(db, incident.id)
    notes = db.scalars(
        select(IncidentNote)
        .where(IncidentNote.incident_id == incident.id)
        .order_by(IncidentNote.id)
    )
    return IncidentOut(
        id=incident.id, device_id=incident.device_id, origin=incident.origin,
        opened_at=incident.opened_at, open=any(e.state == EventState.OPEN for e in events),
        title=incident_title(events),
        level=min((ThreatLevel(e.level) for e in events), key=LEVELS.index),
        shared=incidents.shared(events), events=detection.describe(db, events),
        notes=[NoteOut.model_validate(n) for n in notes],
    )  # fmt: skip


def _find(db: Session, incident_id: int) -> Incident:
    incident = db.get(Incident, incident_id)
    # Without events it has expired, and is only waiting to be cleaned up.
    if incident is None or not _events(db, incident_id):
        raise ApiError(404, "not_found", "That incident no longer exists.")
    return incident


def _record(db: Session, state: State, user: Principal, action: str, incident: Incident) -> None:
    audit.record(
        db, state.key, user.actor, action, target_id=incident.device_id,
        detail={"incident": incident.id, "title": incident_title(_events(db, incident.id))},
    )  # fmt: skip


@router.get("/incidents")
def list_incidents(
    _: CurrentUser,
    state: State,
    closed: bool = False,
    before: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> IncidentPage:
    """Newest first. Incidents of revoked devices are left out."""
    member = (
        select(IncidentEvent.event_id)
        .join(SecurityEvent, SecurityEvent.id == IncidentEvent.event_id)
        .where(IncidentEvent.incident_id == Incident.id)
        .correlate(Incident)
    )
    is_open = member.where(SecurityEvent.state == EventState.OPEN).exists()
    query = select(Incident).join(Device).where(Device.status == "active", member.exists())
    query = query.where(~is_open if closed else is_open)
    if before:
        query = query.where(Incident.id < before)
    with state.db.read() as db:
        rows = db.scalars(query.order_by(Incident.id.desc()).limit(limit + 1)).all()
        items = [_describe(db, i) for i in rows[:limit]]
    return IncidentPage(items=items, next_before=items[-1].id if len(rows) > limit else None)


@router.get("/incidents/{incident_id}")
def read_incident(incident_id: int, _: CurrentUser, state: State) -> IncidentOut:
    with state.db.read() as db:
        return _describe(db, _find(db, incident_id))


@router.post("/events/{event_id}/incident", status_code=201)
def start(event_id: int, user: Owner, state: State) -> IncidentOut:
    """Follow one event as an incident, for example to keep notes on it."""
    with state.db.write() as db:
        event = db.get(SecurityEvent, event_id)
        if event is None:
            raise ApiError(404, "not_found", "That event no longer exists.")
        if db.get(IncidentEvent, event_id):
            raise ApiError(409, "already_tracked", "That event already belongs to an incident.")
        incident = incidents.start(db, event.device_id, "owner", utcnow())
        db.add(IncidentEvent(event_id=event.id, incident_id=incident.id))
        db.flush()
        _record(db, state, user, "incident.started", incident)
        result = _describe(db, incident)
    state.hub.publish("events")
    return result


@router.post("/incidents/{incident_id}/close")
def close(incident_id: int, data: IncidentCloseIn, user: Owner, state: State) -> IncidentOut:
    """Give every open event in it the same verdict."""
    with state.db.write() as db:
        incident = _find(db, incident_id)
        for e in _events(db, incident_id):
            if e.state == EventState.OPEN:
                e.state, e.reviewed_at = data.state, utcnow()
        db.flush()
        _record(db, state, user, "incident.closed", incident)
        result = _describe(db, incident)
    state.hub.publish("events")
    return result


@router.post("/incidents/{incident_id}/reopen")
def reopen(incident_id: int, user: Owner, state: State) -> IncidentOut:
    with state.db.write() as db:
        incident = _find(db, incident_id)
        for e in _events(db, incident_id):
            e.state, e.reviewed_at = EventState.OPEN, None
        db.flush()
        _record(db, state, user, "incident.reopened", incident)
        result = _describe(db, incident)
    state.hub.publish("events")
    return result


@router.post("/incidents/{incident_id}/notes", status_code=201)
def add_note(incident_id: int, data: NoteIn, user: Owner, state: State) -> IncidentOut:
    with state.db.write() as db:
        incident = _find(db, incident_id)
        result = _describe(db, incident)
        if len(result.notes) >= MAX_NOTES:
            raise ApiError(409, "too_many_notes", f"An incident holds {MAX_NOTES} notes at most.")
        db.add(
            IncidentNote(incident_id=incident.id, at=utcnow(), author=user.username, text=data.text)
        )
        db.flush()
        # The text stays out of the audit log, which can never be erased.
        _record(db, state, user, "incident.noted", incident)
        result = _describe(db, incident)
    state.hub.publish("events")
    return result
