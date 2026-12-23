"""Security events found by the detection rules, and the owner's verdict on them."""

from typing import Annotated

from fastapi import APIRouter, Query
from sentinel_core.rules import RULES
from sqlalchemy import func, select

from ..errors import ApiError
from ..models import (
    Device,
    DeviceInventory,
    EventState,
    Incident,
    IncidentEvent,
    InventoryKind,
    Platform,
    SecurityEvent,
    ThreatLevel,
)
from ..schemas import CoverageOut, DetectionOut, EventOut, EventPage, EventReviewIn, RuleOut
from ..security import utcnow
from ..services import audit, detection
from .deps import CurrentUser, Owner, State

router = APIRouter(tags=["detection"])

READ_BY_RULES = [k for k in InventoryKind if any(k in r.kinds for r in RULES)]


def _from_active_devices():  # noqa: ANN202
    return select(SecurityEvent).join(Device).where(Device.status == "active")


@router.get("/events")
def list_events(
    _: CurrentUser,
    state: State,
    reviewed: bool = False,
    level: ThreatLevel | None = None,
    before: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> EventPage:
    """Newest first. Events of revoked devices are left out."""
    is_open = SecurityEvent.state == EventState.OPEN
    query = _from_active_devices().where(~is_open if reviewed else is_open)
    if level:
        query = query.where(SecurityEvent.level == level)
    if before:
        query = query.where(SecurityEvent.id < before)
    with state.db.read() as db:
        rows = db.scalars(query.order_by(SecurityEvent.id.desc()).limit(limit + 1)).all()
        items = detection.describe(db, list(rows[:limit]))
    return EventPage(items=items, next_before=items[-1].id if len(rows) > limit else None)


@router.post("/events/{event_id}/review")
def review(event_id: int, data: EventReviewIn, user: Owner, state: State) -> EventOut:
    """Set the owner's verdict. It changes nothing on the device and can be undone."""
    with state.db.write() as db:
        event = db.get(SecurityEvent, event_id)
        if event is None:
            raise ApiError(404, "not_found", "That event no longer exists.")
        before, event.state = event.state, data.state
        event.reviewed_at = None if data.state == EventState.OPEN else utcnow()
        audit.record(
            db, state.key, user.actor, "event.reviewed", target_id=event.device_id,
            detail={"event": event.id, "title": event.title, "from": before, "to": data.state},
        )  # fmt: skip
        [result] = detection.describe(db, [event])
    state.hub.publish("events")
    return result


@router.get("/detection")
def overview(_: CurrentUser, state: State) -> DetectionOut:
    """How many events are open, which rules exist, and what each computer let them read."""
    with state.db.read() as db:
        rows = db.execute(
            select(SecurityEvent.level, func.count())
            .join(Device)
            .where(Device.status == "active", SecurityEvent.state == EventState.OPEN)
            .group_by(SecurityEvent.level)
        )
        counts = {level: count for level, count in rows}
        open_incidents = db.scalar(
            select(func.count(func.distinct(Incident.id)))
            .join(IncidentEvent)
            .join(SecurityEvent, SecurityEvent.id == IncidentEvent.event_id)
            .join(Device, Device.id == Incident.device_id)
            .where(Device.status == "active", SecurityEvent.state == EventState.OPEN)
        )
        computers = db.scalars(
            select(Device.id)
            .where(Device.status == "active", Device.platform != Platform.ANDROID)
            .order_by(Device.enrolled_at)
        ).all()
        # Not the lists themselves, which can be large.
        lists = {
            (row.device_id, row.kind): row
            for row in db.execute(
                select(
                    DeviceInventory.device_id, DeviceInventory.kind, DeviceInventory.status,
                    DeviceInventory.detail, DeviceInventory.collected_at,
                )
            )
        }  # fmt: skip
    coverage = []
    for device_id in computers:
        for kind in READ_BY_RULES:
            row = lists.get((device_id, kind))
            coverage.append(
                CoverageOut(
                    device_id=device_id, kind=kind,
                    status=row.status if row else None,
                    detail=row.detail if row else None,
                    collected_at=row.collected_at if row else None,
                )
            )  # fmt: skip
    return DetectionOut(
        open={level: counts.get(level, 0) for level in ThreatLevel},
        open_incidents=open_incidents or 0,
        rules=[
            RuleOut(id=r.id, name=r.name, kinds=[k for k in InventoryKind if k in r.kinds])
            for r in RULES
        ],
        coverage=coverage,
    )
