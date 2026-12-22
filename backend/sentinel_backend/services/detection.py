"""Runs the rules on a list that just arrived and keeps their findings as security events."""

import hashlib
import json
import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import (
    DeviceInventory,
    EventState,
    IncidentEvent,
    InventoryKind,
    SecurityEvent,
)
from ..schemas import EventOut
from . import incidents, intel
from .rules import Finding, Lists, evaluate

log = logging.getLogger("sentinel.detection")

# A device that floods the list with findings must not fill the disk or hide the first ones.
MAX_OPEN_PER_DEVICE = 500
MAX_SEEN = 20


@dataclass
class _Found:
    rule: str
    finding: Finding
    seen: list[str] = field(default_factory=list)
    subjects: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Result:
    # Something new needs a look.
    news: bool = False
    # Public addresses in what was found, whether new or not.
    addresses: frozenset[str] = frozenset()


def fingerprint(rule: str, finding: Finding) -> str:
    return hashlib.sha256(json.dumps([rule, *finding.identity]).encode()).hexdigest()


def _merge(old: list[str], new: Iterable[str]) -> list[str]:
    """A new list object, because SQLAlchemy does not notice changes inside a JSON value."""
    return list(dict.fromkeys([*old, *new]))[:MAX_SEEN]


def run(
    db: Session,
    device_id: str,
    kind: str,
    items: list[dict[str, Any]],
    now: datetime,
    only: str | None = None,
) -> Result:
    """Record findings in the caller's transaction. `only` limits it to one rule."""
    processes: list[dict[str, Any]] = []
    if kind == InventoryKind.CONNECTIONS:
        row = db.get(DeviceInventory, (device_id, InventoryKind.PROCESSES))
        processes = row.items if row else []

    found: dict[str, _Found] = {}
    for rule, finding in evaluate(kind, Lists(items, processes, intel.listed(db, items, now))):
        if only and rule != only:
            continue
        f = found.setdefault(fingerprint(rule, finding), _Found(rule, finding))
        f.seen += [finding.seen] if finding.seen else []
        f.subjects += finding.subjects
    if not found:
        return Result()

    known = {
        e.fingerprint: e
        for e in db.scalars(select(SecurityEvent).where(SecurityEvent.device_id == device_id))
        if e.fingerprint in found
    }
    room = MAX_OPEN_PER_DEVICE - (
        db.scalar(
            select(func.count())
            .select_from(SecurityEvent)
            .where(SecurityEvent.device_id == device_id, SecurityEvent.state == EventState.OPEN)
        )
        or 0
    )
    news = False
    for key, entry in found.items():
        f = entry.finding
        # The device's clock can be wrong, but nothing it reports happened after now.
        last_at = min(f.last_at or now, now)
        event = known.get(key)
        if event is None:
            if room <= 0:
                log.warning(
                    "device %s has too many open events; %s not recorded", device_id, entry.rule
                )
                continue
            room -= 1
            news = True
            event = SecurityEvent(
                device_id=device_id, fingerprint=key, rule=entry.rule, state=EventState.OPEN,
                first_at=min(f.first_at or now, last_at), noticed_at=now, last_at=last_at, seen=[],
                subjects=[],
            )  # fmt: skip
            db.add(event)
        elif event.state == EventState.RESOLVED and event.reviewed_at:
            # Dealt with, yet it happened again after that. "Expected" stays quiet instead.
            if last_at > event.reviewed_at:
                event.state, event.reviewed_at = EventState.OPEN, None
                news = True
        event.level, event.evidence, event.title = f.level, f.evidence, f.title[:300]
        event.reason, event.action = f.reason, f.action
        event.facts = [{"label": a, "value": b} for a, b in f.facts]
        event.last_at = max(event.last_at, last_at)
        event.seen = _merge(event.seen, entry.seen)
        event.subjects = _merge(event.subjects, entry.subjects)
    db.flush()
    # Not only for new events: a known one may now share an address with another.
    news = incidents.group(db, device_id, now) or news
    subjects = {s for f in found.values() for s in f.subjects}
    return Result(news, frozenset(incidents.addresses(subjects)))


def describe(db: Session, events: list[SecurityEvent]) -> list[EventOut]:
    """Events with what threat databases say about their addresses, and their incident."""
    from . import actions  # Not at the top: it needs the state, which needs this module's users.

    answers = intel.answers(db, {a for e in events for a in incidents.addresses(e.subjects)})
    member = {
        m.event_id: m.incident_id
        for m in db.scalars(
            select(IncidentEvent).where(IncidentEvent.event_id.in_([e.id for e in events]))
        )
    }
    return [
        EventOut.model_validate(
            {
                **{c.key: getattr(e, c.key) for c in SecurityEvent.__table__.columns},
                "incident_id": member.get(e.id),
                "intel": [a for s in incidents.addresses(e.subjects) for a in answers.get(s, [])],
                "offers": actions.offers(e),
            }
        )
        for e in events
    ]
