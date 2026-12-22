"""Runs the rules on a list that just arrived and keeps their findings as security events."""

import hashlib
import json
import logging
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import DeviceInventory, EventState, InventoryKind, SecurityEvent
from .rules import Finding, Lists, evaluate

log = logging.getLogger("sentinel.detection")

# A device that floods the list with findings must not fill the disk or hide the first ones.
MAX_OPEN_PER_DEVICE = 500
MAX_SEEN = 20


def fingerprint(rule: str, finding: Finding) -> str:
    return hashlib.sha256(json.dumps([rule, *finding.identity]).encode()).hexdigest()


def run(db: Session, device_id: str, kind: str, items: list[dict[str, Any]], now: datetime) -> bool:
    """Record findings in the caller's transaction. True when something new needs a look."""
    processes: list[dict[str, Any]] = []
    if kind == InventoryKind.CONNECTIONS:
        row = db.get(DeviceInventory, (device_id, InventoryKind.PROCESSES))
        processes = row.items if row else []

    found: dict[str, tuple[str, Finding, list[str]]] = {}
    for rule, finding in evaluate(kind, Lists(items, processes)):
        _, _, seen = found.setdefault(fingerprint(rule, finding), (rule, finding, []))
        if finding.seen and finding.seen not in seen:
            seen.append(finding.seen)
    if not found:
        return False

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
    for key, (rule, f, seen) in found.items():
        # The device's clock can be wrong, but nothing it reports happened after now.
        last_at = min(f.last_at or now, now)
        event = known.get(key)
        if event is None:
            if room <= 0:
                log.warning("device %s has too many open events; %s not recorded", device_id, rule)
                continue
            room -= 1
            news = True
            event = SecurityEvent(
                device_id=device_id, fingerprint=key, rule=rule, state=EventState.OPEN,
                first_at=min(f.first_at or now, last_at), noticed_at=now, last_at=last_at, seen=[],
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
        # A new list object, because SQLAlchemy does not notice changes inside a JSON value.
        event.seen = [*event.seen, *(s for s in seen if s not in event.seen)][:MAX_SEEN]
    return news
