"""Keeps the newest list of each kind and records what changed between two lists."""

from collections.abc import Iterator
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from ..models import DeviceChange, DeviceInventory, EvidenceClass, InventoryKind
from ..schemas import InventoryIn
from . import detection, history

Item = dict[str, Any]

# Only fields that say what would run, or as whom. A service starting or stopping is normal.
# Processes and connections come and go all the time, so they have no change history.
WATCHED: dict[str, tuple[str, ...]] = {
    InventoryKind.SERVICES: ("start_type", "path", "account"),
    InventoryKind.STARTUP: ("command", "user", "enabled"),
    InventoryKind.SOFTWARE: ("name", "version", "publisher"),
    InventoryKind.PRIVACY: ("access",),
}


def differences(
    kind: str, old: list[Item], new: list[Item]
) -> Iterator[tuple[str, Item | None, Item | None]]:
    before, after = {i["key"]: i for i in old}, {i["key"]: i for i in new}
    for key in sorted(before.keys() | after.keys()):
        a, b = before.get(key), after.get(key)
        if a is None or b is None:
            yield ("removed" if b is None else "added"), a, b
        elif any(
            # Null means the device could not read it, which is not a change.
            a[f] is not None and b[f] is not None and a[f] != b[f]
            for f in WATCHED[kind]
        ):
            yield "changed", a, b


def store(db: Session, device_id: str, data: InventoryIn, now: datetime) -> detection.Result:
    """Returns what the detection rules found."""
    row = db.get(DeviceInventory, (device_id, data.kind))
    if row is None:
        row = DeviceInventory(
            device_id=device_id, kind=data.kind, evidence=EvidenceClass.REAL_OBSERVATION,
            collected_at=None, scope=None, truncated=False, items=[],
        )  # fmt: skip
        db.add(row)
    row.status, row.detail, row.checked_at = data.status, data.detail, now
    if not data.collected:
        return detection.Result()  # Keep the last good list, so the next one is compared with it.

    items = [i.model_dump(mode="json") for i in data.items]
    # Lists are comparable only when both are complete and were read with the same rights.
    # Otherwise starting the agent as administrator would make old tasks look new.
    comparable = row.scope == data.scope and not row.truncated and not data.truncated
    if data.kind in WATCHED and row.collected_at and comparable:
        db.add_all(
            DeviceChange(
                device_id=device_id, kind=data.kind, since=row.collected_at, at=now,
                evidence=EvidenceClass.REAL_OBSERVATION, change=change,
                name=(b or a or {})["name"], before=a, after=b,
            )
            for change, a, b in differences(data.kind, row.items, items)
        )  # fmt: skip
    row.collected_at, row.scope = now, data.scope
    row.truncated, row.items = data.truncated, items
    if data.kind == InventoryKind.CONNECTIONS:
        history.record(db, device_id, items, now)
    return detection.run(db, device_id, data.kind, items, now)
