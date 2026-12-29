"""Lists that are read only while the owner wants them, and the devices on the home network.

Who is at home and which sites somebody visits is private. Both lists are off at first, and turning
one off deletes what it brought.
"""

from datetime import datetime, timedelta
from typing import Any

from sentinel_core.kinds import InventoryKind
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..models import DeviceInventory, HomeDevice, SecurityPolicy

# The switches are stored next to the policies, but change no computer.
OPTIONAL = (InventoryKind.NAMES, InventoryKind.NEIGHBORS)
KEPT = timedelta(days=90)
# Many devices sleep, so one look does not find everybody who lives here.
LEARNING = timedelta(days=1)


def _switch(kind: str) -> str:
    return f"list_{kind}"


def wanted(db: Session) -> list[InventoryKind]:
    on = set(db.scalars(select(SecurityPolicy.id).where(SecurityPolicy.enabled)))
    return [k for k in OPTIONAL if _switch(k) in on]


def switch(db: Session, kind: InventoryKind, enabled: bool) -> None:
    db.merge(SecurityPolicy(id=_switch(kind), enabled=enabled))
    if not enabled:
        db.execute(delete(DeviceInventory).where(DeviceInventory.kind == kind))
        if kind == InventoryKind.NEIGHBORS:
            db.execute(delete(HomeDevice))


def record(db: Session, items: list[dict[str, Any]], now: datetime) -> None:
    """Remember who was seen. The first day on a network is the starting point."""
    if not items:
        return
    network = items[0]["network"]
    known = {h.mac: h for h in db.scalars(select(HomeDevice).where(HomeDevice.network == network))}
    first = not known or now - min(h.first_at for h in known.values()) < LEARNING
    for i in items:
        if row := known.get(i["mac"]):
            row.address, row.last_at, row.router = i["address"], now, i["router"]
            row.name = i["name"] or row.name
        else:
            db.add(
                HomeDevice(
                    network=network, mac=i["mac"], address=i["address"], name=i["name"],
                    router=i["router"], made_up=i["made_up"], label=None,
                    state="first" if first else "new", first_at=now, last_at=now,
                )
            )  # fmt: skip


def purge(db: Session, now: datetime) -> int:
    """Visitors are forgotten. What the owner named stays."""
    return db.execute(
        delete(HomeDevice).where(HomeDevice.last_at < now - KEPT, HomeDevice.state != "known")
    ).rowcount
