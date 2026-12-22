"""Device queries shared by the API."""

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session, aliased

from ..config import Settings
from ..models import Device, DeviceCapability, DeviceHeartbeat
from ..schemas import CapabilityOut, DeviceOut, HeartbeatOut
from ..security import utcnow


def presence(device: Device, interval: int, now: datetime | None = None) -> str:
    """One missed heartbeat is normal, several are not."""
    if device.status == "revoked":
        return "revoked"
    if device.last_seen_at is None:
        return "never"
    age = (now or utcnow()) - device.last_seen_at
    if age <= timedelta(seconds=interval * 2 + 5):
        return "online"
    return "delayed" if age <= timedelta(seconds=interval * 10) else "offline"


def describe(db: Session, devices: list[Device], settings: Settings) -> list[DeviceOut]:
    ids = [d.id for d in devices]
    caps: dict[str, list[CapabilityOut]] = {i: [] for i in ids}
    for c in db.scalars(
        select(DeviceCapability)
        .where(DeviceCapability.device_id.in_(ids))
        .order_by(DeviceCapability.key)
    ):
        caps[c.device_id].append(CapabilityOut.model_validate(c))

    inner = aliased(DeviceHeartbeat)
    newest = (
        select(inner.id)
        .where(inner.device_id == Device.id)
        .order_by(inner.received_at.desc(), inner.id.desc())
        .limit(1)
        .correlate(Device)
        .scalar_subquery()
    )
    latest = {
        h.device_id: HeartbeatOut.model_validate(h)
        for h in db.scalars(
            select(DeviceHeartbeat)
            .join(Device, DeviceHeartbeat.id == newest)
            .where(Device.id.in_(ids))
        )
    }
    return [
        DeviceOut.model_validate(
            {
                **{c.key: getattr(d, c.key) for c in Device.__table__.columns},
                "presence": presence(d, settings.report_interval(d.platform)),
                "report_interval_seconds": settings.report_interval(d.platform),
                "latest": latest.get(d.id),
                "capabilities": caps[d.id],
            }
        )
        for d in devices
    ]
