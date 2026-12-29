"""How much a device sent and received in each hour, from the counters in its reports.

The counters start again at zero with each restart, and nobody knows what happened while no report
came. Both are said instead of guessed.
"""

from collections import defaultdict
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Device, DeviceHeartbeat
from ..schemas import TrafficHour, TrafficOut

HOUR = timedelta(hours=1)


def _hour(at: datetime) -> datetime:
    return at.replace(minute=0, second=0, microsecond=0)


def read(db: Session, device: Device, since: datetime, interval: int) -> TrafficOut:
    rows = db.execute(
        select(
            DeviceHeartbeat.received_at, DeviceHeartbeat.net_recv_bytes,
            DeviceHeartbeat.net_sent_bytes,
        )
        .where(DeviceHeartbeat.device_id == device.id, DeviceHeartbeat.received_at >= since)
        .order_by(DeviceHeartbeat.received_at, DeviceHeartbeat.id)
    )  # fmt: skip
    # After a longer silence it is known how much, but not in which hour.
    longest = max(timedelta(seconds=interval * 10), timedelta(minutes=5))
    hours: dict[datetime, list[int]] = defaultdict(lambda: [0, 0])
    unplaced = [0, 0]
    restarts = 0
    last = None
    for at, received, sent in rows:
        if received is None or sent is None:
            continue
        if last is not None:
            before, got, gave = last
            if received < got or sent < gave:
                restarts += 1
            else:
                into = hours[_hour(at)] if at - before <= longest else unplaced
                into[0] += received - got
                into[1] += sent - gave
        last = at, received, sent
    return TrafficOut(
        since=since, measured=last is not None, restarts=restarts,
        unplaced_received=unplaced[0], unplaced_sent=unplaced[1],
        hours=[TrafficHour(at=h, received=r, sent=s) for h, (r, s) in sorted(hours.items())],
    )  # fmt: skip
