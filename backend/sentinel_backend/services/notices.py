"""What the owner should know about, newest first, and which of it is new to them.

Nothing is stored for this but the moment the owner last looked. Each notice comes from a record,
and goes away when that record no longer needs anybody.
"""

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..models import (
    ApprovalRequest,
    ApprovalState,
    AuditLog,
    Device,
    EventState,
    HomeDevice,
    SecurityEvent,
    User,
)
from ..schemas import Notice, NoticesOut
from . import devices

MOST = 50
RECENT = timedelta(days=7)


def read(db: Session, settings: Settings, user_id: str, now: datetime) -> NoticesOut:
    active = {d.id: d for d in db.scalars(select(Device).where(Device.status == "active"))}
    out: list[Notice] = []
    for e in db.scalars(
        select(SecurityEvent)
        .where(SecurityEvent.device_id.in_(active), SecurityEvent.state == EventState.OPEN)
        .order_by(SecurityEvent.noticed_at.desc())
        .limit(MOST)
    ):
        out.append(
            Notice(
                id=f"event-{e.id}", kind="found", at=e.noticed_at, title=e.title,
                detail=e.action, device_id=e.device_id, level=e.level, event_id=e.id,
            )
        )  # fmt: skip
    for a in db.scalars(
        select(ApprovalRequest).where(
            ApprovalRequest.device_id.in_(active),
            (ApprovalRequest.state == ApprovalState.WAITING) & (ApprovalRequest.expires_at > now)
            | (ApprovalRequest.state == ApprovalState.FAILED)
            & (ApprovalRequest.finished_at > now - RECENT),
        )
    ):
        failed = a.state == ApprovalState.FAILED
        out.append(
            Notice(
                id=f"action-{a.id}-{a.state}", kind="failed" if failed else "decision",
                at=a.finished_at or a.requested_at if failed else a.requested_at,
                title=f"This was not done: {a.title}" if failed else a.title,
                detail=(a.result or "") if failed
                else "It waits for your decision. Nothing happens until you approve.",
                device_id=a.device_id,
            )
        )  # fmt: skip
    for d in active.values():
        interval = settings.report_interval(d.platform)
        if d.last_seen_at and devices.presence(d, interval, now) == "offline":
            out.append(
                Notice(
                    # A device that comes back and falls silent again is a new notice.
                    id=f"silent-{d.id}-{d.last_seen_at.isoformat()}", kind="silent",
                    at=d.last_seen_at + timedelta(seconds=interval * 10),
                    title=f"{d.name} stopped reporting", device_id=d.id,
                    detail="It may be off or away from home. That alone means nothing bad.",
                )
            )  # fmt: skip
    for h in db.scalars(select(HomeDevice).where(HomeDevice.state == "new")):
        out.append(
            Notice(
                id=f"arrived-{h.id}", kind="arrived", at=h.first_at,
                title=f"A new device is on {h.network}: {h.name or h.address}",
                detail="A visitor or a new phone looks the same. Say whose it is, or change the "
                "Wi-Fi password.",
            )
        )  # fmt: skip
    refused = db.scalars(
        select(AuditLog)
        .where(
            AuditLog.action == "auth.login", AuditLog.outcome == "denied",
            AuditLog.at > now - RECENT,
        )
        .order_by(AuditLog.seq.desc())
    ).all()  # fmt: skip
    if refused:
        times = "once" if len(refused) == 1 else f"{len(refused)} times"
        out.append(
            Notice(
                id=f"sign-in-{refused[0].seq}", kind="sign_in", at=refused[0].at,
                title=f"Somebody typed a wrong name or password here, {times} in 7 days",
                detail="If that was you, all is well. The audit log has the time of each.",
            )
        )  # fmt: skip
    out.sort(key=lambda n: (n.at, n.id), reverse=True)
    seen = db.get_one(User, user_id).notices_seen_at
    for n in out:
        n.new = seen is None or n.at > seen
    return NoticesOut(items=out, new=sum(n.new for n in out), as_of=now)
