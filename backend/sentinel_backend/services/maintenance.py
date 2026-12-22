"""Applies the retention policy."""

import asyncio
import logging
from datetime import timedelta

from sqlalchemy import delete
from starlette.concurrency import run_in_threadpool

from ..models import (
    DeviceChange,
    DeviceHeartbeat,
    EnrollmentCode,
    RequestNonce,
    SecurityEvent,
    UserSession,
)
from ..security import utcnow
from ..state import AppState

log = logging.getLogger("sentinel.maintenance")


def purge(state: AppState) -> dict[str, int]:
    now, s = utcnow(), state.settings
    rules = {
        # Older timestamps are rejected outright, so older nonces protect nothing.
        "nonces": delete(RequestNonce).where(
            RequestNonce.seen_at < now - timedelta(seconds=s.clock_skew_seconds * 3)
        ),
        "heartbeats": delete(DeviceHeartbeat).where(
            DeviceHeartbeat.received_at < now - timedelta(days=s.heartbeat_retention_days)
        ),
        "changes": delete(DeviceChange).where(
            DeviceChange.at < now - timedelta(days=s.change_retention_days)
        ),
        # Counted from the last time it was seen, so something still present is never forgotten.
        "events": delete(SecurityEvent).where(
            SecurityEvent.last_at < now - timedelta(days=s.event_retention_days)
        ),
        "sessions": delete(UserSession).where(UserSession.expires_at < now),
        "codes": delete(EnrollmentCode).where(EnrollmentCode.expires_at < now - timedelta(days=1)),
    }
    with state.db.write() as db:
        return {name: db.execute(stmt).rowcount for name, stmt in rules.items()}


async def run_forever(state: AppState, every_seconds: float = 600) -> None:
    while True:
        try:
            removed = await run_in_threadpool(purge, state)
            log.debug("retention removed %s", removed)
        except Exception:
            log.exception("retention run failed; will retry")
        await asyncio.sleep(every_seconds)
