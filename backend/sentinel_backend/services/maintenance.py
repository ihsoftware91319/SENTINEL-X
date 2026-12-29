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
    IntelAnswer,
    RequestNonce,
    SecurityEvent,
    UserSession,
)
from ..security import utcnow
from ..state import AppState, Job
from . import actions, analyst, audit, history, home, incidents, intel

log = logging.getLogger("sentinel.maintenance")

INTEL_RETENTION_DAYS = 7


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
        "actions": actions.purge(now - timedelta(days=s.event_retention_days)),
        "incidents": incidents.purge_empty(),
        "intel": delete(IntelAnswer).where(
            IntelAnswer.checked_at < now - timedelta(days=INTEL_RETENTION_DAYS)
        ),
        "sessions": delete(UserSession).where(UserSession.expires_at < now),
        "codes": delete(EnrollmentCode).where(EnrollmentCode.expires_at < now - timedelta(days=1)),
    }
    with state.db.write() as db:
        removed = {name: db.execute(stmt).rowcount for name, stmt in rules.items()}
        removed["connections"] = history.purge(db, now, s.connection_retention_days)
        removed["home"] = home.purge(db, now)
        return {**removed, "answers": analyst.purge(db, now)}


def note_run(state: AppState, name: str, problem: BaseException | None = None) -> None:
    """For the diagnostics page."""
    state.jobs[name] = Job(name, type(problem).__name__ if problem else None)


async def run_forever(state: AppState, every_seconds: float = 600) -> None:
    while True:
        try:
            removed = await run_in_threadpool(purge, state)
            log.debug("retention removed %s", removed)
            note_run(state, "Deleting old records")
        except Exception as exc:
            note_run(state, "Deleting old records", exc)
            log.exception("retention run failed; will retry")
        await asyncio.sleep(every_seconds)


async def look_up_forever(state: AppState, every_seconds: float = 3) -> None:
    while True:
        busy = False
        try:
            busy = await run_in_threadpool(intel.step, state)
            note_run(state, "Threat database lookups")
        except Exception as exc:
            note_run(state, "Threat database lookups", exc)
            log.exception("a threat database lookup failed; will continue")
        if not busy:
            await asyncio.sleep(every_seconds)


async def lock_vault_forever(state: AppState, every_seconds: float = 5) -> None:
    def note() -> None:
        with state.db.write() as db:
            audit.record(db, state.key, audit.SYSTEM, "vault.locked")
        state.hub.publish("vault")

    while True:
        try:
            if state.vault.lock_if_idle():
                await run_in_threadpool(note)
            note_run(state, "Locking the vault")
        except Exception as exc:
            note_run(state, "Locking the vault", exc)
            log.exception("could not write down that the vault was locked")
        await asyncio.sleep(every_seconds)
