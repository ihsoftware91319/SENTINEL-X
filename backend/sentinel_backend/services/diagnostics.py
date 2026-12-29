"""Whether SENTINEL X itself works. A check that could not run says so and is never called fine."""

import shutil
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory
from sentinel_core.private import WINDOWS
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from .. import __version__
from ..config import Settings
from ..models import Device, DeviceInventory, IntelService, OnlineAI, Platform
from ..schemas import DiagnosticCheck
from ..state import AppState
from . import audit, devices, timeline

GB = 1024**3
DAY = timedelta(days=1)
OK, WARN, BAD, UNKNOWN = "ok", "warn", "bad", "unknown"


def _check(name: str, state: str, said: str, advice: str = "") -> DiagnosticCheck:
    return DiagnosticCheck(name=name, state=state, text=said, advice=advice)


def _span(seconds: float) -> str:
    minutes = round(seconds / 60)
    if minutes < 60:
        return f"{max(1, minutes)} min"
    return f"{minutes // 60} h {minutes % 60} min"


# --- SENTINEL X itself ---------------------------------------------------------------------


def _database(state: AppState, db: Session) -> DiagnosticCheck:
    name = "Database"
    if state.db.engine.dialect.name != "sqlite":
        return _check(name, UNKNOWN, "Only the built-in database can be checked from here.")
    said = db.execute(text("PRAGMA quick_check(3)")).scalars().all()
    if said == ["ok"]:
        return _check(name, OK, "It can be read completely and is not damaged.")
    return _check(
        name, BAD, f"It is damaged: {said[0]}",
        "Stop SENTINEL X and go back to your newest backup. See docs/INSTALLATION.md.",
    )  # fmt: skip


def _encrypted(state: AppState, db: Session) -> DiagnosticCheck:
    name = "Encryption on disk"
    if state.db.engine.dialect.name != "sqlite":
        return _check(name, UNKNOWN, "Only the built-in database can be checked from here.")
    if state.db.encrypted:
        who = "Only this Windows account" if WINDOWS else "Only this user"
        return _check(name, OK, f"The database is encrypted. {who} can open its key.")
    return _check(
        name, WARN, "The database could not be encrypted, so anybody with the disk can read it.",
        "Stop SENTINEL X, close every other program that uses it, and start it again.",
    )  # fmt: skip


def _layout(state: AppState, db: Session) -> DiagnosticCheck:
    cfg = Config()
    cfg.set_main_option("script_location", str(Path(__file__).parents[1] / "migrations"))
    wanted = ScriptDirectory.from_config(cfg).get_current_head()
    has = db.execute(text("SELECT version_num FROM alembic_version")).scalar()
    if has == wanted:
        return _check("Database layout", OK, f"Matches this version ({has}).")
    return _check(
        "Database layout", BAD, f"It has layout {has}, and this version needs {wanted}.",
        "Restart SENTINEL X. It updates the layout when it starts.",
    )  # fmt: skip


def _log(state: AppState, db: Session) -> DiagnosticCheck:
    result = audit.verify(db, state.key)
    if result.ok:
        return _check("Audit log", OK, f"All {result.entries} entries are there and unchanged.")
    return _check(
        "Audit log", BAD, f"{result.reason}, at entry {result.broken_at}.",
        "Somebody or something changed the database outside SENTINEL X. Compare it with a backup.",
    )  # fmt: skip


def _disk(state: AppState, db: Session) -> DiagnosticCheck:
    free = shutil.disk_usage(state.settings.data_dir).free
    said = f"{free / GB:.1f} GB free where the data is kept."
    if free < GB / 5:
        return _check("Disk space", BAD, said, "Free some space. Soon nothing can be recorded.")
    if free < 2 * GB:
        return _check("Disk space", WARN, said, "Free some space before it runs out.")
    return _check("Disk space", OK, said)


def _jobs(state: AppState, db: Session) -> DiagnosticCheck:
    name = "Background work"
    failed = [f"{j.name}: {j.problem}" for j in state.jobs.values() if j.problem]
    if failed:
        return _check(
            name, WARN, f"The last try failed. {'. '.join(failed)}.",
            "It is tried again by itself. If this stays, restart SENTINEL X.",
        )  # fmt: skip
    if not state.jobs:
        return _check(name, UNKNOWN, "Nothing has run yet since the start.")
    names = ", ".join(j.name.lower() for j in state.jobs.values())
    return _check(name, OK, f"Runs without a problem: {names}.")


def _dashboard_updates(state: AppState, db: Session) -> DiagnosticCheck:
    n = state.hub.listeners
    if n == 0:
        return _check(
            "Live updates", WARN, "No open page gets live updates, this one included.",
            "Reload the page.",
        )  # fmt: skip
    pages = "1 open page gets" if n == 1 else f"{n} open pages get"
    return _check("Live updates", OK, f"{pages} them.")


def _door(state: AppState, db: Session) -> DiagnosticCheck:
    door = state.door
    if door is None:
        return _check("Phones at home", UNKNOWN, "The door for phones is switched off.")
    if door.problem:
        return _check(
            "Phones at home", WARN, f"Phones cannot connect: {door.problem}",
            "It is tried again every ten seconds.",
        )  # fmt: skip
    return _check("Phones at home", OK, f"Phones can connect at {door.address}.")


def _services(state: AppState, db: Session) -> DiagnosticCheck:
    rows = [(r.id, r.problem) for r in db.scalars(select(IntelService))]
    rows += [(r.id, r.problem) for r in db.scalars(select(OnlineAI))]
    name = "Services on the internet"
    if not rows:
        return _check(name, OK, "None is switched on, so none can fail.")
    if wrong := [f"{i}: {p}" for i, p in rows if p]:
        return _check(name, WARN, ". ".join(wrong), "Check the key, or switch the service off.")
    names = ", ".join(i for i, _ in rows)
    return _check(name, OK, f"No problem was reported by {names}.")


SERVER: tuple[Callable[[AppState, Session], DiagnosticCheck], ...] = (
    _database, _encrypted, _layout, _log, _disk, _jobs, _dashboard_updates, _door, _services,
)  # fmt: skip


def server(state: AppState, db: Session) -> list[DiagnosticCheck]:
    out = []
    for check in SERVER:
        try:
            out.append(check(state, db))
        except Exception as exc:  # noqa: BLE001 - a broken check must not hide the others
            name = check.__name__.strip("_").replace("_", " ").capitalize()
            out.append(_check(name, UNKNOWN, f"This check failed: {type(exc).__name__}"))
    return out


# --- One device ----------------------------------------------------------------------------


def _reporting(d: Device, settings: Settings, now: datetime) -> DiagnosticCheck:
    presence = devices.presence(d, settings.report_interval(d.platform), now)
    if d.last_seen_at is None:
        return _check("Reports", UNKNOWN, "It has never reported.")
    ago = _span((now - d.last_seen_at).total_seconds())
    if presence == "online":
        return _check("Reports", OK, "They arrive on time.")
    return _check(
        "Reports", WARN, f"The last one came {ago} ago.",
        "Check that it is switched on, and that SENTINEL X runs on it.",
    )  # fmt: skip


def _gaps(db: Session, d: Device, settings: Settings, now: datetime) -> DiagnosticCheck:
    start = max(now - DAY, d.enrolled_at)
    quiet = [s for s in timeline.silences(db, [d], start, now, settings) if s.device_id == d.id]
    if not quiet:
        return _check("Last 24 hours", OK, "No gap between reports.")
    total = _span(sum((s.end - s.start).total_seconds() for s in quiet))
    times = "1 gap" if len(quiet) == 1 else f"{len(quiet)} gaps"
    # Not a warning: a laptop that sleeps looks the same.
    return _check(
        "Last 24 hours", UNKNOWN, f"{times}, {total} in all. It may have been off or asleep."
    )


def _version(d: Device) -> DiagnosticCheck:
    if d.platform == Platform.ANDROID:
        return _check("Version", OK, f"The app is {d.agent_version}.")
    if d.agent_version == __version__:
        return _check("Version", OK, f"{d.agent_version}, the same as here.")
    return _check(
        "Version", WARN, f"The computer runs {d.agent_version}, and this is {__version__}.",
        "Update SENTINEL X there, and restart its agent.",
    )  # fmt: skip


def _lists(db: Session, d: Device) -> DiagnosticCheck:
    rows = db.execute(
        select(DeviceInventory.kind, DeviceInventory.status, DeviceInventory.collected_at).where(
            DeviceInventory.device_id == d.id
        )
    ).all()
    if not rows:
        return _check("Lists", UNKNOWN, "None has arrived yet.")
    good = [k for k, s, _ in rows if s in ("AVAILABLE", "LIMITED")]
    if missing := sorted(k.replace("_", " ") for k, _, _ in rows if k not in good):
        return _check(
            "Lists", UNKNOWN, f"{len(good)} of {len(rows)} can be read. Not: {', '.join(missing)}.",
            "The reason for each is on the page of the device.",
        )  # fmt: skip
    return _check("Lists", OK, f"All {len(rows)} can be read.")


def device(db: Session, d: Device, settings: Settings, now: datetime) -> list[DiagnosticCheck]:
    out = [_reporting(d, settings, now), _gaps(db, d, settings, now), _version(d)]
    if d.platform != Platform.ANDROID:
        out.append(_lists(db, d))
    return out
