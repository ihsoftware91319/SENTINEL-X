"""This computer's own security report, written from its own records. It needs no dashboard."""

import os
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sentinel_core import report as paper
from sentinel_core.kinds import EventState
from sentinel_core.report import EntryKind, Line

from . import __version__, watch
from .capabilities import PROBES, WINDOWS
from .history import Event, History, stamp
from .inventory import report as read_list
from .telemetry import host_facts

READABLE = ("AVAILABLE", "LIMITED")
_VERDICT = {
    EventState.EXPECTED: "Marked as expected", EventState.RESOLVED: "Marked as dealt with",
}  # fmt: skip


def _entries(events: list[Event], start: str) -> list[paper.Entry]:
    out = []
    for e in events:
        if e.first_at >= start:
            out.append(
                paper.Entry(
                    at=datetime.fromisoformat(e.first_at), kind=EntryKind.FOUND, title=e.title,
                    detail=e.reason, level=e.level, evidence=e.evidence,
                )
            )  # fmt: skip
        if e.reviewed_at and e.reviewed_at >= start and e.state in _VERDICT:
            title = f"{_VERDICT[EventState(e.state)]}: {e.title}"
            at = datetime.fromisoformat(e.reviewed_at)
            out.append(paper.Entry(at=at, kind=EntryKind.DECIDED, title=title))
    return out


def _uses(start: datetime) -> list[tuple[str, str, datetime]]:
    body = read_list("privacy")
    if body["status"] not in READABLE:
        return []
    used = [(i, datetime.fromisoformat(i["last_start"])) for i in body["items"] if i["last_start"]]
    return [(f"used the {i['resource']}", i["name"], at) for i, at in used if at >= start]


def _protection() -> list[Line]:
    if not WINDOWS:
        return [Line("Antivirus and firewall", "Checked only on Windows")]
    return paper.protection(PROBES["defender.status"]().data, PROBES["firewall.read"]().data)


def write(folder: Path, history: History, days: int, out: Path | None = None) -> Path:
    """Reads the state of the protection right now, and the rest from the local history."""
    now = datetime.now(UTC)
    start = now - timedelta(days=days)
    checks = history.checks()
    last = max((c[3] for c in checks), default=None)
    watched = watch.Choice(folder).all()
    host = host_facts()
    name = socket.gethostname()
    lines = [
        Line("Last check by the rules", paper.moment(datetime.fromisoformat(last)), "ok")
        if last and last >= stamp(now - timedelta(hours=1))
        else Line(
            "Last check by the rules",
            paper.moment(datetime.fromisoformat(last)) if last else "None yet", "warn",
        ),
        *_protection(),
        paper.flag(
            "Folders watched for ransomware", any(not c.unchanging for c in watched), "On", "Off"
        ),
    ]  # fmt: skip
    text = paper.render(
        paper.Report(
            start=start, end=now, made_by=f"the SENTINEL X agent {__version__} on {name}",
            nodes=[paper.Node(name, host.get("os_version") or host["platform"], lines)],
            waiting=[
                paper.Waiting(
                    title=e.title, level=e.level, evidence=e.evidence, device=name,
                    first_at=datetime.fromisoformat(e.first_at),
                    last_at=datetime.fromisoformat(e.last_at), reason=e.reason, action=e.action,
                    facts=[(a, b) for a, b in e.facts],
                )
                for e in history.events()
            ],
            entries=_entries(history.events(everything=True), stamp(start)),
            uses=_uses(start),
            gaps=[
                f"{kind.replace('_', ' ').capitalize()} not or only partly checked. {detail}"
                for kind, status, detail, _ in checks if status != "AVAILABLE"
            ],
            limits=[
                "This computer wrote the report from its own records. Changes of programs, "
                "services and startup items are compared by the dashboard only.",
                "When this computer was off, or SENTINEL X was not running, is not recorded here.",
                "Names of files that were changed or made unreadable are left out. To see them, "
                "run: sentinel-agent watch report",
            ],
            checked=bool(checks),
        )
    )  # fmt: skip
    path = out or folder / "reports" / f"sentinel-x-report-{now.astimezone():%Y-%m-%d-%H%M%S}.html"
    if out is None:
        path.parent.mkdir(parents=True, exist_ok=True)
    # For this account only, because it names programs and accounts.
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(text.encode())
    return path.resolve()
