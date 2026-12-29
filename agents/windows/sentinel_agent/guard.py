"""Checks this computer and raises alerts. Works the same with, without or far from a backend."""

import logging
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

from sentinel_core.events import gather
from sentinel_core.private import dbapi2 as sqlite3
from sentinel_core.rules import FIRST_USE, PROTECTION, RULES, Lists

from . import alerts, newcomers, shells
from .capabilities import PROBES, WINDOWS, ProbeError
from .history import Event, History
from .inventory import COLLECTORS, report
from .watch import Watch

log = logging.getLogger("sentinel.guard")

PROTECTION_SECONDS = 300
PURGE_SECONDS = 3600
ALERT_RETRY_SECONDS = 3600
JUDGED = {kind for r in RULES for kind in r.kinds}


def words(events: list[Event]) -> tuple[str, str]:
    """One notification for everything new, however much it is."""
    more = "Open the dashboard, or run: sentinel-agent events"
    # The one finding where minutes count, so the notification itself says what to do.
    if urgent := next((e for e in events if e.rule == "files.scrambled"), None):
        now = "If you are not encrypting files yourself, turn Wi-Fi off and unplug backup drives."
        return "SENTINEL X: act now", f"{urgent.title}\n{now}"
    if len(events) == 1 and events[0].rule == FIRST_USE:
        ask = "If that was you, all is well. If not, run: sentinel-agent privacy"
        return "SENTINEL X Privacy Guard", f"{events[0].title}\n{ask}"
    if len(events) == 1:
        kind = "known malicious" if events[0].level == "malicious" else "suspicious"
        return f"SENTINEL X found something {kind}", f"{events[0].title}\n{more}"
    names = "; ".join(e.title for e in events[:2])
    rest = f" and {len(events) - 2} more" if len(events) > 2 else ""
    return f"SENTINEL X found {len(events)} things to look at", f"{names}{rest}\n{more}"


class Guard:
    def __init__(self, history: History, alert: Callable[[str, str], None] = alerts.show) -> None:
        self.history, self._alert = history, alert
        # Private lists that the owner switched on. None before the backend said so.
        self.wanted: frozenset[str] = frozenset()
        # The newest list of each kind, until the backend has it.
        self.outbox: dict[str, dict[str, Any]] = {}
        self._due: dict[str, float] = {}
        self._processes: list[dict[str, Any]] = []
        self._alert_again = 0.0
        # The files are watched by a thread of their own, which raises alerts too.
        self._alerting = threading.Lock()
        self.files: Watch | None = None

    def want(self, kinds: Iterable[str]) -> None:
        """What was read before the owner switched a list off is not sent any more."""
        now = frozenset(k for k in kinds if k in COLLECTORS and COLLECTORS[k].optional)
        for k in self.wanted - now:
            self.outbox.pop(k, None)
        for k in now - self.wanted:
            self.soon(k)
        self.wanted = now

    def soon(self, kind: str) -> None:
        self._due[kind] = 0.0

    def next_due(self, linked: bool) -> float:
        return min((self._due.get(k, 0.0) for k in self._kinds(linked)), default=0.0)

    def _kinds(self, linked: bool) -> list[str]:
        """Lists that no rule reads are for the dashboard only."""
        return [
            *(
                k for k, c in COLLECTORS.items()
                if (k in self.wanted if c.optional else True) and (linked or k in JUDGED)
            ),
            *([PROTECTION] if WINDOWS else []), "purge",
        ]  # fmt: skip

    def check(
        self, stop: threading.Event, linked: bool, after_each: Callable[[], None] = lambda: None
    ) -> None:
        """Run every check that is due. A full round can take a minute on Windows, so `after_each`
        lets a finished list be sent while the next one is read."""
        for kind in self._kinds(linked):
            if stop.is_set():
                return
            if time.monotonic() < self._due.get(kind, 0.0):
                continue
            try:
                every = self._check_one(kind)
            except Exception:
                # For example a full disk. Reporting must go on, and so must the other checks.
                log.exception("checking %s failed", kind)
                every = 300
            self._due[kind] = time.monotonic() + every
            after_each()
        try:
            self.raise_alerts(self.history)
        except sqlite3.Error:
            log.exception("the local history could not be read")

    def _check_one(self, kind: str) -> int:
        now = datetime.now(UTC)
        if kind == "purge":
            self.history.purge(now)
            return PURGE_SECONDS
        if kind == PROTECTION:
            results = {k: PROBES[k]() for k in ("defender.status", "firewall.read")}
            bad = [r for r in results.values() if r.status != "AVAILABLE"]
            status = bad[0] if bad else next(iter(results.values()))
            detail = " ".join(r.detail for r in results.values())
            self.history.checked(kind, status.status, detail, now)
            self._judge(kind, [{"key": k, "data": r.data} for k, r in results.items()], now)
            return PROTECTION_SECONDS
        body = self.outbox[kind] = report(kind)
        if kind in JUDGED:
            self.history.checked(kind, body["status"], body["detail"], now)
        if body["status"] in ("AVAILABLE", "LIMITED"):
            if kind == "privacy":
                self.history.note_first_uses(body["items"])
            if kind == "processes":
                self._processes = body["items"]
            items = body["items"]
            # Copies, because the backend gets the lists as Windows gave them.
            if kind == "processes":
                items = shells.mark(items)
            if kind == "startup":
                items = newcomers.mark(self.history, items, body["scope"])
            self._judge(kind, items, now)
            if kind == "startup":
                newcomers.learn(self.history, items, body["scope"])
        return COLLECTORS[kind].every_seconds

    def _judge(self, kind: str, items: list[Mapping[str, Any]], now: datetime) -> None:
        processes = self._processes if kind == "connections" else []
        if found := gather(kind, Lists(list(items), processes)):
            self.history.record(found, now)

    def raise_alerts(self, history: History) -> None:
        with self._alerting:
            events = history.to_alert()
            urgent = any(e.rule == "files.scrambled" for e in events)
            if not events or (time.monotonic() < self._alert_again and not urgent):
                return
            for e in events:
                log.warning("%s: %s", e.level, e.title)
            try:
                self._alert(*words(events))
            except ProbeError as exc:
                log.warning("Windows did not show the alert: %s", exc)
                self._alert_again = time.monotonic() + ALERT_RETRY_SECONDS
                return
            history.alerted(events, datetime.now(UTC))
