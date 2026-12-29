"""This computer's own record of security events and incidents, kept without the backend.

It doubles as the queue. An event waits here until the backend has confirmed it, so nothing found
while the backend is off gets lost, and sending it twice changes nothing.
"""

import json
import logging
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sentinel_core import private
from sentinel_core.events import LEVELS, MAX_OPEN_PER_DEVICE, Found, join, merge
from sentinel_core.kinds import EventState, ThreatLevel
from sentinel_core.private import dbapi2 as sqlite3
from sentinel_core.rules import FIRST_USE

log = logging.getLogger("sentinel.history")

# The same as in the backend.
RETENTION = timedelta(days=90)

_SCHEMA = """
CREATE TABLE events (
  id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE, rule TEXT NOT NULL,
  level TEXT NOT NULL, evidence TEXT NOT NULL, title TEXT NOT NULL, reason TEXT NOT NULL,
  action TEXT NOT NULL, facts TEXT NOT NULL, seen TEXT NOT NULL, subjects TEXT NOT NULL,
  first_at TEXT NOT NULL, last_at TEXT NOT NULL, noticed_at TEXT NOT NULL,
  state TEXT NOT NULL, reviewed_at TEXT, incident_id INTEGER, alerted_at TEXT,
  version INTEGER NOT NULL DEFAULT 1, sent INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE incidents (id INTEGER PRIMARY KEY, opened_at TEXT NOT NULL);
CREATE TABLE verdicts (
  fingerprint TEXT PRIMARY KEY, state TEXT NOT NULL, reviewed_at TEXT NOT NULL
);
CREATE TABLE checks (
  kind TEXT PRIMARY KEY, status TEXT NOT NULL, detail TEXT NOT NULL, at TEXT NOT NULL
);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""
_VERSION = 1


def stamp(at: datetime) -> str:
    """Always UTC and always the same length, so that text order is time order."""
    return at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True)
class Event:
    id: int
    fingerprint: str
    rule: str
    level: str
    evidence: str
    title: str
    reason: str
    action: str
    facts: list[list[str]]
    seen: list[str]
    subjects: list[str]
    first_at: str
    last_at: str
    noticed_at: str
    state: str
    reviewed_at: str | None
    incident_id: int | None
    alerted_at: str | None
    version: int
    sent: int

    def report(self) -> dict[str, Any]:
        """What the backend is told."""
        same = (
            "fingerprint", "rule", "level", "evidence", "title", "reason", "action", "seen",
            "subjects", "first_at", "last_at", "noticed_at",
        )  # fmt: skip
        facts = [{"label": a, "value": b} for a, b in self.facts]
        return {**{k: getattr(self, k) for k in same}, "facts": facts}


def _event(row: sqlite3.Row) -> Event:
    lists = {k: json.loads(row[k]) for k in ("facts", "seen", "subjects")}
    return Event(**{**dict(row), **lists})


class History:
    def __init__(self, path: Path | None = None) -> None:
        """Without a path everything is forgotten at the end, which only tests want."""
        try:
            self._open(path)
        except sqlite3.DatabaseError as exc:
            # A locked file is an OperationalError too, but it is not damaged.
            if path is None or isinstance(exc, sqlite3.OperationalError):
                raise
            # A damaged file must not leave the computer unprotected. It is kept for a look.
            self._db.close()
            aside = path.with_name(f"{path.stem}.damaged{path.suffix}")
            os.replace(path, aside)
            log.error("the local history was damaged and starts again; the old file is %s", aside)
            self._open(path)

    def _open(self, path: Path | None) -> None:
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                path.parent.chmod(0o700)
                os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
        if path:
            key = self._key(path)
            try:
                if private.encrypt(path, key):
                    log.info("the local history is encrypted from now on")
            except (sqlite3.Error, OSError):
                log.exception("the local history could not be encrypted yet")
            self._db = private.connect(path, key, timeout=20)
        else:
            self._db = sqlite3.connect(":memory:")
        self._db.row_factory = sqlite3.Row
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version > _VERSION:
            raise ValueError("The local history was written by a newer version of SENTINEL X.")
        if version == 0:
            self._db.executescript(f"BEGIN; {_SCHEMA} PRAGMA user_version = {_VERSION}; COMMIT;")

    @staticmethod
    def _key(path: Path) -> bytes:
        file = path.with_name(f"{path.stem}.key")
        try:
            return private.load_or_create_key(file)
        except ValueError as exc:
            # Without its key the history cannot be read by anyone. The checks must go on.
            log.error("the local history starts again, because its key cannot be used: %s", exc)
            for old in (file, path):
                if old.exists():
                    os.replace(old, old.with_name(f"{old.stem}.locked{old.suffix}"))
            os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
            return private.load_or_create_key(file)

    def close(self) -> None:
        self._db.close()

    def _all(self, where: str = "1", *values: Any) -> list[Event]:
        # `where` is always one of the fixed texts in this file.
        return [
            _event(r)
            for r in self._db.execute(f"SELECT * FROM events WHERE {where} ORDER BY id", values)  # noqa: S608
        ]

    # --- What the rules found ---------------------------------------------------------------

    def checked(self, kind: str, status: str, detail: str, now: datetime) -> None:
        with self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO checks VALUES (?, ?, ?, ?)",
                (kind, status, detail, stamp(now)),
            )

    def record(self, found: Mapping[str, Found], now: datetime) -> None:
        """Mirrors record() in the backend's detection.py."""
        with self._db:
            for key, entry in found.items():
                self._record_one(key, entry, now)
            self._join(now)

    def _record_one(self, key: str, entry: Found, now: datetime) -> None:
        f = entry.finding
        last_at = stamp(min(f.last_at or now, now))
        first_at = min(stamp(f.first_at or now), last_at)
        old = next(iter(self._all("fingerprint = ?", key)), None)
        seen = merge(old.seen if old else [], entry.seen)
        subjects = merge(old.subjects if old else [], entry.subjects)
        words = (
            f.level.value, f.evidence.value, f.title[:300], f.reason, f.action,
            json.dumps(f.facts), json.dumps(seen), json.dumps(subjects),
        )  # fmt: skip
        if old:
            state, reviewed_at = self._after(last_at, old.state, old.reviewed_at)
            again = state != old.state
            self._db.execute(
                "UPDATE events SET level=?, evidence=?, title=?, reason=?, action=?, facts=?, "
                "seen=?, subjects=?, first_at=?, last_at=?, state=?, reviewed_at=?, alerted_at=?, "
                "version=version+1 WHERE id=?",
                (
                    *words, min(old.first_at, first_at), max(old.last_at, last_at), state,
                    reviewed_at, None if again else old.alerted_at, old.id,
                ),
            )  # fmt: skip
            return
        [count] = self._db.execute(
            "SELECT count(*) FROM events WHERE state = ?", (EventState.OPEN,)
        ).fetchone()
        if count >= MAX_OPEN_PER_DEVICE:
            log.warning("too many open events; %s not recorded", entry.rule)
            return
        # The owner may have judged the same thing before this history existed.
        verdict = self._db.execute(
            "SELECT state, reviewed_at FROM verdicts WHERE fingerprint = ?", (key,)
        ).fetchone()
        state, reviewed_at = self._after(last_at, *(verdict or (EventState.OPEN, None)))
        self._db.execute(
            "INSERT INTO events (level, evidence, title, reason, action, facts, seen, subjects, "
            "fingerprint, rule, first_at, last_at, noticed_at, state, reviewed_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (*words, key, entry.rule, first_at, last_at, stamp(now), state, reviewed_at),
        )

    @staticmethod
    def _after(last_at: str, state: str, reviewed_at: str | None) -> tuple[str, str | None]:
        """Dealt with, yet it happened again: open. "Expected" stays quiet instead."""
        if state == EventState.RESOLVED and reviewed_at and last_at > reviewed_at:
            return EventState.OPEN, None
        return state, reviewed_at

    def _join(self, now: datetime) -> None:
        events = self._all("state = ?", EventState.OPEN)
        member = {e.id: e.incident_id for e in events if e.incident_id is not None}
        for incident_id, new in join(events, member):
            if incident_id is None:
                incident_id = self._db.execute(
                    "INSERT INTO incidents (opened_at) VALUES (?)", (stamp(now),)
                ).lastrowid
            self._db.executemany(
                "UPDATE events SET incident_id = ? WHERE id = ?", [(incident_id, e.id) for e in new]
            )

    def purge(self, now: datetime) -> None:
        with self._db:
            self._db.execute("DELETE FROM events WHERE last_at < ?", (stamp(now - RETENTION),))
            self._db.execute(
                "DELETE FROM incidents WHERE id NOT IN "
                "(SELECT incident_id FROM events WHERE incident_id IS NOT NULL)"
            )

    def note_first_uses(self, items: list[dict[str, Any]]) -> None:
        """Mark programs that use the camera, microphone or location for the first time since this
        computer is watched. The first list is the starting point, so nothing in it is marked."""
        stored = self._meta("privacy")
        known: dict[str, str | None] = json.loads(stored) if stored else {}
        before = len(known)
        for i in items:
            if i["last_start"] and i["key"] not in known:
                known[i["key"]] = i["last_start"] if stored else None
            i["first_use_at"] = known.get(i["key"])
        if stored is None or len(known) != before:
            with self._db:
                self._db.execute(
                    "INSERT OR REPLACE INTO meta VALUES ('privacy', ?)", (json.dumps(known),)
                )

    def known_startup(self) -> dict[str, list[str]]:
        """What was seen starting with Windows before, and with which rights the list was read."""
        stored = self._meta("startup")
        return json.loads(stored) if stored else {"scopes": [], "programs": []}

    def learn_startup(self, scope: str, programs: list[str]) -> None:
        before = self.known_startup()
        after = {
            "scopes": list(dict.fromkeys([*before["scopes"], scope])),
            "programs": list(dict.fromkeys([*before["programs"], *programs])),
        }
        if after != before:
            with self._db:
                self._db.execute(
                    "INSERT OR REPLACE INTO meta VALUES ('startup', ?)", (json.dumps(after),)
                )

    # --- Alerts -----------------------------------------------------------------------------

    def to_alert(self) -> list[Event]:
        """Open, not alerted yet, and more than merely unusual. The most serious first.

        A first use of the camera or microphone is the exception: it is rarely serious, but the
        owner knows best right then whether it was theirs.
        """
        rows = self._all(
            "state = ? AND alerted_at IS NULL AND (level != ? OR rule = ?)",
            EventState.OPEN, ThreatLevel.UNUSUAL, FIRST_USE,
        )  # fmt: skip
        return sorted(rows, key=lambda e: LEVELS.index(ThreatLevel(e.level)))

    def alerted(self, events: Iterable[Event], now: datetime) -> None:
        with self._db:
            self._db.executemany(
                "UPDATE events SET alerted_at = ? WHERE id = ?",
                [(stamp(now), e.id) for e in events],
            )

    # --- Catching up with the backend -------------------------------------------------------

    def belongs_to(self, device_id: str) -> None:
        """After enrolling again the new backend knows nothing yet, so everything waits again."""
        if self._meta("device") == device_id:
            return
        with self._db:
            self._db.execute("UPDATE events SET sent = 0")
            self._db.execute("DELETE FROM verdicts")
            self._db.execute("DELETE FROM meta WHERE key IN ('device', 'issued')")
            self._db.execute("INSERT INTO meta VALUES ('device', ?)", (device_id,))

    def _meta(self, key: str) -> str | None:
        row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def waiting(self, limit: int = -1) -> list[Event]:
        return self._all("sent != version")[: None if limit < 0 else limit]

    def confirmed(self, events: Iterable[Event]) -> None:
        """An event that changed after it was sent keeps waiting."""
        with self._db:
            self._db.executemany(
                "UPDATE events SET sent = ? WHERE id = ?", [(e.version, e.id) for e in events]
            )

    def judged(self, issued: datetime, verdicts: Mapping[str, tuple[str, datetime]]) -> None:
        """Take over the owner's verdicts. An older answer than the last one is ignored."""
        if stamp(issued) <= (self._meta("issued") or ""):
            return
        with self._db:
            self._db.execute("INSERT OR REPLACE INTO meta VALUES ('issued', ?)", (stamp(issued),))
            self._db.execute("DELETE FROM verdicts")
            self._db.executemany(
                "INSERT INTO verdicts VALUES (?, ?, ?)",
                [(k, EventState(state), stamp(at)) for k, (state, at) in verdicts.items()],
            )
            for e in self._all("sent = version"):
                state, at = verdicts.get(e.fingerprint, (EventState.OPEN, None))
                reviewed_at = stamp(at) if at else None
                if (state, reviewed_at) != (e.state, e.reviewed_at):
                    # Whoever opened it again has seen it, so no alert.
                    self._db.execute(
                        "UPDATE events SET state = ?, reviewed_at = ?, "
                        "alerted_at = coalesce(alerted_at, ?) WHERE id = ?",
                        (EventState(state), reviewed_at, stamp(issued), e.id),
                    )

    # --- For the person at this computer ----------------------------------------------------

    def events(self, everything: bool = False) -> list[Event]:
        return self._all() if everything else self._all("state = ?", EventState.OPEN)

    def checks(self) -> list[tuple[str, str, str, str]]:
        return [tuple(r) for r in self._db.execute("SELECT * FROM checks ORDER BY kind")]
