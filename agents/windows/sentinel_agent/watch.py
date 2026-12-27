"""Watches the folders the owner chose, and a few files that should stay the same.

It only warns. Folder and file names stay on this computer: the dashboard gets "Documents" or
"Folder 4" and counts. `sentinel-agent watch report` shows the names here.
"""

import hashlib
import json
import logging
import os
import shutil
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sentinel_core.events import gather
from sentinel_core.rules import FILES, SCRAMBLED_FILES, SCRAMBLED_WITH_NOTE, Lists

from .capabilities import Result
from .files import Tree, entries, in_cloud, long_path, opened
from .history import RETENTION, History
from .store import Store, default_dir

if TYPE_CHECKING:
    from .guard import Guard

log = logging.getLogger("sentinel.watch")

CONFIG, KEPT, NAMES = "watch.json", "watch-kept.json", "watch-names.json"
MAX_CHOSEN = 20
MAX_NAMES = 2000

# At most about 3% of one processor core, however many files there are.
SHARE = 30
SHORTEST, LONGEST, ALARMED = 10.0, 300.0, 5.0
KEPT_SECONDS = 300
# Times and sizes can be forged, so the contents are compared once a day in any case.
REREAD_SECONDS = 86_400
NOTE_SECONDS = 300
MAX_KEPT_FILES, MAX_KEPT_BYTES = 2000, 500_000_000


@dataclass(frozen=True)
class Chosen:
    id: int
    path: str
    # What the dashboard may call it. Never a name that the owner gave.
    label: str
    # True: every change is reported. False: only files being made unreadable in bulk.
    unchanging: bool = False


@dataclass(frozen=True)
class _File:
    size: int
    time: int
    hash: str


# --- What to watch ------------------------------------------------------------------------

_KNOWN = {
    "Desktop": "B4BFCC3A-DB2C-424C-B029-7FE99A87C641",
    "Documents": "FDD39AD0-238F-46AF-ADB4-6C85480369C7",
    "Pictures": "33E28130-4E1E-4676-835A-98395C3BC3BB",
}


def usual_folders() -> dict[str, Path]:
    """Where Windows really keeps them, which can be OneDrive or another drive."""
    if sys.platform != "win32":
        found = {name: Path.home() / name for name in _KNOWN}
    else:
        import ctypes
        import uuid

        found = {}
        for name, guid in _KNOWN.items():
            result = ctypes.c_wchar_p()
            wanted = (ctypes.c_byte * 16).from_buffer_copy(uuid.UUID(guid).bytes_le)
            if not ctypes.windll.shell32.SHGetKnownFolderPath(
                ctypes.byref(wanted), 0, None, ctypes.byref(result)
            ):
                found[name] = Path(result.value or "")
            ctypes.windll.ole32.CoTaskMemFree(result)
    return {name: path for name, path in found.items() if path.is_dir()}


def system_files() -> dict[str, tuple[Path, str]]:
    """Two places that malware changes and that hold nothing private. Always checked on Windows."""
    if sys.platform != "win32":
        return {}
    system = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    return {
        "Windows hosts file": (
            system / "drivers" / "etc" / "hosts",
            "This file can send the name of a website to another address. Malware uses it to block "
            "updates or fake a site. Docker, VPN and ad blocking tools change it as well.",
        ),
        "PowerShell start script": (
            system / "WindowsPowerShell" / "v1.0" / "profile.ps1",
            "Windows runs this script whenever PowerShell starts, for every account. Malware can "
            "use that to start itself. Few programs need it.",
        ),
    }


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    Store._write(path, json.dumps(value, ensure_ascii=False).encode("utf-8", "surrogatepass"))


def _read(path: Path, otherwise: Any) -> Any:
    try:
        return json.loads(path.read_bytes().decode("utf-8", "surrogatepass"))
    except FileNotFoundError:
        return otherwise


class Choice:
    """The owner's list. Only the commands on this computer change it, never the backend."""

    def __init__(self, folder: Path) -> None:
        self._path = folder / CONFIG

    def all(self) -> list[Chosen]:
        return [Chosen(**c) for c in _read(self._path, {"chosen": []})["chosen"]]

    def _save(self, chosen: list[Chosen], last: int) -> None:
        # Numbers are not used twice, so that an old event never names a new folder.
        _write(self._path, {"last": last, "chosen": [asdict(c) for c in chosen]})

    def add(self, path: Path, unchanging: bool = False) -> Chosen:
        path = path.expanduser().resolve()
        if not path.is_dir() and not (unchanging and path.is_file()):
            what = "file or folder" if unchanging else "folder"
            raise ValueError(f"There is no such {what}: {path}")
        now, last = self.all(), _read(self._path, {}).get("last", 0)
        for c in now:
            other = Path(c.path)
            if c.unchanging == unchanging and (path == other or other in path.parents):
                raise ValueError(f"Already watched: {other}")
            if not unchanging and not c.unchanging and path in other.parents:
                raise ValueError(f"{other} is inside it. Remove that first: watch remove {c.id}")
        if len(now) >= MAX_CHOSEN:
            raise ValueError(f"At most {MAX_CHOSEN} can be watched. Remove one first.")
        if unchanging:
            _snapshot(str(path), {}, True)  # Refuses what is too large now, not later.
        usual = next((n for n, p in usual_folders().items() if p.resolve() == path), None)
        label = usual or f"Folder {last + 1}"
        if unchanging:
            label = f"Item {last + 1} that you keep unchanged"
        new = Chosen(last + 1, str(path), label, unchanging)
        self._save([*now, new], last + 1)
        return new

    def remove(self, which: str) -> Chosen:
        now = self.all()
        for c in now:
            if which == str(c.id) or Path(which).expanduser().resolve() == Path(c.path):
                self._save([o for o in now if o != c], _read(self._path, {}).get("last", 0))
                return c
        raise ValueError(f"Not watched: {which}")

    def clear(self) -> None:
        self._save([], _read(self._path, {}).get("last", 0))


# --- Files that should stay the same ------------------------------------------------------


class TooLarge(ValueError):
    pass


def _hash(path: str) -> str:
    digest = hashlib.sha256()
    with os.fdopen(opened(path), "rb") as f:
        while part := f.read(1 << 20):
            digest.update(part)
    return digest.hexdigest()


def _snapshot(root: str, before: dict[str, _File], reread: bool) -> dict[str, _File]:
    """Every file below a path. Raises OSError when any of it cannot be read."""
    out: dict[str, _File] = {}
    total = 0

    def add(path: str, info: os.stat_result) -> None:
        nonlocal total
        if in_cloud(info):
            raise PermissionError("a file is only in the cloud")
        total += info.st_size
        if len(out) >= MAX_KEPT_FILES or total > MAX_KEPT_BYTES:
            raise TooLarge(
                f"Too large to keep unchanged. The limit is {MAX_KEPT_FILES} files and "
                f"{MAX_KEPT_BYTES // 1_000_000} MB."
            )
        name = os.path.relpath(path, start)
        old = before.get(name)
        same = old and not reread and (old.size, old.time) == (info.st_size, info.st_mtime_ns)
        digest = old.hash if old and same else _hash(path)
        out[name] = _File(info.st_size, info.st_mtime_ns, digest)

    start = long_path(root)
    try:
        info = os.stat(start)
    except FileNotFoundError:
        if not os.path.isdir(os.path.dirname(start)):
            raise  # For example a drive that is not plugged in.
        return out
    if not stat.S_ISDIR(info.st_mode):
        add(start, info)
        return out
    waiting = [start]
    while waiting:
        for entry, info in entries(waiting.pop()):
            if stat.S_ISDIR(info.st_mode):
                waiting.append(entry.path)
            elif stat.S_ISREG(info.st_mode):
                add(entry.path, info)
    return out


def _differences(old: dict[str, _File], new: dict[str, _File]) -> dict[str, list[str]]:
    return {
        "changed": sorted(n for n in old.keys() & new.keys() if old[n].hash != new[n].hash),
        "gone": sorted(old.keys() - new.keys()),
        "added": sorted(new.keys() - old.keys()),
    }


# --- Watching -----------------------------------------------------------------------------


def _day(now: datetime) -> str:
    return now.astimezone(UTC).date().isoformat()


class Watch:
    """Does one look at a time. `Watcher` below repeats it."""

    def __init__(self, folder: Path | None = None) -> None:
        self.dir = folder or default_dir()
        self.choice = Choice(self.dir)
        # Rises whenever the dashboard should hear about the state before its regular time.
        self.revision = 0
        self._trees: dict[int, Tree] = {}
        # By number: how many files, and what is wrong.
        self._state: dict[int, tuple[int | None, str | None]] = {}
        self._at: datetime | None = None
        self._kept: dict[str, dict[str, _File]] | None = None
        self._kept_due = self._reread_due = 0.0
        self._kept_ids: set[str] = set()
        self._told = 0
        self._shown: Any = None

    def look(
        self, now: datetime, clock: float, stop: threading.Event | None = None
    ) -> tuple[list[dict[str, Any]], float]:
        """What the rules should judge, and how many seconds to wait until the next look."""
        began = time.monotonic()
        chosen = self.choice.all()
        items = self._folders([c for c in chosen if not c.unchanging], now, clock, stop)
        took = time.monotonic() - began
        items += self._unchanging([c for c in chosen if c.unchanging], now, clock)
        self._at = now
        shown = [(c.id, self._state.get(c.id, (None, None))[1]) for c in chosen]
        if shown != self._shown:
            self._shown = shown
            self.revision += 1
        damaged = any(t.damaged for t in self._trees.values())
        return items, ALARMED if damaged else min(LONGEST, max(SHORTEST, took * SHARE))

    def _folders(
        self, chosen: list[Chosen], now: datetime, clock: float, stop: threading.Event | None
    ) -> list[dict[str, Any]]:
        self._trees = {c.id: self._trees.get(c.id) or Tree(c.path) for c in chosen}
        found: list[tuple[str, str]] = []
        for c in chosen:
            if stop and stop.is_set():
                return []
            try:
                scan = self._trees[c.id].scan(clock, stop)
            except OSError as exc:
                self._state[c.id] = (None, f"cannot be read ({type(exc).__name__})")
                continue
            problem = None if scan.complete else "is watched only in part"
            self._state[c.id] = (scan.files, problem)
            found += [(c.label, path) for path in scan.scrambled]
        if found:
            self._remember(now, "Made unreadable", found)
        total = sum(len(t.damaged) for t in self._trees.values())
        notes = sum(len(t.notes) for t in self._trees.values())
        self._told = min(self._told, total)  # Older ones left the hour.
        # Only news is reported. Otherwise an event the owner dealt with would open again.
        if total < (SCRAMBLED_WITH_NOTE if notes else SCRAMBLED_FILES) or total <= self._told:
            return []
        self._told = total
        where = [c.label for c in chosen if self._trees[c.id].damaged]
        return [{
            "what": "scrambled", "label": ", ".join(where), "count": total, "notes": notes,
            "day": _day(now),
        }]  # fmt: skip

    def _unchanging(
        self, chosen: list[Chosen], now: datetime, clock: float
    ) -> list[dict[str, Any]]:
        wanted = [(str(c.id), c.label, c.path, "", c) for c in chosen]
        wanted += [(name, name, str(p), why, None) for name, (p, why) in system_files().items()]
        ids = {w[0] for w in wanted}
        if ids == self._kept_ids and clock < self._kept_due:
            return []
        reread = clock >= self._reread_due
        path = self.dir / KEPT
        if self._kept is None:
            raw = _read(path, {})
            self._kept = {k: {n: _File(*f) for n, f in v.items()} for k, v in raw.items()}
        before = dict(self._kept)
        out = []
        for key, label, root, why, own in wanted:
            old = self._kept.get(key)
            try:
                new = _snapshot(root, old or {}, reread)
                if old and old.keys() - new.keys():
                    time.sleep(0.5)  # Many programs save by deleting the file and writing it again.
                    new = _snapshot(root, old, reread)
            except (OSError, TooLarge) as exc:
                if own:
                    text = str(exc) if isinstance(exc, TooLarge) else "cannot be read completely"
                    self._state[own.id] = (None, text)
                continue
            if own:
                self._state[own.id] = (len(new), None)
            self._kept[key] = new
            if old is None:
                continue  # The first look only sets the starting point.
            different = _differences(old, new)
            change = next((k for k, names in different.items() if names), None)
            if change is None:
                continue
            words = {"changed": "Changed", "gone": "Missing", "added": "New"}
            for k, names in different.items():
                full = [root if n == "." else os.path.join(root, n) for n in names]
                self._remember(now, words[k], [(label, f) for f in full])
            out.append({
                "what": "kept", "key": key, "label": label, "why": why, "system": own is None,
                "change": change, **{k: len(v) for k, v in different.items()}, "day": _day(now),
            })  # fmt: skip
        self._kept = {k: v for k, v in self._kept.items() if k in ids}
        if self._kept != before:
            _write(path, {
                k: {n: [f.size, f.time, f.hash] for n, f in v.items()}
                for k, v in self._kept.items()
            })  # fmt: skip
        self._kept_ids, self._kept_due = ids, clock + KEPT_SECONDS
        if reread:
            self._reread_due = clock + REREAD_SECONDS
        return out

    # --- Names, for this computer only ------------------------------------------------------

    def _remember(self, now: datetime, what: str, found: list[tuple[str, str]]) -> None:
        if not found:
            return
        oldest = (now - RETENTION).isoformat()
        rows = [r for r in self.names() if r[0] >= oldest]
        rows += [
            [now.isoformat(), what, label, path.removeprefix("\\\\?\\")] for label, path in found
        ]
        _write(self.dir / NAMES, rows[-MAX_NAMES:])

    def names(self) -> list[list[str]]:
        """Time, what happened, which folder, and the file."""
        try:
            return _read(self.dir / NAMES, [])
        except ValueError:
            return []

    # --- What the dashboard may know --------------------------------------------------------

    def status(self) -> Result:
        try:
            chosen = self.choice.all()
        except (OSError, ValueError, TypeError, KeyError):
            return Result("NOT_TESTED", "The list of watched folders cannot be read.")
        folders = [c for c in chosen if not c.unchanging]
        rows = []
        for c in chosen:
            files, problem = self._state.get(c.id, (None, None))
            rows.append({"label": c.label, "files": files, "problem": problem,
                         "unchanging": c.unchanging})  # fmt: skip
        data = {
            "on": bool(folders), "watched": rows,
            "looked_at": self._at.isoformat() if self._at else None,
        }  # fmt: skip
        if not folders:
            return Result("AVAILABLE", "Off. You have not chosen a folder to watch.", data)
        some = "1 folder is" if len(folders) == 1 else f"{len(folders)} folders are"
        problems = [f"{r['label']} {r['problem']}." for r in rows if r["problem"]]
        if problems:
            return Result("LIMITED", " ".join([f"{some} watched.", *problems])[:500], data)
        return Result("AVAILABLE", f"{some} watched for files being made unreadable.", data)


# The one that runs in this process, if any.
current: Watch | None = None


def report() -> Result:
    return (current or Watch()).status()


class Watcher(threading.Thread):
    """Looks on its own, because the other checks can take a minute and this must not wait."""

    def __init__(self, watch: Watch, guard: "Guard", open_history: Callable[[], History]) -> None:
        super().__init__(name="files", daemon=True)
        self.watch, self._guard, self._open = watch, guard, open_history
        self._stop_now = threading.Event()
        self._noted: tuple[float, str] = (0.0, "")

    def finish(self) -> None:
        self._stop_now.set()
        self.join(timeout=10)

    def run(self) -> None:
        history = self._open()
        try:
            while not self._stop_now.is_set():
                try:
                    wait = self.once(history)
                except Exception:
                    # For example a full disk, or a list of folders that cannot be read.
                    log.exception("looking at the watched files failed")
                    wait = 60.0
                self._stop_now.wait(wait)
        finally:
            history.close()

    def once(self, history: History) -> float:
        now, clock = datetime.now(UTC), time.monotonic()
        items, wait = self.watch.look(now, clock, self._stop_now)
        if self._stop_now.is_set():
            return 0.0
        status = self.watch.status()
        off = not status.data.get("on")
        state = "NOT_TESTED" if off else status.status
        detail = "No folder is chosen. Start with: sentinel-agent watch on" if off else (
            status.detail
        )  # fmt: skip
        # Not at every look, which would write to the disk every few seconds.
        if clock >= self._noted[0] or detail != self._noted[1]:
            history.checked("watched files", state, detail, now)
            self._noted = (clock + NOTE_SECONDS, detail)
        if found := gather(FILES, Lists(items, [])):
            history.record(found, now)
            self._guard.raise_alerts(history)
        return wait


# --- A drill ------------------------------------------------------------------------------


def made_up_files(folder: Path, count: int) -> list[Path]:
    files = [folder / f"made-up {n}.{'docx' if n % 2 else 'txt'}" for n in range(count)]
    for f in files:
        good = b"PK\x03\x04" + bytes(4000) if f.suffix == ".docx" else b"Made up. " * 450
        f.write_bytes(good)
    return files


def scramble(files: list[Path]) -> None:
    """Only ever called with files from made_up_files(). Half are overwritten, half replaced."""
    for n, f in enumerate(files):
        if n % 4 < 2:
            f.write_bytes(os.urandom(4100))
        else:
            f.with_name(f.name + ".sentinel-test").write_bytes(os.urandom(4100))
            f.unlink()


def drill(count: int = 20) -> tuple[int, float]:
    """Scramble made-up files in a new temporary folder and see how many are noticed.

    The same code that watches the real folders does the noticing. Nothing else is touched, and
    nothing is recorded, because it did not really happen.
    """
    folder = tempfile.mkdtemp(prefix="sentinel-x-test-")
    try:
        files = made_up_files(Path(folder), count)
        tree = Tree(folder)
        tree.scan(0)
        scramble(files)
        began = time.monotonic()
        return len(tree.scan(1).scrambled), time.monotonic() - began
    finally:
        shutil.rmtree(folder, ignore_errors=True)
