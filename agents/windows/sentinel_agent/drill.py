"""An attack drill: harmless imitations of attacks, to see what is noticed and what is missed.

Only the owner starts it, with a command on this computer. The backend cannot. It never turns off or
weakens a protection, uses the camera or microphone, opens a port or contacts anybody.

Everything it makes has "sentinel-x-drill" in its name: a new temporary folder, a folder next to
those of ordinary programs, and startup entries that exist for some seconds and lead to nothing
harmful. The real collectors and rules do the noticing. What they say is the result, whatever was
expected.
"""

import base64
import errno
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentinel_core.events import DRILL_MARK, gather
from sentinel_core.kinds import ThreatLevel
from sentinel_core.local import try_lock
from sentinel_core.rules import FILES, Lists

from . import alerts, capabilities, defender, inventory, newcomers, watch
from .capabilities import ProbeError
from .history import History
from .instance import Instance
from .store import Store

log = logging.getLogger("sentinel.drill")

WINDOWS = sys.platform == "win32"
LAST = "drill.json"
IDLE_SECONDS = 60
IDLE = ["drill", "--idle"]
MARK = DRILL_MARK.upper()
_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
# Windows says these when an antivirus refuses a file.
_VIRUS_ERRORS = {225, 226}

CAUGHT, MISSED, STOPPED, UNTRIED = "caught", "missed", "stopped", "untried"
WORDS = {CAUGHT: "NOTICED", MISSED: "MISSED", STOPPED: "BLOCKED", UNTRIED: "NOT TRIED"}


@dataclass(frozen=True)
class Result:
    id: str
    name: str
    outcome: str
    detail: str


class NotPossible(Exception):
    """This imitation could not be made here, so it says nothing about the protection."""


class Blocked(Exception):
    """Windows or its antivirus refused the imitation before SENTINEL X could look."""


# --- What the drill makes, and how it is removed ------------------------------------------


@dataclass
class Stage:
    folder: Path
    _programs: list[subprocess.Popen[bytes]] = field(default_factory=list)

    def start(self, command: list[str]) -> subprocess.Popen[bytes]:
        try:
            p = subprocess.Popen(  # noqa: S603  # Always a command from this file.
                command, cwd=self.folder.parent,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )  # fmt: skip
        except OSError as exc:
            raise refusal(exc) from exc
        self._programs.append(p)
        time.sleep(1)
        return p

    def program(self, name: str) -> subprocess.Popen[bytes]:
        """Start a copy of a program that only waits, under another name."""
        path = self.folder / name
        if WINDOWS:
            source, arguments = Path(sys.executable).with_name("sentinel-agent.exe"), IDLE
        else:
            # Not a copy of sleep itself, which on newer systems works only under its own name.
            source, arguments = Path("/bin/sh"), ["-c", f"sleep {IDLE_SECONDS}; :"]
        if not source.exists():
            raise NotPossible(f"{source.name} was not found, which it copies for this.")
        try:
            shutil.copy(source, path)
        except OSError as exc:
            raise refusal(exc) from exc
        return self.start([str(path), *arguments])

    def stop(self) -> None:
        for p in self._programs:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=10)
        self._programs.clear()


def ordinary_folder() -> Path:
    """Where many good programs live too. Its name is fixed, so that clean() finds it."""
    return Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir()), MARK)


def refusal(exc: OSError) -> Exception:
    if getattr(exc, "winerror", None) in _VIRUS_ERRORS:
        return Blocked("The antivirus of this computer refused it.")
    return NotPossible(f"Windows did not allow it ({exc.strerror or type(exc).__name__}).")


def entries(commands: dict[str, str] | None = None) -> list[str]:
    """Write startup entries of the drill, or without any, remove them. Returns what is there."""
    if not WINDOWS:
        return []
    import winreg

    access = winreg.KEY_READ | winreg.KEY_SET_VALUE
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, _RUN_KEY, 0, access) as key:

        def ours() -> list[str]:
            count = winreg.QueryInfoKey(key)[1]
            names = [winreg.EnumValue(key, n)[0] for n in range(count)]
            return [n for n in names if n.startswith(MARK)]

        for name, command in (commands or {}).items():
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, command)
        if commands is None:
            for name in ours():
                winreg.DeleteValue(key, name)
        return ours()


def clean() -> list[str]:
    """Remove everything of this and any interrupted drill. Returns what is still there."""
    left = []
    try:
        left += entries()
    except OSError:
        left.append("the startup entries that begin with " + MARK)
    folders = [*Path(tempfile.gettempdir()).glob(f"{DRILL_MARK}-*"), ordinary_folder()]
    for folder in folders:
        # A program that was just stopped can hold its file for a moment.
        for _ in range(20):
            shutil.rmtree(folder, ignore_errors=True)
            if not folder.exists():
                break
            time.sleep(0.25)
        else:
            left.append(str(folder))
    return left


# --- The attacks --------------------------------------------------------------------------


def judge(kind: str, items: list[dict[str, Any]], about: str) -> str | None:
    """What the rules say about one thing in a list, or None. Never what they say about others."""
    for found in gather(kind, Lists(items, [])).values():
        f = found.finding
        if about.lower() in " ".join([f.title, *(value for _, value in f.facts)]).lower():
            title = f.title.removeprefix("Drill: ")
            told = "" if f.level != ThreatLevel.UNUSUAL else " It is only listed, not announced."
            return f"It said: {title}.{told}"
    return None


def look(kind: str) -> list[dict[str, Any]]:
    """The same list, read in the same way, as in the regular checks."""
    listing = inventory.report(kind)
    if listing["status"] not in ("AVAILABLE", "LIMITED"):
        raise NotPossible(f"The list could not be read: {listing['detail']}")
    return listing["items"]


def every(kind: str) -> str:
    minutes = inventory.COLLECTORS[kind].every_seconds // 60
    return "once a minute" if minutes == 1 else f"every {minutes} minutes"


def ransomware(stage: Stage, count: int) -> str | None:
    folder = stage.folder / f"files-{count}"
    folder.mkdir()
    files = watch.made_up_files(folder, 20)
    w = watch.Watch(stage.folder / f"notes-{count}")
    chosen = w.choice.add(folder)
    w.look(datetime.now(UTC), 0)
    watch.scramble(files[:count])
    items, _ = w.look(datetime.now(UTC), 1)
    return judge(FILES, items, chosen.label)


def kept_file(stage: Stage) -> str | None:
    file = stage.folder / "keep this.txt"
    file.write_text("Made up.")
    w = watch.Watch(stage.folder / "notes-kept")
    chosen = w.choice.add(file, unchanging=True)
    w.look(datetime.now(UTC), 0)
    file.write_text("Made up, and changed.")
    # Far enough ahead that it is compared again.
    items, _ = w.look(datetime.now(UTC), watch.KEPT_SECONDS + 1)
    return judge(FILES, items, chosen.label)


def running(stage: Stage, name: str) -> str | None:
    p = stage.program(name)
    items = look("processes")
    if p.poll() is not None:
        raise NotPossible("The made-up program ended too early.")
    return judge("processes", items, str(stage.folder / name))


def short(stage: Stage) -> str | None:
    """The same disguise as in another attack, so only the time makes the difference."""
    name = f"{MARK} short.pdf.exe"
    p = stage.program(name)
    if p.poll() is not None:
        raise NotPossible("The made-up program ended too early.")
    stage.stop()
    return judge("processes", look("processes"), str(stage.folder / name))


def encoded(script: str) -> str:
    return base64.b64encode(f"{script} # {MARK}".encode("utf-16-le")).decode()


def hidden_command(stage: Stage) -> str | None:
    exe = Path(os.environ.get("SystemRoot", r"C:\Windows")).joinpath(
        "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
    )
    script = encoded(f"Start-Sleep {IDLE_SECONDS}")
    p = stage.start([str(exe), "-NoProfile", "-EncodedCommand", script])
    items = [i for i in look("processes") if i["pid"] == p.pid]
    if p.poll() is not None or not items:
        raise NotPossible("The made-up command ended too early.")
    return judge("processes", items, "powershell")


def startup(stage: Stage) -> dict[str, str | None]:
    """Four entries at once, because reading the list takes a while."""
    ordinary = ordinary_folder()
    unsigned, signed = ordinary / "update.exe", ordinary / "helper.exe"
    try:
        ordinary.mkdir(exist_ok=True)
        # This one only prints how to use it, should the computer lose power right now.
        shutil.copy(Path(sys.executable).with_name("sentinel-agent.exe"), unsigned)
        # A tool of Windows that looks for files. A copy keeps its valid signature.
        shutil.copy(Path(os.environ.get("SystemRoot", r"C:\Windows"), "System32/where.exe"), signed)
    except OSError as exc:
        raise refusal(exc) from exc
    commands = {
        "startup_temp": f'"{stage.folder / "nothing.exe"}"',
        "startup_script": f"powershell.exe -NoProfile -EncodedCommand {encoded('exit')}",
        "startup_plain": f'"{unsigned}"',
        "startup_signed": f'"{signed}"',
    }
    names = {id: f"{MARK} {id}" for id in commands}
    try:
        entries({names[id]: command for id, command in commands.items()})
        items = look("startup")
        # What was there before is known, as it is to the regular check.
        history = History()
        newcomers.learn(history, [i for i in items if i["name"] not in names.values()], "drill")
        items = newcomers.mark(history, items, "drill")
        history.close()
        if any(i.get("new") == "unchecked" for i in items):
            raise NotPossible("Windows did not answer when asked for a signature.")
    except OSError as exc:
        raise refusal(exc) from exc
    finally:
        with suppress(OSError):  # clean() tries again and reports it.
            entries()
    listed = {i["name"] for i in items}
    if missing := [n for n in names.values() if n not in listed]:
        raise NotPossible(f"Windows did not list {len(missing)} of the made-up startup entries.")
    return {id: judge("startup", items, name) for id, name in names.items()}


def _readable(path: Path) -> bool:
    try:
        path.read_bytes()
    except OSError:
        return False
    return True


def _within(seconds: float, done: Callable[[], Any]) -> Any:
    end = time.monotonic() + seconds
    while True:
        if answer := done():
            return answer
        if time.monotonic() > end:
            return None
        time.sleep(2)


def test_virus(stage: Stage) -> str | None:
    """The official test file that every antivirus knows. It is text and can do nothing."""
    state = capabilities.PROBES["defender.status"]()
    if state.data.get("realtime_enabled") is not True:
        raise NotPossible("Microsoft Defender's real-time protection is off or cannot be read.")
    # Put together here, so that no antivirus reacts to this source file.
    text = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!$H+H*"
    path = stage.folder / f"{MARK} test virus.com"
    try:
        path.write_text(text)
    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            raise NotPossible("The disk is full.") from exc
    if not _within(30, lambda: not _readable(path)):
        return None

    def told() -> str | None:
        with suppress(ProbeError):
            return judge("defender", defender.defender().items, stage.folder.name)
        return None

    if said := _within(90, told):
        return said
    raise Blocked(
        "Microsoft Defender blocked the test virus, but SENTINEL X could not read about it within "
        "90 seconds. Windows may show that only to an administrator."
    )


# id: name, what a miss means and what helps
ATTACKS = {
    "ransomware": (
        "Ransomware makes 20 files unreadable",
        "It should have been noticed, so the warning does not work here.",
    ),
    "ransomware_few": (
        "Ransomware that has reached only 5 files so far",
        "The warning comes at 10 files, because a few changed files are normal. So the first files "
        "are lost. Keep a copy of important files on a drive that is not plugged in.",
    ),
    "kept_file": (
        "Somebody changes a file that you asked to keep unchanged",
        "It should have been noticed, so this check does not work here.",
    ),
    "disguise": (
        "A program disguised as a PDF",
        "It should have been noticed, so this rule does not work here.",
    ),
    "imitation": (
        "A program that pretends to be a part of Windows",
        "It should have been noticed, so this rule does not work here.",
    ),
    "short": (
        "The same disguised program, gone again after a second",
        "Programs are checked once a minute. What ends before that is not seen. Microsoft Defender "
        "looks at each program when it starts.",
    ),
    "hidden_command": (
        "A PowerShell command that hides what it does",
        "SENTINEL X sees that PowerShell runs, but does not read the commands of running programs, "
        "because they often contain passwords.",
    ),
    "startup_temp": (
        "A program that starts with Windows from the temporary folder",
        "It should have been noticed, so this rule does not work here.",
    ),
    "startup_script": (
        "A hidden script that starts with Windows",
        "It should have been noticed, so this rule does not work here.",
    ),
    "startup_plain": (
        "A new program that starts with Windows from an ordinary-looking folder",
        "It should have been noticed, so this rule does not work here.",
    ),
    "startup_signed": (
        "The same with a program that has a valid signature",
        "A valid signature counts as ordinary. Otherwise every program you install would warn you. "
        "Malware with a stolen signature, or hidden in a signed program, gets past this.",
    ),
    "virus": (
        "The official test virus",
        "Microsoft Defender did not react within 30 seconds. Open Windows Security and check that "
        "its protection is on.",
    ),
}  # fmt: skip
# What would be noticed only at the next regular look.
_KIND = {
    "disguise": "processes", "imitation": "processes", "startup_temp": "startup",
    "startup_script": "startup", "startup_plain": "startup", "virus": "defender",
}  # fmt: skip
_NEVER = {
    "password": (
        "Somebody guesses your password",
        "Real wrong passwords could lock your account.",
    ),
    "door": (
        "A program opens a door to the network",
        "The drill would have to really open one.",
    ),
    "spy": (
        "A program secretly uses the camera or microphone",
        "The drill would have to use yours.",
    ),
    "protection_off": (
        "Malware switches off your antivirus or firewall",
        "The drill never weakens your protection, not even for a moment.",
    ),
}


def attempt(id: str, imitate: Callable[[], str | None]) -> Result:
    name, missed = ATTACKS[id]
    try:
        said = imitate()
    except NotPossible as exc:
        return Result(id, name, UNTRIED, str(exc))
    except Blocked as exc:
        return Result(id, name, STOPPED, str(exc))
    except Exception as exc:
        log.exception("the imitation %s failed", id)
        return Result(id, name, UNTRIED, f"The drill itself failed here ({type(exc).__name__}).")
    if said is None:
        return Result(id, name, MISSED, missed)
    if id in _KIND:
        said += f" The regular check for this comes {every(_KIND[id])}."
    return Result(id, name, CAUGHT, said)


def _attack(stage: Stage, show: Callable[[Result], None], virus: bool) -> list[Result]:
    out: list[Result] = []

    def add(result: Result) -> None:
        out.append(result)
        show(result)

    def only_windows(imitate: Callable[[], str | None]) -> Callable[[], str | None]:
        def guarded() -> str | None:
            if not WINDOWS:
                raise NotPossible("This attack exists only on Windows.")
            return imitate()

        return guarded

    add(attempt("ransomware", lambda: ransomware(stage, 20)))
    add(attempt("ransomware_few", lambda: ransomware(stage, 5)))
    add(attempt("kept_file", lambda: kept_file(stage)))
    add(attempt("disguise", lambda: running(stage, f"{MARK} invoice.pdf.exe")))
    add(attempt("imitation", only_windows(lambda: running(stage, "svchost.exe"))))
    stage.stop()
    add(attempt("short", lambda: short(stage)))
    add(attempt("hidden_command", only_windows(lambda: hidden_command(stage))))
    stage.stop()

    said: dict[str, str | None] = {}
    problem: Exception | None = None
    if WINDOWS:
        try:
            said = startup(stage)
        except Exception as exc:
            problem = exc

    def entry(id: str) -> Callable[[], str | None]:
        def answer() -> str | None:
            if problem:
                raise problem
            return said[id]

        return only_windows(answer)

    for id in ("startup_temp", "startup_script", "startup_plain", "startup_signed"):
        add(attempt(id, entry(id)))
    if virus:
        add(attempt("virus", only_windows(lambda: test_virus(stage))))
    else:
        text = "Start the drill with --virus for this. Defender then shows a warning of its own."
        add(Result("virus", ATTACKS["virus"][0], UNTRIED, text))
    for id, (name, why) in _NEVER.items():
        add(Result(id, name, UNTRIED, why))
    return out


# --- The whole drill, and its result --------------------------------------------------------


def _warnings(folder: Path) -> list[str]:
    """Why a real attack could pass here although the drill was noticed."""
    out = []
    if not Instance(folder).holder():
        out.append("SENTINEL X was not running, so nobody would have warned you of a real attack.")
    if not any(not c.unchanging for c in watch.Choice(folder).all()):
        out.append(
            "No folder of yours is watched, so real ransomware would not be noticed. Turn it on "
            "with: sentinel-agent watch on"
        )
    try:
        if WINDOWS and (reason := alerts.turned_off()):
            out.append(f"Warnings would not appear on the screen. {reason}")
    except ProbeError as exc:
        out.append(f"Whether Windows shows warnings on the screen could not be checked ({exc}).")
    return out


def run(folder: Path, show: Callable[[Result], None], virus: bool = False) -> dict[str, Any]:
    folder.mkdir(parents=True, exist_ok=True)
    lock = os.open(folder / "drill.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if not try_lock(lock):
            raise ValueError("A drill is already running in another window.")
        warnings = _warnings(folder)
        clean()  # What a drill left that was interrupted, for example by a power cut.
        # Resolved, because Windows can shorten the temporary folder to something like RUNNER~1.
        stage = Stage(Path(tempfile.mkdtemp(prefix=f"{DRILL_MARK}-")).resolve())
        try:
            results = _attack(stage, show, virus)
        finally:
            stage.stop()
            left = clean()
    finally:
        os.close(lock)
    report = {
        "at": datetime.now(UTC).isoformat(), "results": [asdict(r) for r in results],
        "warnings": warnings, "left": left,
    }  # fmt: skip
    Store._write(folder / LAST, json.dumps(report).encode())
    return report


def summary(report: dict[str, Any]) -> str:
    count = {o: sum(r["outcome"] == o for r in report["results"]) for o in WORDS}
    tried = count[CAUGHT] + count[MISSED] + count[STOPPED]
    blocked = f", {count[STOPPED]} blocked by Windows" if count[STOPPED] else ""
    return (
        f"{count[CAUGHT]} of {tried} imitated attacks noticed{blocked}, {count[MISSED]} missed. "
        f"{count[UNTRIED]} not tried."
    )


def _path() -> Path:
    return (watch.current or watch.Watch()).dir / LAST


def revision() -> int:
    """Changes with every drill, so that the dashboard hears of it soon."""
    try:
        return _path().stat().st_mtime_ns
    except OSError:
        return 0


def last() -> capabilities.Result:
    try:
        report = json.loads(_path().read_bytes())
        return capabilities.Result("AVAILABLE", summary(report), report)
    except FileNotFoundError:
        return capabilities.Result("NOT_TESTED", "No attack drill has run on this computer yet.")
    except (OSError, ValueError, KeyError, TypeError):
        return capabilities.Result("NOT_TESTED", "The result of the last drill cannot be read.")
