"""Which programs may use the camera, the microphone and the location, and when they last did.

Windows keeps this record itself, for its own Settings pages. This only reads it. It never touches
the camera or the microphone, and nothing is recorded or listened to.

The record has limits that are passed on with the list: Windows keeps only the latest use of each
program, and a program that brings its own driver can stay out of it.
"""

import re
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import psutil

from .capabilities import ProbeError
from .listing import Item, Listing, text

STORE = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
_POLICIES = r"SOFTWARE\Policies\Microsoft\Windows\AppPrivacy"
# What Windows calls it, and what its group policy is called.
RESOURCES = {
    "camera": ("webcam", "LetAppsAccessCamera"),
    "microphone": ("microphone", "LetAppsAccessMicrophone"),
    "location": ("location", "LetAppsAccessLocation"),
}
_ACCESS = {"allow": "allowed", "deny": "denied", "prompt": "ask"}
_LIMITS = (
    "Windows keeps only the latest use of each program, and may not see a program that brings its "
    "own driver."
)


@dataclass(frozen=True)
class Entry:
    """One program in the record. Its name is a path with # for \\, or the name of a package."""

    name: str
    access: str | None
    start: int | None
    stop: int | None


@dataclass(frozen=True)
class Record:
    """What one hive says about one resource."""

    access: str | None = None
    desktop: str | None = None
    store_apps: list[Entry] = field(default_factory=list)
    programs: list[Entry] = field(default_factory=list)


@dataclass(frozen=True)
class Consent:
    computer: dict[str, Record]
    account: dict[str, Record]
    # Resources for which a policy decides about store apps, whatever the switches say.
    policies: list[str] = field(default_factory=list)


def read_consent(base: str = STORE) -> Consent:
    """Needs no administrator rights."""
    if sys.platform != "win32":
        raise ProbeError("only Windows keeps this record")
    import winreg

    def value(key: Any, name: str, kind: type) -> Any:
        try:
            found = winreg.QueryValueEx(key, name)[0]
        except OSError:
            return None
        return found if isinstance(found, kind) else None

    def children(key: Any) -> Iterator[tuple[str, Any]]:
        for index in range(winreg.QueryInfoKey(key)[0]):
            try:
                name = winreg.EnumKey(key, index)
                with winreg.OpenKey(key, name) as child:
                    yield name, child
            except OSError:
                continue  # Removed meanwhile, or protected.

    def entry(name: str, key: Any) -> Entry:
        return Entry(
            name, value(key, "Value", str), value(key, "LastUsedTimeStart", int),
            value(key, "LastUsedTimeStop", int),
        )  # fmt: skip

    def records(hive: Any) -> dict[str, Record]:
        out = {}
        for resource, (name, _) in RESOURCES.items():
            path = rf"{base}\{name}"
            try:
                root = winreg.OpenKey(hive, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
            except FileNotFoundError:
                continue
            with root:
                desktop, apps, programs = None, [], []
                for child_name, child in children(root):
                    if child_name.lower() == "nonpackaged":
                        desktop = value(child, "Value", str)
                        programs = [entry(n, k) for n, k in children(child)]
                    else:
                        apps.append(entry(child_name, child))
                out[resource] = Record(value(root, "Value", str), desktop, apps, programs)
        return out

    policies = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _POLICIES) as key:
            # 1 and 2 force it on and off. 0 leaves it to the user.
            policies = [r for r, (_, name) in RESOURCES.items() if value(key, name, int) in (1, 2)]
    except OSError:
        pass
    computer, account = records(winreg.HKEY_LOCAL_MACHINE), records(winreg.HKEY_CURRENT_USER)
    return Consent(computer, account, policies)


def moment(filetime: int | None) -> datetime | None:
    """Windows counts steps of 100 ns since 1601. Zero means never, or not ended."""
    if not filetime or filetime < 0:
        return None
    try:
        return datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=filetime // 10)
    except OverflowError:
        return None


_VERSION = re.compile(r"(?<=\\)[^\\]*?\d+(?:\.\d+)+[^\\]*(?=\\)")


def identity(path: str) -> str:
    """The same after an update, which for many programs means a new folder such as app-1.0.9."""
    return _VERSION.sub("*", path.lower())


def running() -> list[tuple[str, str, float]]:
    """Name, path and start of everything that runs."""
    return [
        ((p.info["name"] or "").lower(), (p.info["exe"] or "").lower(), p.info["create_time"] or 0)
        for p in psutil.process_iter(["name", "exe", "create_time"])
    ]


def still_open(e: Entry, packaged: bool, processes: list[tuple[str, str, float]]) -> bool:
    """Windows writes no end when a program crashes or the computer loses power. So a use counts as
    going on only while the program that began it still runs."""
    began = moment(e.start)
    if began is None or e.stop != 0:
        return False
    wanted = e.name.lower()
    # Name_publisher, while the folder is called Name_version_processor__publisher.
    package, _, publisher = wanted.rpartition("_")
    for name, path, started in processes:
        if started > began.timestamp() + 5:
            continue
        if packaged:
            folders = path.split("\\")
            if wanted in folders or any(
                f.startswith(f"{package}_") and f.endswith(f"_{publisher}") for f in folders
            ):
                return True
        elif path.replace("\\", "#") == wanted or (not path and name == wanted.split("#")[-1]):
            return True
    return False


def summarize(consent: Consent, processes: list[tuple[str, str, float]]) -> list[Item]:
    items: dict[str, Item] = {}

    def add(
        resource: str, entry: str, key: str, name: str, access: str | None, **more: Any
    ) -> None:
        item = {
            "key": f"{resource}|{entry}|{key}"[:700], "resource": resource, "entry": entry,
            "name": name, "path": None, "access": _ACCESS.get((access or "").lower()),
            "last_start": None, "last_stop": None, "in_use": False, "first_use_at": None, **more,
        }  # fmt: skip
        old = items.get(item["key"])
        # The computer's and the account's record, or two versions of a program: the latest use.
        if old and (old["last_start"] or "") > (item["last_start"] or ""):
            old["access"] = item["access"] or old["access"]
            return
        if old:
            item["access"] = item["access"] or old["access"]
        items[item["key"]] = item

    for resource in RESOURCES:
        computer, account = consent.computer.get(resource), consent.account.get(resource)
        what = resource.capitalize()
        if computer:
            add(resource, "switch", "computer", f"{what} on this computer", computer.access)
        if account:
            add(resource, "switch", "account", f"{what} for apps", account.access)
            add(resource, "switch", "desktop", f"{what} for desktop programs", account.desktop)
        for record in (computer, account):
            if record is None:
                continue
            for packaged, entries in ((True, record.store_apps), (False, record.programs)):
                for e in entries:
                    began, ended = moment(e.start), moment(e.stop)
                    if ended and began and ended < began:
                        ended = None
                    path = None if packaged else text(e.name.replace("#", "\\"))
                    short = (path or "").split("\\")[-1] or e.name.rpartition("_")[0] or e.name
                    add(
                        resource, "store" if packaged else "desktop",
                        e.name.lower() if packaged else identity(path or e.name),
                        text(short, 200) or "Unnamed", e.access, path=path,
                        last_start=began.isoformat(timespec="microseconds") if began else None,
                        last_stop=ended.isoformat(timespec="microseconds") if ended else None,
                        in_use=still_open(e, packaged, processes),
                    )  # fmt: skip
    return list(items.values())


def privacy() -> Listing:
    consent = read_consent()
    if not consent.account and not consent.computer:
        detail = "This version of Windows keeps no record of camera, microphone and location use."
        return Listing([], detail, "UNAVAILABLE")
    records = [*consent.computer.values(), *consent.account.values()]
    unfinished = any(e.start and e.stop == 0 for r in records for e in (*r.store_apps, *r.programs))
    items = summarize(consent, running() if unfinished else [])
    used = {i["key"].split("|", 1)[1] for i in items if i["last_start"]}
    detail = f"{len(used)} {'program has' if len(used) == 1 else 'programs have'} a recorded use."
    if consent.policies:
        detail += f" A Windows policy decides for store apps: {', '.join(consent.policies)}."
    return Listing(items, f"{detail} {_LIMITS}", "LIMITED")
