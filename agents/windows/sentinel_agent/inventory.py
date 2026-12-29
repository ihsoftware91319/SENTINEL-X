"""Lists of what is on this computer: processes, services, startup items, software, connections.

Collectors only read. Process command lines are never collected, because they often hold passwords.
shells.py looks at those of PowerShell and keeps none. Service and startup commands are needed to
judge them, so secrets there are masked.
"""

import json
import logging
import re
import socket
import subprocess
import sys
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import psutil

from .capabilities import ProbeError, is_elevated, powershell
from .defender import defender
from .firewall import firewall
from .hardware import hardware
from .listing import Item, Listing, text
from .names import names
from .neighbors import neighbors
from .privacy import privacy
from .security_log import security_log

log = logging.getLogger("sentinel.inventory")

MAX_ITEMS = 3000
# The backend refuses bodies above 512 KB. This leaves room for the envelope.
MAX_BYTES = 450_000

_NAME = r"[\w-]*(?:password|passwd|pwd|secret|token|api[-_]?key|credential)[\w-]*"
_VALUE = r"(\"[^\"]*\"|'[^']*'|\S+)"
# "name=value" and "name: value" anywhere, but "name value" only after a dash or slash. Without
# that rule "C:\Program Files\Password Manager\app.exe" would lose half its path.
_SECRET = re.compile(rf"(?i)({_NAME}\"?\s*[=:]\s*|(?<!\S)[-/]{{1,2}}{_NAME}\s+){_VALUE}")
_SESSION_SUFFIX = re.compile(r"^(.+)_([0-9a-f]{4,16})$")


def redact(command: Any) -> str | None:
    """Mask values that follow a secret-looking name, before anything leaves this computer."""
    clean = text(command, 4000)
    return _SECRET.sub(r"\1***", clean)[:500] if clean else None


def processes() -> Listing:
    items = []
    for p in psutil.process_iter(["pid", "name", "exe", "username", "create_time", "memory_info"]):
        i = p.info
        started = i["create_time"]
        items.append(
            {
                # Process ids are reused, so the start time is part of the identity.
                "key": f"{i['pid']}:{int(started or 0)}",
                "name": text(i["name"], 200) or f"Process {i['pid']}",
                "pid": i["pid"],
                "path": text(i["exe"]),
                "user": text(i["username"], 200),
                "started_at": datetime.fromtimestamp(started, UTC).isoformat() if started else None,
                "memory_bytes": i["memory_info"].rss if i["memory_info"] else None,
            }
        )
    hidden = sum(1 for i in items if i["path"] is None)
    if hidden:
        detail = f"{len(items)} running. The system hides the file path of {hidden}."
        return Listing(items, detail, "LIMITED")
    return Listing(items, f"{len(items)} running.")


def connections() -> Listing:
    names = {p.pid: p.info["name"] for p in psutil.process_iter(["name"])}
    items, unowned = {}, 0
    for c in psutil.net_connections("inet"):
        protocol = "tcp" if c.type == socket.SOCK_STREAM else "udp"
        # Windows lists closing connections under process 0, which does not own them.
        pid = c.pid or None
        unowned += pid is None
        remote = c.raddr or (None, None)
        key = f"{protocol}|{c.laddr[0]}|{c.laddr[1]}|{remote[0]}|{remote[1]}|{pid}"
        items[key] = {
            "key": key,
            "protocol": protocol,
            "local_address": c.laddr[0],
            "local_port": c.laddr[1],
            "remote_address": remote[0],
            "remote_port": remote[1],
            "state": None if c.status == psutil.CONN_NONE else c.status.lower(),
            "pid": pid,
            "process": text(names.get(pid), 200) if pid else None,
        }
    if unowned:
        detail = f"{len(items)} open. {unowned} could not be linked to a program."
        return Listing(list(items.values()), detail, "LIMITED")
    return Listing(list(items.values()), f"{len(items)} open.")


def session_suffixes(names: Iterable[str]) -> set[str]:
    """Windows adds one random suffix per sign-in to a whole group of per-user services."""
    found = Counter(m[2] for n in names if (m := _SESSION_SUFFIX.match(n)))
    return {suffix for suffix, count in found.items() if count >= 3}


def stable_name(name: str, suffixes: set[str]) -> str:
    """The same per-user service must not look new after every sign-in."""
    match = _SESSION_SUFFIX.match(name)
    return match[1] if match and match[2] in suffixes else name


def _ask(fn: Callable[[], Any]) -> Any:
    """One protected service must not hide the others."""
    try:
        return fn()
    except (psutil.Error, OSError):
        return None


def services() -> Listing:
    found = list(psutil.win_service_iter())
    suffixes = session_suffixes(s.name() for s in found)
    items = {}
    for s in found:
        name = stable_name(s.name(), suffixes)
        items[name.lower()] = {
            "key": name.lower(),
            "name": text(name, 200),
            "display_name": text(_ask(s.display_name), 200),
            "state": text(_ask(s.status), 40),
            "start_type": text(_ask(s.start_type), 40),
            "path": redact(_ask(s.binpath)),
            "account": text(_ask(s.username), 200),
        }
    return Listing(list(items.values()), f"{len(items)} services.")


# For the Startup folder Windows names only the file in it, which is usually a shortcut.
_STARTUP = r"""
$shell = New-Object -ComObject WScript.Shell
$folders = @{
  'Startup'=[Environment]::GetFolderPath('Startup')
  'Common Startup'=[Environment]::GetFolderPath('CommonStartup')
}
function Resolve-Command($command, $folder) {
  if (-not $folder -or $command -match '[\\/:]') { return $command }
  $path = Join-Path $folder $command
  if (-not (Test-Path -LiteralPath $path)) { return $command }
  if ($command -like '*.lnk') {
    try { $l = $shell.CreateShortcut($path) } catch { return $path }
    if ($l.TargetPath) { return ('"' + $l.TargetPath + '" ' + $l.Arguments).Trim() }
  }
  return $path
}
$run = @(Get-CimInstance Win32_StartupCommand | ForEach-Object {
  @{source='run'; name=$_.Name; location=$_.Location;
    command=(Resolve-Command ([string]$_.Command) $folders[[string]$_.Location]);
    user=$_.User; enabled=$null}
})
$tasks = @(Get-ScheduledTask | ForEach-Object {
  $commands = @($_.Actions | ForEach-Object {
    if ($_.Execute) { ([string]$_.Execute + ' ' + [string]$_.Arguments).Trim() }
    elseif ($_.ClassId) { 'COM handler ' + $_.ClassId }
  })
  $user = $_.Principal.UserId
  if (-not $user) { $user = $_.Principal.GroupId }
  @{source='task'; name=$_.TaskName; location=$_.TaskPath; command=($commands -join '; ');
    user=$user; enabled=([string]$_.State -ne 'Disabled')}
})
ConvertTo-Json -Compress -Depth 3 @($run + $tasks)
"""


def startup_items(rows: list[dict[str, Any]]) -> list[Item]:
    items = {}
    for r in rows:
        name, location = text(r["name"], 200) or "Unnamed", text(r["location"])
        # Two accounts can have a registry entry of the same name. A task path is unique.
        owner = text(r["user"], 200)
        parts = [r["source"], location or "", name] + (
            [owner or ""] if r["source"] == "run" else []
        )
        key = "|".join(parts).lower()[:700]
        items[key] = {
            "key": key,
            "name": name,
            "source": r["source"],
            "location": location,
            "command": redact(r["command"]),
            "user": owner,
            "enabled": r["enabled"],
        }
    return list(items.values())


def startup() -> Listing:
    items = startup_items(powershell(_STARTUP) or [])
    tasks = sum(1 for i in items if i["source"] == "task")
    detail = f"{len(items) - tasks} startup entries and {tasks} scheduled tasks."
    if is_elevated():
        return Listing(items, detail)
    return Listing(items, detail + " Tasks of other accounts may be hidden.", "LIMITED")


def software() -> Listing:
    import winreg

    base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"

    def value(key: Any, name: str) -> str | None:
        try:
            return text(winreg.QueryValueEx(key, name)[0], 200)
        except OSError:
            return None

    items = []
    for label, hive, view in (
        ("machine", winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
        ("machine32", winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
        ("user", winreg.HKEY_CURRENT_USER, 0),
    ):
        try:
            root = winreg.OpenKey(hive, base, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with root:
            for index in range(winreg.QueryInfoKey(root)[0]):
                try:
                    sub = winreg.EnumKey(root, index)
                    with winreg.OpenKey(root, sub) as entry:
                        # Entries without a name are parts of another program.
                        if name := value(entry, "DisplayName"):
                            items.append(
                                {
                                    "key": f"{label}|{sub}".lower()[:700],
                                    "name": name,
                                    "version": value(entry, "DisplayVersion"),
                                    "publisher": value(entry, "Publisher"),
                                }
                            )
                except OSError:
                    continue
    return Listing(items, f"{len(items)} installed programs. Store apps are not included.")


@dataclass(frozen=True)
class Collector:
    collect: Callable[[], Listing]
    every_seconds: int
    windows_only: bool = False
    # Private, so it is read only while the owner has it switched on in the dashboard.
    optional: bool = False


COLLECTORS: dict[str, Collector] = {
    "processes": Collector(processes, 60),
    "connections": Collector(connections, 60),
    "services": Collector(services, 300, windows_only=True),
    "startup": Collector(startup, 900, windows_only=True),
    "software": Collector(software, 3600, windows_only=True),
    "security_log": Collector(security_log, 300, windows_only=True),
    "defender": Collector(defender, 300, windows_only=True),
    "firewall": Collector(firewall, 900, windows_only=True),
    "privacy": Collector(privacy, 60, windows_only=True),
    "hardware": Collector(hardware, 6 * 3600),
    "names": Collector(names, 60, windows_only=True, optional=True),
    "neighbors": Collector(neighbors, 300, optional=True),
}


def fit(items: list[Item]) -> tuple[list[Item], bool]:
    """Keep what fits in one report, in a stable order, and say whether anything was left out."""
    items = sorted(items, key=lambda i: i["key"])
    kept, size = [], 0
    for item in items[:MAX_ITEMS]:
        size += len(json.dumps(item, separators=(",", ":"))) + 1
        if size > MAX_BYTES:
            break
        kept.append(item)
    return kept, len(kept) < len(items)


def report(kind: str) -> dict[str, Any]:
    """The body to send for one list. A failure is reported as a failure, never as an empty list."""
    collector = COLLECTORS[kind]
    if collector.windows_only and sys.platform != "win32":
        failed = ("NOT_TESTED", "This list exists only for Windows.")
    else:
        try:
            listing = collector.collect()
        except psutil.AccessDenied:
            failed = ("PERMISSION_REQUIRED", "The operating system denied access.")
        except (ProbeError, subprocess.SubprocessError) as exc:
            failed = ("NOT_TESTED", f"The list could not be read: {exc}"[:500])
        except Exception as exc:
            log.exception("collecting %s failed", kind)
            failed = ("NOT_TESTED", f"The list could not be read: {type(exc).__name__}")
        else:
            items, truncated = fit(listing.items)
            return {
                "kind": kind, "status": listing.status, "detail": listing.detail,
                "scope": listing.scope, "truncated": truncated, "items": items,
            }  # fmt: skip
    return {
        "kind": kind, "status": failed[0], "detail": failed[1],
        "scope": "none", "truncated": False, "items": [],
    }  # fmt: skip
