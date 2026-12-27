"""Notices PowerShell commands that were made unreadable, while they run.

Command lines often hold passwords, so this reads only those of PowerShell, only in memory, and
only to answer two questions: is the command encoded, and does it do what malware does? The command
itself is never stored, logged, shown or sent.
"""

import base64
import binascii
import hashlib
import re
from collections.abc import Iterable
from typing import Any

import psutil
from sentinel_core.events import DRILL_MARK

from .listing import Item

_POWERSHELL = {"powershell.exe", "pwsh.exe", "powershell", "pwsh"}
# PowerShell takes every one of these for a minus sign.
_DASHES = "-/\u2013\u2014\u2015"

_FETCH = (
    r"download(?:string|file|data)|invoke-(?:webrequest|restmethod)|\b(?:iwr|irm|curl|wget)\b"
    r"|net\.webclient|start-bitstransfer"
)
_RUN = (
    r"\biex\b|invoke-expression|scriptblock\]::create|\bstart-process\b|assembly\]::load\("
    r"|\brundll32\b|\bregsvr32\b"
)
# All parts of one entry must be found. Kept short and general, so that no antivirus takes this file
# for the malware that it describes.
_SIGNS: list[tuple[str, tuple[re.Pattern[str], ...]]] = [
    (sign, tuple(re.compile(p) for p in parts))
    for sign, parts in {
        "It loads something from the network and runs it.": (_FETCH, _RUN),
        "It unpacks hidden code and runs it.": (r"frombase64string|io\.compression", _RUN),
        "It changes or gets around the antivirus.": (r"\bamsi|(?:set|add)-mppreference",),
        "It deletes backups or records.": (
            r"delete\s+shadows|win32_shadowcopy|clear-eventlog|wevtutil(?:\.exe)?\s+cl\b",
        ),
        "It takes commands over the network.": (r"sockets\.tcpclient", r"getstream", _RUN),
        "It writes into the memory of programs.": (r"virtualalloc|writeprocessmemory",),
    }.items()
]


def encoded(arguments: Iterable[str]) -> str | None:
    """What PowerShell was told to decode and run, or None. Reads parameters as PowerShell does."""
    wants_value = False
    for a in arguments:
        if wants_value:
            return a
        if not a or a[0] not in _DASHES:
            # The value of another parameter, or already the command itself.
            continue
        name = a[1:].lower()
        if name and ("encodedcommand".startswith(name) or name == "ec"):
            wants_value = True
        elif name and ("command".startswith(name) or "file".startswith(name)):
            return None  # All that follows belongs to the command or script.
    return None


def decode(value: str) -> str | None:
    try:
        raw = base64.b64decode(value, validate=True)
        return raw.decode("utf-16-le") if raw else None
    except (binascii.Error, ValueError):
        return None


def signs(command: str) -> list[str]:
    """What in a decoded command is typical of malware."""
    # Usual ways to break up a word: i`ex, 'down'+'load'.
    text = re.sub(r"`|['\"]\s*\+\s*['\"]", "", command.lower())
    return [sign for sign, parts in _SIGNS if all(p.search(text) for p in parts)]


def _look(i: Item) -> dict[str, Any] | None:
    try:
        p = psutil.Process(i["pid"])
        # The number may belong to another program by now.
        if f"{p.pid}:{int(p.create_time())}" != i["key"]:
            return None
        value = encoded(p.cmdline()[1:])
        if value is None:
            return None
        parent = p.parent()
    except (psutil.Error, OSError):
        return None
    try:
        by, by_path = (parent.name(), parent.exe()) if parent else (None, None)
    except (psutil.Error, OSError):
        by, by_path = None, None
    command = decode(value)
    return {
        "signs": signs(command or ""),
        "by": by,
        "by_path": by_path,
        # Tells two commands apart without keeping them.
        "digest": hashlib.sha256(value.encode()).hexdigest()[:16],
        "drill": DRILL_MARK in (command or "").lower(),
    }


def mark(items: list[Item]) -> list[Item]:
    """Copies of the items, in which PowerShell with an encoded command says what was noticed."""
    return [
        {**i, "encoded": found} if i["name"].lower() in _POWERSHELL and (found := _look(i)) else i
        for i in items
    ]
