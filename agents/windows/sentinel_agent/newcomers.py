"""Notices what begins to start with Windows, and tells ordinary programs from the rest.

Many good programs start from a folder in your account, so the place alone says little. A warning
needs three things: the entry is new, its program is where any program can write, and it carries no
valid signature. The first list is the starting point, so nothing already there causes one.
"""

import logging
import ntpath
import os
import re
import sys
from typing import Any

from sentinel_core.rules import plain

from .capabilities import ProbeError, powershell
from .history import History
from .listing import Item
from .privacy import identity

log = logging.getLogger("sentinel.newcomers")

_FILE = re.compile(
    r"(?:[a-z]:|\\\\[^\\\"]+)\\[^\":;|<>*?]*?"
    r"\.(?:exe|com|scr|dll|cpl|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|py|pyw|jar|msi|ahk|lnk)"
    r"(?=[\"',;\s]|$)",
    re.IGNORECASE,
)
# Only an administrator can write there, except in the three folders named last.
_GUARDED = re.compile(
    r"c:\\(?:program files(?: \(x86\))?|progra~[12]|windows(?!\\(?:temp|tasks|tracing)\\))\\"
)
# They run whatever they are told to, so their own signature says nothing about it.
_INTERPRETER = re.compile(r"\\(?:pythonw?|py|node|deno|bun|ruby|perl|php|javaw?)[\d.]*\.exe$")

_SIGNATURES = r"""
$paths = $env:SENTINEL_ARGUMENT | ConvertFrom-Json
$out = @(foreach ($p in $paths) {
  try {
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { 'missing' }
    else { [string](Get-AuthenticodeSignature -LiteralPath $p).Status }
  } catch { 'unknown' }
})
ConvertTo-Json -Compress $out
"""


def signatures(paths: list[str]) -> list[str]:
    """What Windows says about each file: valid, unsigned, missing or unknown."""
    answers = powershell(_SIGNATURES, paths)
    # Files of a kind that cannot be signed give UnknownError.
    return [
        "valid" if a == "Valid" else a if a in ("missing", "unknown") else "unsigned"
        for a in answers
    ]


def files(command: str) -> list[str]:
    """Programs and scripts in a command that lie where any program can write."""
    # Without normpath, C:\Windows\..\Users would pass as Windows.
    found = [ntpath.normpath(f) for f in _FILE.findall(os.path.expandvars(command))]
    return [f for f in dict.fromkeys(found) if not _GUARDED.match(plain(f))]


def ours(command: str) -> bool:
    """The entries that `icon.sh` and `autostart on` make, for this very installation."""
    program = str(sys.prefix).lower() + "\\"
    text = command.lower().replace('"', "")
    return text.startswith(program) and " -m sentinel_" in text


def standing(command: str) -> tuple[str, str] | None:
    """Why a new entry deserves a look, and the file it is about. None when it looks ordinary."""
    outside = files(command)
    if not outside or ours(command):
        return None
    for path in outside:
        # Asking about a file on another computer would sign in there.
        if path.startswith("\\\\"):
            return "network", path
    try:
        answers = dict(zip(outside, signatures(outside), strict=True))
    except ProbeError as exc:
        log.warning("a signature could not be checked: %s", exc)
        return "unchecked", outside[0]
    # A shortcut that Windows could not follow. Shortcuts are never signed.
    answers |= {p: "unknown" for p in outside if p.lower().endswith(".lnk")}
    for wanted in ("unsigned", "missing", "unknown"):
        for path, answer in answers.items():
            if answer == wanted:
                return wanted, path
    if len(outside) == 1 and _INTERPRETER.search(outside[0].lower()):
        return "interpreter", outside[0]
    return None


def _program(i: Item) -> str:
    """The same after an update, and the same for a second entry with the same command."""
    return identity(plain(i["command"]))


def mark(history: History, items: list[Item], scope: str) -> list[Item]:
    """Copies of the items, in which new ones that deserve a look say why.

    Call `learn` once they are judged, so that a crash in between loses nothing.
    """
    known = history.known_startup()
    out = []
    for i in items:
        # An administrator sees more tasks. The first time they are a starting point as well.
        first = not known["scopes"] or (i["source"] == "task" and scope not in known["scopes"])
        new: tuple[str, str] | None = None
        if not first and i["command"] and i["enabled"] is not False:
            new = None if _program(i) in known["programs"] else standing(i["command"])
        out.append({**i, "new": new[0], "new_file": new[1]} if new else i)
    return out


def learn(history: History, items: list[Item], scope: str) -> None:
    """Not learned is what is switched off, so it is news when somebody switches it on, and what
    Windows did not answer about, so that the next look tries again."""
    first = scope not in history.known_startup()["scopes"]
    seen: list[Any] = [
        _program(i)
        for i in items
        if i["command"] and (first or i["enabled"] is not False) and i.get("new") != "unchecked"
    ]
    history.learn_startup(scope, seen)
