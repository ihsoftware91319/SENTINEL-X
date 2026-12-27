"""Fixed detection rules. They read lists an agent reported and return what deserves a look.

Rules are plain functions: no database, network or shell access. They judge behaviour, such as where
a program runs from. An address is never a reason by itself, and neither is the country it is in.
The one exception is an address that a threat database you turned on lists as malicious.
"""

import ipaddress
import re
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from .kinds import EvidenceClass, InventoryKind, ThreatLevel

Item = dict[str, Any]
OBSERVED, INFERRED = EvidenceClass.REAL_OBSERVATION, EvidenceClass.INFERRED
SUSPICIOUS, UNUSUAL = ThreatLevel.SUSPICIOUS, ThreatLevel.UNUSUAL
MALICIOUS = ThreatLevel.MALICIOUS


@dataclass(frozen=True)
class Finding:
    level: ThreatLevel
    # REAL_OBSERVATION when the title only repeats what was reported, INFERRED when it concludes.
    evidence: EvidenceClass
    title: str
    reason: str
    action: str
    facts: list[tuple[str, str]]
    # What makes this the same finding next time. A different command is a different finding.
    identity: tuple[str, ...]
    # Collected across repeats, such as the addresses a program contacted.
    seen: str | None = None
    # When it happened, if the report says so. Otherwise the time of the report is used.
    first_at: datetime | None = None
    last_at: datetime | None = None
    # The file, address or account it is about. Events that share one belong together.
    subjects: tuple[str, ...] = ()


@dataclass(frozen=True)
class Lists:
    """The list that just arrived, plus what is known at that moment."""

    items: list[Item]
    processes: list[Item]
    # Addresses that threat databases list as malicious, with what each database says.
    listed: dict[str, list[tuple[str, str]]] = field(default_factory=dict)


Check = Callable[[Lists], Iterator[Finding]]


@dataclass(frozen=True)
class Rule:
    id: str
    kinds: tuple[str, ...]
    name: str
    check: Check


RULES: list[Rule] = []

# Not a list that is sent: the state of Defender and the firewall, judged only on the computer.
PROTECTION = "protection"
# Not a list that is sent either: counts from the files the owner chose to watch. The names of the
# files are left out here, because what a rule says also reaches the dashboard.
FILES = "files"
# The one rule that is only unusual and still shows a notification.
FIRST_USE = "privacy.first_use"


def rule(id: str, name: str, *kinds: str) -> Callable[[Check], Check]:
    def register(fn: Check) -> Check:
        RULES.append(Rule(id, kinds, name, fn))
        return fn

    return register


# --- Reading Windows commands and paths ---------------------------------------------------

_VARIABLES = {
    "%systemroot%": r"c:\windows",
    "%windir%": r"c:\windows",
    "%programfiles%": r"c:\program files",
    "%programfiles(x86)%": r"c:\program files (x86)",
    "%programdata%": r"c:\programdata",
    "%allusersprofile%": r"c:\programdata",
    "%public%": r"c:\users\public",
    "%userprofile%": r"c:\users\user",
    "%appdata%": r"c:\users\user\appdata\roaming",
    "%localappdata%": r"c:\users\user\appdata\local",
    "%temp%": r"c:\users\user\appdata\local\temp",
    "%tmp%": r"c:\users\user\appdata\local\temp",
}
_PROGRAM = r"[^\":;|<>]*?\.(?:exe|dll|com|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|cpl|jar|msi)\b"
# Folders any program can write to and where installed software does not normally live.
_DROP_FOLDER = re.compile(
    r"(\\windows\\temp|\\appdata\\local(?:low)?\\temp|\\users\\public|\\users\\[^\\]+\\downloads"
    r"|[a-z]:\\\$recycle\.bin|[a-z]:\\temp|[a-z]:\\tmp|[a-z]:\\perflogs)\\" + _PROGRAM
)
_WINDOWS = r"(?:[a-z]:|\\device\\harddiskvolume\d+)\\windows\\"
_SYSTEM_FOLDER = re.compile(rf"^{_WINDOWS}(?:system32|syswow64|winsxs)\\")
_EXPLORER = re.compile(rf"^{_WINDOWS}(?:explorer\.exe$|syswow64\\|winsxs\\)")

_SHELL = r"(?:powershell|pwsh)(?:\.exe)?\"?\s"
_ENCODED = re.compile(_SHELL + r".*?[-/]e(?:c|n[a-z]*)?\s+[\"']?[a-z0-9+/]{20,}")
_HIDDEN = re.compile(_SHELL + r".*?[-/]w[a-z]*\s+(?:hidden|1)\b")
_DOWNLOADER = re.compile(
    r"\b(?:powershell|pwsh|mshta|regsvr32|rundll32|wscript|cscript|certutil|bitsadmin|msiexec|cmd|"
    r"curl)(?:\.exe)?\b.*?(?:https?://|javascript:|vbscript:)"
)


def plain(value: Any) -> str:
    """Lower case, with prefixes and common variables resolved, so one pattern fits them all."""
    out = str(value or "").lower().replace("/??/", "").replace("\\??\\", "").replace("\\\\?\\", "")
    out = re.sub(r"^(\"?)\\systemroot\\", r"\1c:\\windows\\", out)
    for name, folder in _VARIABLES.items():
        out = out.replace(name, folder)
    return out


def drop_folder(command: str) -> str | None:
    match = _DROP_FOLDER.search(command)
    return match[1] if match else None


def public_address(address: Any) -> str | None:
    """One spelling per address on the internet. None for private and unreadable ones."""
    try:
        ip = ipaddress.ip_address(str(address).split("%")[0])
    except ValueError:
        return None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return str(ip) if ip.is_global and not ip.is_multicast else None


def is_public(address: Any) -> bool:
    return public_address(address) is not None


def about(*, file: Any = None, address: Any = None, account: Any = None) -> tuple[str, ...]:
    """Subjects, spelled so that the same thing reported by two rules is recognised."""
    out = []
    if file:
        text = plain(file)
        inside = _DROP_FOLDER.search(text)
        out.append("file:" + (inside[0] if inside else re.sub(r"^\"?[a-z]:", "", text))[:400])
    if found := public_address(address):
        out.append(f"address:{found}")
    if account:
        # Windows says both "PC\\sam" and "sam" for the same account.
        out.append("account:" + str(account).lower().split("\\")[-1])
    return tuple(out)


def is_loopback(address: Any) -> bool:
    try:
        ip = ipaddress.ip_address(str(address).split("%")[0])
    except ValueError:
        return False
    return (getattr(ip, "ipv4_mapped", None) or ip).is_loopback


def endpoint(address: Any, port: Any) -> str:
    return f"[{address}]:{port}" if ":" in str(address) else f"{address}:{port}"


def known(*facts: tuple[str, Any]) -> list[tuple[str, str]]:
    """Leaves out what the device could not read, rather than showing a blank."""
    return [(name, str(value)) for name, value in facts if value not in (None, "")]


# --- Services, startup entries and tasks --------------------------------------------------


def _autostarts(items: list[Item]) -> Iterator[tuple[Item, str, str, str]]:
    """Whatever Windows starts by itself: item, what to call it, raw command, plain command."""
    for i in items:
        if i.get("start_type") == "disabled" or i.get("enabled") is False:
            continue
        what = {"run": "Startup entry", "task": "Scheduled task"}.get(i.get("source"), "Service")
        command = i.get("command") or i.get("path")
        if command:
            yield i, what, command, plain(command)


def _autostart_facts(i: Item, command: str) -> list[tuple[str, str]]:
    return known(
        ("Command", command), ("Location", i.get("location")),
        ("Account", i.get("account") or i.get("user")),
    )  # fmt: skip


_CHECK_AUTOSTART = (
    "If you do not know what installed it, turn it off in Task Manager, Services or Task Scheduler "
    "and scan the file with Microsoft Defender."
)


@rule(
    "autostart.drop_folder",
    "Something starts by itself from a temporary, download or public folder",
    InventoryKind.SERVICES, InventoryKind.STARTUP,
)  # fmt: skip
def _autostart_drop_folder(lists: Lists) -> Iterator[Finding]:
    for i, what, command, text in _autostarts(lists.items):
        if folder := drop_folder(text):
            yield Finding(
                SUSPICIOUS, INFERRED,
                f"{what} runs from a folder any program can write to: {i['name']}",
                "Installed software normally starts from Program Files or Windows. Malware often "
                f"starts from places like {folder} because no permission is needed to write there.",
                _CHECK_AUTOSTART, _autostart_facts(i, command), (i["key"], text),
                subjects=about(file=text),
            )  # fmt: skip


@rule(
    "autostart.script",
    "Something starts a hidden, encoded or downloading script by itself",
    InventoryKind.SERVICES, InventoryKind.STARTUP,
)  # fmt: skip
def _autostart_script(lists: Lists) -> Iterator[Finding]:
    for i, what, command, text in _autostarts(lists.items):
        if _ENCODED.search(text):
            level, how = SUSPICIOUS, "an encoded PowerShell command"
            why = "Encoding hides what a command does. Few ordinary programs need that."
        elif _DOWNLOADER.search(text):
            level, how = SUSPICIOUS, "a command that loads code from outside"
            why = "The content on the other side can change at any time without a new install."
        elif _HIDDEN.search(text):
            level, how = UNUSUAL, "PowerShell in a hidden window"
            why = "Some computer makers and update tools do this, and so does malware."
        else:
            continue
        yield Finding(
            level, INFERRED, f"{what} runs {how}: {i['name']}", why, _CHECK_AUTOSTART,
            _autostart_facts(i, command), (i["key"], text),
        )  # fmt: skip


# why: level, title, reason. Only the agent says why, because it can look at the file.
_NEWCOMER = {
    "unsigned": (
        SUSPICIOUS, "A program without a signature now starts with Windows",
        "Most makers sign their programs, so that Windows can tell who made them. This one has no "
        "valid signature and lies where any program can write. Malware looks like this, and so do "
        "small free tools and scripts of your own.",
    ),
    "network": (
        SUSPICIOUS, "A program on another computer now starts with Windows",
        "Whoever controls the other computer decides what runs here. Workplaces do this, but few "
        "homes do.",
    ),
    "missing": (
        UNUSUAL, "Something that is not there now starts with Windows",
        "The entry is new, but its file was not found. It may have been removed already, for "
        "example by an antivirus.",
    ),
    "unknown": (
        UNUSUAL, "A new program starts with Windows",
        "It lies where any program can write, and its signature could not be checked.",
    ),
    "unchecked": (
        UNUSUAL, "A new program starts with Windows",
        "It lies where any program can write. Windows did not answer when asked for its signature. "
        "The next look tries again.",
    ),
    "interpreter": (
        UNUSUAL, "A new script starts with Windows",
        "The program that runs it is signed, but it does whatever the script or command says.",
    ),
}  # fmt: skip


@rule(
    "autostart.new",
    "Something new without a valid signature starts by itself from where any program can write",
    InventoryKind.STARTUP,
)
def _autostart_new(lists: Lists) -> Iterator[Finding]:
    for i, _, command, text in _autostarts(lists.items):
        if not (why := i.get("new")):
            continue
        # The other two rules warn about these as well, and say more.
        if drop_folder(text) or _ENCODED.search(text) or _DOWNLOADER.search(text):
            continue
        level, title, reason = _NEWCOMER[why]
        yield Finding(
            level, OBSERVED if why == "network" else INFERRED, f"{title}: {i['name']}", reason,
            f"If you just installed or made it, mark it as expected. If not: {_CHECK_AUTOSTART}",
            [*known(("File", i["new_file"])), *_autostart_facts(i, command)], (i["key"], text),
            subjects=about(file=i["new_file"]),
        )  # fmt: skip


_PROTECTION = {
    "windefend": "Microsoft Defender Antivirus",
    "mpssvc": "Windows Firewall",
    "wscsvc": "Windows Security Center",
    "eventlog": "Windows Event Log",
}


@rule("protection.disabled", "A Windows protection service is disabled", InventoryKind.SERVICES)
def _protection_disabled(lists: Lists) -> Iterator[Finding]:
    for i in lists.items:
        name = _PROTECTION.get(i["name"].lower())
        if name and i["start_type"] == "disabled":
            yield Finding(
                SUSPICIOUS, OBSERVED, f"{name} is disabled",
                "This service starts with Windows by default. Malware disables it to stay "
                "unnoticed, and some tweaking tools disable it too.",
                "Unless you or another antivirus turned it off, set it back to Automatic in "
                "Services and run a full Microsoft Defender scan.",
                known(("Service", i["name"]), ("State", i["state"])), (i["name"].lower(),),
            )  # fmt: skip


@rule("protection.off", "Defender's real-time protection or the firewall is off", PROTECTION)
def _protection_off(lists: Lists) -> Iterator[Finding]:
    """Reads two capability results. A state that could not be read is not reported as off."""
    data = {i["key"]: i["data"] for i in lists.items}
    defender = data.get("defender.status", {})
    # In passive mode another antivirus is in charge, and Defender being off is normal.
    passive = "passive" in str(defender.get("running_mode")).lower()
    if defender.get("realtime_enabled") is False and not passive:
        yield Finding(
            SUSPICIOUS, OBSERVED, "Microsoft Defender's real-time protection is off",
            "New files are not checked while it is off. Malware turns it off, and so can you or "
            "another antivirus.",
            "Turn it on in Windows Security, unless another antivirus is in charge.",
            known(("Defender mode", defender.get("running_mode"))), ("defender",),
        )  # fmt: skip
    for name, on in sorted(data.get("firewall.read", {}).get("profiles", {}).items()):
        if on is False:
            yield Finding(
                SUSPICIOUS, OBSERVED, f"Windows Firewall is off for {name.lower()} networks",
                "Other devices on such a network can reach programs that wait for connections. "
                "Malware turns it off, and so can you or another security program.",
                "Turn it on in Windows Security under Firewall and network protection.",
                known(("Network type", name)), ("firewall", name.lower()),
            )  # fmt: skip


# --- Processes ----------------------------------------------------------------------------

_SYSTEM_PROGRAMS = {
    "csrss.exe", "dllhost.exe", "lsass.exe", "lsm.exe", "runtimebroker.exe", "services.exe",
    "sihost.exe", "smss.exe", "spoolsv.exe", "svchost.exe", "taskhostw.exe", "wininit.exe",
    "winlogon.exe",
}  # fmt: skip
_DOUBLE_EXTENSION = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|mp[34]|avi|zip|rar)\s*\.(?:exe|scr|com|pif)$"
)
_CHECK_PROCESS = (
    "Do not open the file again. Scan it with Microsoft Defender, and disconnect from the network "
    "if the scan finds something."
)


@rule(
    "process.masquerade",
    "A program uses the name of a Windows component but runs from elsewhere",
    InventoryKind.PROCESSES,
)
def _masquerade(lists: Lists) -> Iterator[Finding]:
    for i in lists.items:
        name, path = i["name"].lower(), plain(i["path"])
        expected = _EXPLORER if name == "explorer.exe" else _SYSTEM_FOLDER
        if "\\" not in path or (name not in _SYSTEM_PROGRAMS and name != "explorer.exe"):
            continue
        if not expected.match(path):
            yield Finding(
                SUSPICIOUS, INFERRED, f"{i['name']} is running from the wrong folder",
                "The real program with this name runs only from the Windows folder. A copy "
                "elsewhere is usually an attempt to hide.",
                _CHECK_PROCESS, known(("File", i["path"]), ("Account", i["user"])), (path,),
                subjects=about(file=path),
            )  # fmt: skip


@rule(
    "process.double_extension",
    "A program is disguised as a document or picture",
    InventoryKind.PROCESSES,
)
def _double_extension(lists: Lists) -> Iterator[Finding]:
    for i in lists.items:
        if _DOUBLE_EXTENSION.search(i["name"].lower()):
            yield Finding(
                SUSPICIOUS, INFERRED, f"A program is disguised as a document: {i['name']}",
                "Windows hides the last part of a file name by default, so this program looks like "
                "a document. That is a common way to get people to open malware.",
                _CHECK_PROCESS, known(("File", i["path"]), ("Account", i["user"])),
                (i["name"].lower(), plain(i["path"])), subjects=about(file=i["path"]),
            )  # fmt: skip


# Programs that open what strangers send. They have no reason to start PowerShell like this.
_OPENS_DOCUMENTS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "acrord32.exe",
    "acrobat.exe", "mshta.exe", "wscript.exe", "cscript.exe",
}  # fmt: skip


@rule(
    "process.encoded_command",
    "PowerShell runs a command that was made unreadable",
    InventoryKind.PROCESSES,
)
def _encoded_command(lists: Lists) -> Iterator[Finding]:
    """Only the agent says so. It looks at the command and keeps no part of it."""
    for i in lists.items:
        if not (found := i.get("encoded")):
            continue
        by = found["by"] or "a program that has ended"
        signs = list(found["signs"])
        if by.lower() in _OPENS_DOCUMENTS:
            signs.append(f"{by} opens documents or scripts and should not start such commands.")
        facts = known(
            ("What was noticed", " ".join(signs)), ("Started by", found["by_path"] or by),
            ("PowerShell", i["path"]), ("Account", i["user"]),
            ("Marked as", "sentinel-x-drill" if found["drill"] else None),
        )  # fmt: skip
        if signs:
            yield Finding(
                SUSPICIOUS, INFERRED, f"PowerShell runs a hidden command that looks harmful ({by})",
                "The command was made unreadable, and it contains what malware uses. Tools for "
                "administrators sometimes do the same.",
                "If you did not start it, disconnect from the network, restart, and run a full "
                "scan with Microsoft Defender. The command is not kept, because it may hold "
                "passwords.",
                facts, (by.lower(), found["digest"]), subjects=about(file=found["by_path"]),
            )  # fmt: skip
        else:
            yield Finding(
                UNUSUAL, INFERRED, f"PowerShell runs a hidden command, started by {by}",
                "Encoding makes a command unreadable. Some ordinary programs do it to avoid "
                "problems with special characters, and so does malware. Nothing harmful was "
                "recognised in it.",
                "If you know the program that started it, mark it as expected.",
                facts, ("plain", plain(found["by_path"] or by)),
                subjects=about(file=found["by_path"]),
            )  # fmt: skip


# --- Connections --------------------------------------------------------------------------

_REMOTE_CONTROL = {
    23: "Telnet",
    3389: "Remote Desktop",
    5900: "VNC screen sharing",
    5985: "Windows Remote Management",
    5986: "Windows Remote Management",
}
_DATABASES = {
    1433: "SQL Server", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch",
    27017: "MongoDB",
}  # fmt: skip
# Defaults of well-known attack tools. Anything may use them, so they are only unusual.
_TOOL_PORTS = {4444: "Metasploit", 31337: "Back Orifice and similar tools"}
# Script and system tools that rarely have a reason to talk to the internet themselves.
_SCRIPT_TOOLS = {
    "certutil.exe": SUSPICIOUS, "cscript.exe": SUSPICIOUS, "mshta.exe": SUSPICIOUS,
    "regsvr32.exe": SUSPICIOUS, "wscript.exe": SUSPICIOUS,
    "powershell.exe": UNUSUAL, "pwsh.exe": UNUSUAL, "rundll32.exe": UNUSUAL,
}  # fmt: skip


def _peers(lists: Lists) -> Iterator[tuple[Item, str, str]]:
    """Connections with a program and another side: item, program in lower case, endpoint."""
    for i in lists.items:
        if i["process"] and i["remote_address"] and i["state"] != "listen":
            peer = endpoint(i["remote_address"], i["remote_port"])
            yield i, i["process"].lower(), peer


def _paths(lists: Lists) -> dict[tuple[int, str], str]:
    """Where each running program is. The name is part of the key because ids are reused."""
    return {(p["pid"], p["name"].lower()): p["path"] for p in lists.processes if p["path"]}


@rule(
    "intel.listed",
    "An address that a threat database you turned on lists as malicious",
    InventoryKind.CONNECTIONS, InventoryKind.SECURITY_LOG,
)  # fmt: skip
def _listed(lists: Lists) -> Iterator[Finding]:
    paths = _paths(lists)
    for i in lists.items:
        # The two lists name the other side differently.
        address = public_address(i.get("remote_address") or i.get("source"))
        if address is None or address not in lists.listed:
            continue
        says = [*known(("Address", address)), *lists.listed[address]]
        caution = (
            "Addresses change hands and can be shared by many sites, so a listing can be out of "
            "date or wrong."
        )
        if "event" in i:
            entered = i["event"] == "signin"
            yield Finding(
                MALICIOUS, EvidenceClass.EXTERNAL_INTEL,
                f"{'Sign-in' if entered else 'Failed sign-in'} from a listed address: {address}",
                f"A threat database lists this address as malicious. {caution}",
                "Disconnect the network, change the password of the account and turn off Remote "
                "Desktop." if entered else
                "Turn off Remote Desktop and file sharing if you do not need them, and check that "
                "your router does not forward ports to this computer.",
                [*says, *known(("Account", i["account"]))],
                (address, i["event"], _day(i)), **_span([i]),
                subjects=about(address=address, account=i["account"]),
            )  # fmt: skip
        elif i["state"] != "listen":
            program = i["process"] or "A program"
            path = paths.get((i["pid"], program.lower()))
            yield Finding(
                MALICIOUS, EvidenceClass.EXTERNAL_INTEL,
                f"{program} is connected to a listed address: {address}",
                f"A threat database lists this address as malicious. {caution}",
                "If you do not know the program or why it is online, disconnect the network and "
                "run a full Microsoft Defender scan.",
                [*says, *known(("Program", i["process"]), ("File", path))],
                (address, program.lower()),
                seen=f"Connected to {endpoint(i['remote_address'], i['remote_port'])}",
                subjects=about(address=address, file=path),
            )  # fmt: skip


@rule(
    "network.open_service",
    "A remote control or database port is open to the network",
    InventoryKind.CONNECTIONS,
)
def _open_service(lists: Lists) -> Iterator[Finding]:
    for i in lists.items:
        port = i["local_port"]
        name = _REMOTE_CONTROL.get(port) or _DATABASES.get(port)
        listening = i["protocol"] == "tcp" and i["state"] == "listen"
        if not name or not listening or is_loopback(i["local_address"]):
            continue
        yield Finding(
            UNUSUAL, OBSERVED, f"Port {port} is open, normally used by {name}",
            "Other devices on the same network may be able to reach it, unless a firewall blocks "
            "them. The port number suggests the service but does not prove it.",
            "Turn the service off if you do not use it from another device. If only this computer "
            "needs it, set it to listen on 127.0.0.1.",
            known(("Program", i["process"])), (str(port), (i["process"] or "").lower()),
            seen=f"Listening on {endpoint(i['local_address'], port)}",
        )  # fmt: skip


@rule(
    "network.script_tool",
    "A script or system tool talks to the internet",
    InventoryKind.CONNECTIONS,
)
def _script_tool(lists: Lists) -> Iterator[Finding]:
    for i, program, peer in _peers(lists):
        level = _SCRIPT_TOOLS.get(program)
        if level and is_public(i["remote_address"]):
            yield Finding(
                level, INFERRED, f"{i['process']} is connected to the internet",
                "This tool is part of Windows or used for scripts, and malware uses it to download "
                "code. It is also normal while you run a script or an installer yourself.",
                "Think about what you were running at that time. If nothing fits, look for the "
                "program that started it under Startup and tasks.",
                known(("Program", i["process"])), (program,), seen=f"Connected to {peer}",
                subjects=about(address=i["remote_address"]),
            )  # fmt: skip


@rule(
    "network.drop_folder",
    "A program in a temporary, download or public folder talks to the internet",
    InventoryKind.CONNECTIONS,
)
def _drop_folder_peer(lists: Lists) -> Iterator[Finding]:
    paths = _paths(lists)
    for i, program, peer in _peers(lists):
        path = paths.get((i["pid"], program))
        if path and drop_folder(plain(path)) and is_public(i["remote_address"]):
            yield Finding(
                UNUSUAL, INFERRED, f"A program outside the usual folders is online: {i['process']}",
                "It runs from a folder that any program can write to. Installers do this for a few "
                "minutes, and so does malware.",
                "If you were not installing something, scan the file with Microsoft Defender.",
                known(("File", path)), (plain(path),), seen=f"Connected to {peer}",
                subjects=about(file=path, address=i["remote_address"]),
            )  # fmt: skip


@rule(
    "network.tool_port",
    "A program uses the default port of an attack tool",
    InventoryKind.CONNECTIONS,
)
def _tool_port(lists: Lists) -> Iterator[Finding]:
    for i, program, peer in _peers(lists):
        tool = _TOOL_PORTS.get(i["remote_port"])
        if tool and i["protocol"] == "tcp" and not is_loopback(i["remote_address"]):
            yield Finding(
                UNUSUAL, INFERRED, f"{i['process']} is connected to port {i['remote_port']}",
                f"This is the default port of {tool}. Ordinary programs can use it as well, so the "
                "port alone proves nothing.",
                "Check that you know this program and why it is online.",
                known(("Program", i["process"])), (program, str(i["remote_port"])),
                seen=f"Connected to {peer}", subjects=about(address=i["remote_address"]),
            )  # fmt: skip


# --- Sign-ins and accounts ----------------------------------------------------------------

GUESSES_REMOTE, GUESSES_LOCAL = 10, 5
_METHOD = {
    "console": "At this computer", "unlock": "Unlocking the screen", "network": "Over the network",
    "remote_desktop": "Remote Desktop", "other": "Another way",
}  # fmt: skip


def _day(i: Item) -> str:
    """Part of the identity, so marking today's event as expected does not hide next month's."""
    return i["last_at"][:10]


def _span(items: list[Item]) -> dict[str, datetime]:
    return {
        "first_at": min(datetime.fromisoformat(i["first_at"]) for i in items),
        "last_at": max(datetime.fromisoformat(i["last_at"]) for i in items),
    }


def _named(items: list[Item], field: str) -> str:
    return ", ".join(sorted({i[field] for i in items if i[field]})[:10])


@rule(
    "signin.guessing",
    f"Many failed sign-ins in a day: {GUESSES_REMOTE} from one address, or {GUESSES_LOCAL} at the"
    " computer",
    InventoryKind.SECURITY_LOG,
)
def _guessing(lists: Lists) -> Iterator[Finding]:
    failed: dict[str | None, list[Item]] = defaultdict(list)
    entered: dict[str | None, list[Item]] = defaultdict(list)
    for i in lists.items:
        if i["event"] == "signin_failed":
            failed[i["source"]].append(i)
        elif i["event"] == "signin":
            entered[i["source"]].append(i)
    for source, items in failed.items():
        count = sum(i["count"] for i in items)
        if count < (GUESSES_REMOTE if source else GUESSES_LOCAL):
            continue
        span = _span(items)
        newest = max(items, key=lambda i: i["last_at"])
        facts = known(
            ("Failed sign-ins in 24 hours", count), ("From", source or "This computer"),
            ("Existing accounts tried", _named(items, "account")),
            ("Method", ", ".join(sorted({_METHOD[i["method"]] for i in items if i["method"]}))),
        )  # fmt: skip
        accounts = tuple(s for i in items for s in about(account=i["account"]))
        if source is None:
            yield Finding(
                UNUSUAL, INFERRED, "Repeated wrong passwords at this computer",
                "Someone may have tried to guess your password. A forgotten password, or a saved "
                "one that is out of date, looks the same.",
                "If it was not you, change your password and lock the screen when you leave.",
                facts, ("local", _day(newest)), **span, subjects=accounts,
            )  # fmt: skip
            continue
        # A success inside or after the failures. One before them says nothing.
        inside = [
            i for i in entered[source] if datetime.fromisoformat(i["last_at"]) > span["first_at"]
        ]
        if inside:
            yield Finding(
                SUSPICIOUS, INFERRED, f"A sign-in succeeded after many failures from {source}",
                "The password may have been guessed. A person or program with an old saved "
                "password that was then corrected looks the same.",
                "If you do not recognise the address, disconnect the network, change the password "
                "of the account and check for new accounts.",
                [*facts, *known(("Account that got in", _named(inside, "account")))],
                ("entered", source, _day(newest)), **span,
                subjects=(
                    *about(address=source), *accounts,
                    *(s for i in inside for s in about(account=i["account"])),
                ),
            )  # fmt: skip
        else:
            yield Finding(
                SUSPICIOUS, INFERRED, f"Repeated failed sign-ins from {source}",
                "Many failures from one address look like password guessing. A device with an old "
                "saved password looks the same.",
                "Find out which device has this address. Turn off Remote Desktop and file sharing "
                "if you do not need them.",
                facts, ("guessing", source, _day(newest)), **span,
                subjects=(*about(address=source), *accounts),
            )  # fmt: skip


@rule("signin.remote_desktop", "Someone signed in with Remote Desktop", InventoryKind.SECURITY_LOG)
def _remote_desktop(lists: Lists) -> Iterator[Finding]:
    for i in lists.items:
        if i["event"] == "signin" and i["method"] == "remote_desktop" and i["source"]:
            yield Finding(
                UNUSUAL, OBSERVED, f"Remote Desktop sign-in from {i['source']}",
                "Someone controlled this computer from another device.",
                "If it was not you, disconnect the network, change your password and turn off "
                "Remote Desktop.",
                known(("Account", i["account"]), ("From", i["source"])),
                (i["account"] or "", i["source"]), **_span([i]),
                subjects=about(address=i["source"], account=i["account"]),
            )  # fmt: skip


# event: level, title, reason, action
_ACCOUNT_EVENTS = {
    "account_created": (
        UNUSUAL, "A Windows account was created",
        "Attackers add accounts to keep access. Setting up a new user, and some programs, do too.",
        "If you did not expect it, remove the account in Settings under Accounts.",
    ),
    "admin_added": (
        SUSPICIOUS, "An account became an administrator",
        "An administrator can change anything on this computer, including its protection.",
        "If you did not do this, remove the account from the Administrators group and change your "
        "own password.",
    ),
    "account_locked": (
        UNUSUAL, "An account was locked after wrong passwords",
        "Windows locks an account when too many wrong passwords are entered.",
        "If it was not you, find out who or what tried to sign in.",
    ),
    "log_cleared": (
        SUSPICIOUS, "The Windows Security log was cleared",
        "This erases the record of sign-ins and account changes. Attackers do it to hide, and "
        "cleaning tools do it as well.",
        "If you did not clear it, treat the computer as compromised until a full scan is clean.",
    ),
}  # fmt: skip


@rule(
    "account.changed",
    "An account was created, locked or made administrator, or the Security log was cleared",
    InventoryKind.SECURITY_LOG,
)
def _account_events(lists: Lists) -> Iterator[Finding]:
    for i in lists.items:
        if i["event"] not in _ACCOUNT_EVENTS:
            continue
        level, title, reason, action = _ACCOUNT_EVENTS[i["event"]]
        yield Finding(
            level, OBSERVED, f"{title}: {i['account']}" if i["account"] else title, reason, action,
            known(("Account", i["account"]), ("Times in 24 hours", i["count"])),
            (i["event"], i["account"] or "", _day(i)), **_span([i]),
            subjects=about(account=i["account"]),
        )  # fmt: skip


# --- Microsoft Defender -------------------------------------------------------------------

# outcome: title, what to do
_DEFENDER = {
    "stopped": (
        "Microsoft Defender found and stopped {}",
        "Nothing urgent. If you opened the file before it was stopped, run a full scan. Avoid the "
        "place it came from.",
    ),
    "failed": (
        "Microsoft Defender could not remove {}",
        "Disconnect the network. Open Windows Security, then Protection history, and follow the "
        "steps there. A Microsoft Defender Offline scan can remove what a normal scan cannot.",
    ),
    "allowed": (
        "{} was allowed to stay",
        "If you did not allow it on purpose, open Windows Security, then Allowed threats, and "
        "remove it from the list.",
    ),
    "found": (
        "Microsoft Defender found {}",
        "Open Windows Security, then Protection history, and check what was done about it.",
    ),
}  # fmt: skip


@rule(
    "defender.detection",
    "Microsoft Defender detected something in the last 30 days",
    InventoryKind.DEFENDER,
)
def _defender(lists: Lists) -> Iterator[Finding]:
    for i in lists.items:
        title, action = _DEFENDER[i["outcome"]]
        serious = i["severity"] == "high"
        ran = {True: "Yes", False: "No"}.get(i["executed"])
        if i["outcome"] == "stopped" and i["executed"]:
            action = (
                "It ran before it was stopped. Run a full Microsoft Defender scan, and if that "
                "finds more, change your important passwords from another device."
            )
        yield Finding(
            MALICIOUS if serious else SUSPICIOUS, OBSERVED, title.format(i["name"]),
            "Microsoft Defender recognised it"
            + (" as a serious threat." if serious else ". It is not rated as a serious threat."),
            action,
            known(
                ("Found by", "Microsoft Defender"), ("File", i["path"]),
                ("Other files", (i["files"] or 1) - 1 or None), ("It had run", ran),
                ("Severity", {"high": "High or severe"}.get(i["severity"], i["severity"])),
            ),
            (i["key"],), subjects=about(file=i["path"]), **_span([i]),
        )  # fmt: skip


# --- Files --------------------------------------------------------------------------------

# Few, because every single one was a readable file before and holds only noise now.
SCRAMBLED_FILES, SCRAMBLED_WITH_NOTE = 10, 3


@rule(
    "files.scrambled",
    f"At least {SCRAMBLED_FILES} files in the folders you watch became unreadable within an hour",
    FILES,
)
def _scrambled(lists: Lists) -> Iterator[Finding]:
    for i in lists.items:
        if i["what"] != "scrambled":
            continue
        count, notes = i["count"], i["notes"]
        if count < (SCRAMBLED_WITH_NOTE if notes else SCRAMBLED_FILES):
            continue
        yield Finding(
            SUSPICIOUS, INFERRED, f"Files are being made unreadable in: {i['label']}",
            "Documents, pictures or other files turned into data that looks random, which is what "
            "ransomware does. An encryption tool that you use yourself looks the same."
            + (" A file with a name like a ransom note appeared as well." if notes else ""),
            "If you are not encrypting files yourself, disconnect the internet and unplug backup "
            "drives now. If more files keep changing, switch the computer off. Do not pay and do "
            "not delete anything. On this computer, sentinel-agent watch report lists the files.",
            known(
                ("Files made unreadable in the last hour", count), ("Folders", i["label"]),
                ("Names like a ransom note", notes or None),
            ),
            (i["day"],),
        )  # fmt: skip


_KEPT = {"changed": "was changed", "gone": "is gone", "added": "has new files"}


@rule("files.kept", "A file that should stay the same was changed", FILES)
def _kept(lists: Lists) -> Iterator[Finding]:
    for i in lists.items:
        if i["what"] != "kept":
            continue
        # Docker, VPN and developer tools change the files of Windows on this list too.
        yield Finding(
            UNUSUAL if i["system"] else SUSPICIOUS, OBSERVED,
            f"{i['label']} "
            + ("was created" if i["system"] and i["change"] == "added" else _KEPT[i["change"]]),
            i["why"] if i["system"] else "You asked SENTINEL X to tell you when this changes.",
            "If neither you nor a program you installed did this, scan with Microsoft Defender. On "
            "this computer, sentinel-agent watch report says which file it was.",
            known(
                ("Changed files", i["changed"] or None), ("Missing files", i["gone"] or None),
                ("New files", i["added"] or None),
            ),
            (i["key"], i["day"]),
        )  # fmt: skip


# --- Camera, microphone and location ------------------------------------------------------

# Windows remembers a use for years. Without a limit, an old event that was purged would come back.
RECENT_USE = timedelta(days=30)
_SETTINGS = "Settings, Privacy, {}"


def _uses(lists: Lists, field: str) -> Iterator[tuple[Item, datetime, str]]:
    """Programs whose time in `field` is recent: item, that time, and why the program is odd."""
    for i in lists.items:
        if i["entry"] == "switch" or not i[field]:
            continue
        at = datetime.fromisoformat(i[field])
        if at < datetime.now(UTC) - RECENT_USE:
            continue
        path = plain(i["path"])
        odd = ""
        if folder := drop_folder(path):
            odd = f"It runs from {folder}, a folder that any program can write to."
        elif i["name"].lower() in _SCRIPT_TOOLS:
            odd = "This is a script or system tool, which has no use for it by itself."
        yield i, at, odd


@rule(
    "privacy.odd_program",
    "A script tool, or a program in a temporary, download or public folder, used the camera, "
    "microphone or location",
    InventoryKind.PRIVACY,
)
def _odd_program(lists: Lists) -> Iterator[Finding]:
    for i, at, odd in _uses(lists, "last_start"):
        if not odd:
            continue
        what = i["resource"]
        yield Finding(
            UNUSUAL if what == "location" else SUSPICIOUS, INFERRED,
            f"An unusual program used your {what}: {i['name']}",
            f"{odd} Spying programs do this. So does a program you downloaded and run without "
            "installing it.",
            "If you did not start it yourself, close it, scan the file with Microsoft Defender and "
            f"turn off access under {_SETTINGS.format(what.capitalize())}.",
            known(("File", i["path"]), ("Program", i["name"])), (i["key"],),
            first_at=at, last_at=at, subjects=about(file=i["path"]),
        )  # fmt: skip


@rule(FIRST_USE, "A first use of the camera or microphone by a program", InventoryKind.PRIVACY)
def _first_use(lists: Lists) -> Iterator[Finding]:
    for i, at, odd in _uses(lists, "first_use_at"):
        what = i["resource"]
        # Location is asked for by many parts of Windows. The list shows it, without an event.
        if odd or what == "location":
            continue
        yield Finding(
            UNUSUAL, OBSERVED, f"{i['name']} used your {what} for the first time",
            "Windows recorded this use, and SENTINEL X had not seen one by this program before. "
            "That is normal for a program you have just started to use for calls or recordings.",
            "If you expected it, mark it as expected. If not, close the program, turn off access "
            f"under {_SETTINGS.format(what.capitalize())} and find out what installed it.",
            known(("Program", i["name"]), ("File", i["path"])), (i["key"],),
            first_at=at, last_at=at, subjects=about(file=i["path"]),
        )  # fmt: skip


def evaluate(kind: str, lists: Lists) -> Iterator[tuple[str, Finding]]:
    for r in RULES:
        if kind in r.kinds:
            for finding in r.check(lists):
                yield r.id, finding
