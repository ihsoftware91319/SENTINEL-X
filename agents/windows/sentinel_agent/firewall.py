"""Windows Defender Firewall: lists its rules, and carries out the few changes that are allowed.

This is the only module that changes anything on the computer. It can add rules that block, remove
rules it added itself, and turn the firewall on. It has no code that opens a port, allows a program,
touches another program's rule or turns the firewall off.

Each change reaches PowerShell as data in an environment variable, never as part of a script.
"""

import ipaddress
import os
import re
import socket
import sys
from pathlib import Path, PureWindowsPath
from typing import Any
from urllib.parse import urlsplit

import psutil

from .capabilities import ACTIONS, ProbeError, is_elevated, powershell
from .listing import Item, Listing, text

GROUP = "SENTINEL X"
PREFIX = "SENTINEL-X-"
_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_MARK = re.compile(rf"Approval ({_ID.pattern})")
_NEEDED_UDP = {67, 68, 546, 547}


class Refused(Exception):
    """This change is not allowed, or cannot work here. Nothing was changed."""


# --- Listing ------------------------------------------------------------------------------

# The COM interface lists every rule with its details in one go. Get-NetFirewallRule needs one
# more query per detail, which takes minutes on a slow computer.
_LIST = r"""
$rows = @((New-Object -ComObject HNetCfg.FwPolicy2).Rules | ForEach-Object {
  @{name=$_.Name; description=$_.Description; direction=[int]$_.Direction; action=[int]$_.Action;
    enabled=[bool]$_.Enabled; program=$_.ApplicationName; service=$_.serviceName;
    protocol=[int]$_.Protocol; local_ports=$_.LocalPorts; remote_ports=$_.RemotePorts;
    remote_addresses=$_.RemoteAddresses; profiles=[int]$_.Profiles; group=$_.Grouping}
})
ConvertTo-Json -Compress -Depth 3 @($rows)
"""

_PROTOCOLS = {1: "ICMPv4", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE", 58: "ICMPv6"}
_PROFILES = {1: "Domain", 2: "Private", 4: "Public"}


def _any(value: Any, limit: int = 200) -> str | None:
    """Windows writes "*" where a rule does not care."""
    clean = text(value, limit)
    return None if clean == "*" else clean


def rules(rows: list[dict[str, Any]]) -> list[Item]:
    items: dict[str, Item] = {}
    for r in rows:
        name = text(r["name"], 200) or "Unnamed"
        number = r["protocol"]
        profiles = [n for bit, n in _PROFILES.items() if r["profiles"] & bit]
        mark = _MARK.search(r["description"] or "") if r["group"] == GROUP else None
        item = {
            "name": name,
            "direction": "in" if r["direction"] == 1 else "out",
            "action": "allow" if r["action"] == 1 else "block",
            "enabled": r["enabled"],
            "program": _any(r["program"], 500),
            "service": _any(r["service"]),
            "protocol": None if number == 256 else _PROTOCOLS.get(number, f"Protocol {number}"),
            "local_ports": _any(r["local_ports"]),
            "remote_ports": _any(r["remote_ports"]),
            "remote_addresses": _any(r["remote_addresses"], 500),
            "profiles": "All" if len(profiles) == 3 else ", ".join(profiles) or "None",
            "group": text(r["group"], 200),
            "action_id": mark[1] if mark else None,
        }
        # Windows allows identical rules. The first character puts our own first, so that they are
        # never the ones left out of a long list.
        parts = ("name", "direction", "program", "protocol", "local_ports", "action_id")
        base = "|".join(str(item[p] or "") for p in parts).lower()[:680]
        base = ("0|" if mark else "1|") + base
        key, n = base, 1
        while key in items:
            n += 1
            key = f"{base}|{n}"
        items[key] = {"key": key, **item}
    return list(items.values())


def firewall() -> Listing:
    items = rules(powershell(_LIST) or [])
    on = sum(1 for i in items if i["enabled"])
    own = sum(1 for i in items if i["group"] == GROUP)
    return Listing(items, f"{len(items)} rules, {on} switched on. {own} made by SENTINEL X.")


# --- What must never be blocked -----------------------------------------------------------

_LIFELINES = r"""
$found = @(Get-DnsClientServerAddress | ForEach-Object { $_.ServerAddresses })
$found += @(Get-NetRoute | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '::/0' } |
  ForEach-Object { $_.NextHop })
ConvertTo-Json -Compress @($found | Where-Object { $_ } | Select-Object -Unique)
"""


def _spelled(address: str) -> str:
    ip = ipaddress.ip_address(address.split("%")[0])
    return str(getattr(ip, "ipv4_mapped", None) or ip)


# Every address outside a home network. What is missing is the home network itself, this computer
# (127) and addresses that never leave the local network, so that the phone still reaches it.
INTERNET = [
    "1.0.0.0-9.255.255.255", "11.0.0.0-126.255.255.255", "128.0.0.0-169.253.255.255",
    "169.255.0.0-172.15.255.255", "172.32.0.0-192.167.255.255", "192.169.0.0-223.255.255.255",
    "2000::/3", "64:ff9b::/96",
]  # fmt: skip


def _check_address(value: Any, server: str) -> str:
    try:
        address = _spelled(str(value))
    except ValueError:
        raise Refused("That is not an internet address.") from None
    ip = ipaddress.ip_address(address)
    if not ip.is_global or ip.is_multicast:
        raise Refused("Only an address on the internet can be blocked.")
    needed = {_spelled(a) for a in powershell(_LIFELINES) or []}
    if address in needed:
        raise Refused("This computer needs that address to reach the internet (DNS or router).")
    host = urlsplit(server).hostname or ""
    if address in {_spelled(str(a[4][0])) for a in socket.getaddrinfo(host, None)}:
        raise Refused("That is the address of SENTINEL X itself.")
    return address


def _check_program(value: Any) -> str:
    given = PureWindowsPath(str(value))
    if not given.is_absolute() or given.suffix.lower() != ".exe" or given.drive.startswith("\\"):
        raise Refused("That is not the full path of a program.")
    try:
        # Also turns short names such as PROGRA~1 and links into the real path.
        path = Path(given).resolve(strict=True)
    except OSError:
        raise Refused("No program was found at that path.") from None
    if not path.is_file() or path.suffix.lower() != ".exe":
        raise Refused("No program was found at that path.")
    low = str(path).lower()
    windows = os.environ.get("SystemRoot", r"C:\Windows").lower()
    if low.startswith(windows + "\\") or "\\windows defender" in low:
        raise Refused("Parts of Windows and Microsoft Defender cannot be blocked.")
    own = {sys.executable, getattr(sys, "_base_executable", sys.executable), psutil.Process().exe()}
    if low in {str(Path(p).resolve()).lower() for p in own}:
        raise Refused("SENTINEL X runs with this program.")
    return str(path)


# --- Changing -----------------------------------------------------------------------------

_READ = "$a = $env:SENTINEL_ARGUMENT | ConvertFrom-Json;"
_REMOVE = r"""
function Get-Own {
  @(Get-NetFirewallRule -Group 'SENTINEL X' -ErrorAction SilentlyContinue |
    Where-Object { $_.Name.StartsWith($a.prefix) })
}
function Remove-Own { Get-Own | ForEach-Object { Remove-NetFirewallRule -Name $_.Name } }
"""

_BLOCK = (
    _READ
    + _REMOVE
    + r"""
Remove-Own
try {
  foreach ($rule in $a.rules) {
    $p = @{Group='SENTINEL X'; Action='Block'; Enabled='True'; Profile='Any'; ErrorAction='Stop'}
    foreach ($field in $rule.PSObject.Properties) { $p[$field.Name] = $field.Value }
    New-NetFirewallRule @p | Out-Null
  }
} catch { $why = $_; Remove-Own; throw $why }
$good = @(Get-Own | Where-Object {
  [string]$_.Enabled -eq 'True' -and [string]$_.Action -eq 'Block' }).Count
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
@{good=$good;
  off=@($profiles | Where-Object { [string]$_.Enabled -ne 'True' } | ForEach-Object { $_.Name });
  ignored=@($profiles | Where-Object { [string]$_.AllowLocalFirewallRules -eq 'False' } |
    ForEach-Object { $_.Name })} | ConvertTo-Json -Compress
"""
)

_UNBLOCK = (
    _READ
    + _REMOVE
    + r"""
$before = @(Get-Own).Count
Remove-Own
@{before=$before; after=@(Get-Own).Count} | ConvertTo-Json -Compress
"""
)

_TURN_ON = (
    _READ
    + r"""
Set-NetFirewallProfile -Name $a.profile -Enabled True
@{on=([string](Get-NetFirewallProfile -Name $a.profile -PolicyStore ActiveStore).Enabled -eq 'True')
} | ConvertTo-Json -Compress
"""
)


def _block(action_id: str, title: str, *fields: dict[str, Any]) -> str:
    """Add blocking rules, all or none, and read them back."""
    wanted = [
        {
            "Name": f"{PREFIX}{action_id}-{n}",
            "DisplayName": f"{GROUP}: {title}"[:200],
            "Description": f"Approval {action_id}. Undo it in the SENTINEL X dashboard.",
            **f,
        }
        for n, f in enumerate(fields, 1)
    ]
    result = powershell(_BLOCK, {"prefix": f"{PREFIX}{action_id}-", "rules": wanted})
    if result["good"] != len(wanted):
        raise ProbeError("Windows did not keep the rules")
    said = f"Windows has {len(wanted)} new blocking {'rule' if len(wanted) == 1 else 'rules'}."
    if result["off"]:
        said += f" They have no effect on {_names(result['off'])} networks: the firewall is off."
    if result["ignored"]:
        said += f" An organisation's settings ignore them on {_names(result['ignored'])} networks."
    return said


def _names(value: Any) -> str:
    return ", ".join(value) if isinstance(value, list) else str(value)


def _both_ways(fields: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    return {"Direction": "Outbound", **fields}, {"Direction": "Inbound", **fields}


def apply(action_id: str, kind: str, target: dict[str, Any], server: str) -> str:
    """Carry out one approved change and say what happened. Raises Refused or ProbeError.

    Doing it twice gives the same result as doing it once.
    """
    if not _ID.fullmatch(action_id):
        raise Refused("The request has no valid number.")
    if kind not in ACTIONS:
        raise Refused("This agent does not know that change.")
    if not is_elevated():
        raise Refused("The agent is not running as administrator.")
    match kind:
        case "block_address":
            address = _check_address(target["address"], server)
            return _block(action_id, f"block {address}", *_both_ways({"RemoteAddress": address}))
        case "block_port":
            port, protocol = target["port"], target["protocol"]
            if type(port) is not int or not 1 <= port <= 65535 or protocol not in ("tcp", "udp"):
                raise Refused("That is not a port.")
            if protocol == "udp" and port in _NEEDED_UDP:
                raise Refused("Windows needs this port to join a network.")
            fields = {
                "Direction": "Inbound", "Protocol": protocol.upper(), "LocalPort": str(port),
            }  # fmt: skip
            return _block(action_id, f"block incoming {protocol.upper()} port {port}", fields)
        case "block_program":
            path = _check_program(target["path"])
            name = PureWindowsPath(path).name
            return _block(action_id, f"keep {name} off the network", *_both_ways({"Program": path}))
        case "cut_internet":
            host = urlsplit(server).hostname or ""
            found = {_spelled(str(a[4][0])) for a in socket.getaddrinfo(host, None)}
            if any(ipaddress.ip_address(a).is_global for a in found):
                raise Refused("SENTINEL X itself is on the internet, so this could not be undone.")
            return _block(
                action_id, "cut off the internet", *_both_ways({"RemoteAddress": INTERNET})
            )
        case "firewall_on":
            if target["profile"] not in _PROFILES.values():
                raise Refused("That is not a type of network.")
            if not powershell(_TURN_ON, {"profile": target["profile"]})["on"]:
                raise ProbeError("the firewall is still off, probably set by an organisation")
            return f"The firewall is on for {target['profile']} networks."
        case _:
            if not _ID.fullmatch(str(target["action"])):
                raise Refused("The request does not say what to undo.")
            left = powershell(_UNBLOCK, {"prefix": f"{PREFIX}{target['action']}-"})
            if left["after"]:
                raise ProbeError("Windows did not remove every rule")
            return "The rules were removed." if left["before"] else "The rules were already gone."


def remove_all() -> int:
    """Remove every rule SENTINEL X made, without needing the backend."""
    if not is_elevated():
        raise Refused("Open Git Bash as administrator and try again.")
    result = powershell(_UNBLOCK, {"prefix": PREFIX})
    if result["after"]:
        raise ProbeError("Windows did not remove every rule")
    return int(result["before"])
