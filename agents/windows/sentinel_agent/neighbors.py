"""Devices on the home network, as this computer sees them.

Only while the owner has switched it on in the dashboard, and never on a network that Windows treats
as public. Each possible address gets one empty packet, so that the system asks who has it. No port
is tried, nothing is opened and nobody signs in anywhere.
"""

import ipaddress
import re
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil

from .capabilities import ProbeError, powershell
from .listing import Item, Listing, text

WINDOWS = sys.platform == "win32"
# Meant for throwing packets away. Whatever listens there ignores them.
DISCARD = 9
ANSWER_SECONDS = 2.5
NAME_SECONDS = 6
_MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")

_WHERE = r"""
$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
  Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
$out = $null
if ($route) {
  $ip = Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 |
    Select-Object -First 1
  $n = Get-NetConnectionProfile -InterfaceIndex $route.InterfaceIndex |
    Select-Object -First 1
  $out = @{index=[int]$route.InterfaceIndex; gateway=[string]$route.NextHop;
    address=[string]$ip.IPAddress; prefix=[int]$ip.PrefixLength; name=[string]$n.Name;
    category=[string]$n.NetworkCategory}
}
ConvertTo-Json -Compress $out
"""

_TABLE = r"""
$a = $env:SENTINEL_ARGUMENT | ConvertFrom-Json
ConvertTo-Json -Compress @(Get-NetNeighbor -InterfaceIndex $a.index -AddressFamily IPv4 |
  Where-Object { @('Reachable','Stale','Delay','Probe') -contains [string]$_.State } |
  ForEach-Object { @{address=[string]$_.IPAddress; mac=[string]$_.LinkLayerAddress} })
"""


@dataclass(frozen=True)
class Place:
    """The network this computer is in."""

    name: str
    address: str
    prefix: int
    gateway: str
    index: int = 0
    public: bool = False


def _linux_place() -> Place | None:
    for line in Path("/proc/net/route").read_text().splitlines()[1:]:
        interface, target, gateway = line.split()[:3]
        if target != "00000000" or gateway == "00000000":
            continue
        for a in psutil.net_if_addrs().get(interface, ()):
            if a.family == socket.AF_INET and a.netmask:
                prefix = ipaddress.ip_network(f"0.0.0.0/{a.netmask}").prefixlen
                router = str(ipaddress.ip_address(bytes.fromhex(gateway)[::-1]))
                return Place(interface, a.address, prefix, router)
    return None


def where() -> Place | None:
    if not WINDOWS:
        return _linux_place()
    r = powershell(_WHERE)
    if not r or not r["address"]:
        return None
    # Without an answer about the network, it is treated as somebody else's.
    return Place(
        r["name"] or "Unnamed network", r["address"], r["prefix"], r["gateway"], r["index"],
        r["category"] not in ("Private", "DomainAuthenticated"),
    )  # fmt: skip


def reach(place: Place) -> list[str]:
    """Addresses to ask: this network, but at most the 254 nearest."""
    prefix = max(place.prefix, 24)
    around = ipaddress.ip_network(f"{place.address}/{prefix}", strict=False)
    return [str(ip) for ip in around.hosts() if str(ip) != place.address]


def knock(addresses: list[str]) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        for a in addresses:
            try:
                s.sendto(b"", (a, DISCARD))
            except OSError:
                continue  # A full queue or a refused address. The others still get theirs.
            time.sleep(0.002)


def table(place: Place) -> list[dict[str, Any]]:
    if WINDOWS:
        return powershell(_TABLE, {"index": place.index}) or []
    rows = [r.split() for r in Path("/proc/net/arp").read_text().splitlines()[1:]]
    return [{"address": r[0], "mac": r[3]} for r in rows if r[2] != "0x0" and r[5] == place.name]


def call(address: str) -> str | None:
    """The name that the router or the device itself gives."""
    try:
        name = socket.gethostbyaddr(address)[0]
    except OSError:
        return None
    return None if name == address else text(name, 200)


def names_of(addresses: list[str]) -> dict[str, str]:
    pool = ThreadPoolExecutor(max_workers=16)
    asked = {pool.submit(call, a): a for a in addresses}
    done, _ = wait(asked, timeout=NAME_SECONDS)
    # The slow ones may finish later. Nobody waits for them.
    pool.shutdown(wait=False, cancel_futures=True)
    return {asked[f]: name for f in done if (name := f.result())}


def items_of(place: Place, rows: list[dict[str, Any]]) -> list[Item]:
    around = ipaddress.ip_network(f"{place.address}/{max(place.prefix, 24)}", strict=False)
    found: dict[str, Item] = {}
    for r in rows:
        mac = str(r["mac"]).lower().replace("-", ":")
        if not _MAC.match(mac) or mac == "00:00:00:00:00:00":
            continue
        first = int(mac[:2], 16)
        # The lowest bit marks groups of devices, such as "everybody".
        if first & 1 or ipaddress.ip_address(r["address"]) not in around:
            continue
        router = r["address"] == place.gateway
        if mac in found and not router:
            continue
        found[mac] = {
            "key": mac, "mac": mac, "address": r["address"], "name": None, "router": router,
            # Phones make up an address for each network, so that nobody can follow them.
            "made_up": bool(first & 2), "network": place.name[:200],
        }  # fmt: skip
    return list(found.values())


def neighbors() -> Listing:
    place = where()
    if place is None:
        raise ProbeError("this computer is not connected to a network")
    if place.public:
        raise ProbeError(
            f'Windows treats the network "{place.name}" as public, so nobody is asked there. '
            "If it is your home, set it to Private in the network settings of Windows"
        )
    if not ipaddress.ip_address(place.address).is_private:
        raise ProbeError("this computer is connected to the internet without a home network")
    knock(reach(place))
    time.sleep(ANSWER_SECONDS)
    items = items_of(place, table(place))
    names = names_of([i["address"] for i in items])
    items = [{**i, "name": names.get(i["address"])} for i in items]
    count = f"{len(items)} devices" if len(items) != 1 else "1 device"
    return Listing(
        items, f"{count} answered on {place.name}. Sleeping ones may not answer.", "LIMITED"
    )
