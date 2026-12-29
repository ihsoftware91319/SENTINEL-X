"""Names of servers that this computer looked up, as Windows remembers them for a while.

Names say which sites somebody visits. So this list is read only while the owner has it switched
on in the dashboard, only the newest one is kept, and it goes nowhere but to their own backend.
"""

import ipaddress
from typing import Any

from .capabilities import powershell
from .listing import Item, Listing, text

_CACHE = r"""
ConvertTo-Json -Compress @(Get-DnsClientCache | ForEach-Object {
  @{name=[string]$_.Entry; status=[int]$_.Status; data=[string]$_.Data}
})
"""
MOST_ADDRESSES = 12


def _address(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None  # Another name, a mail server or a text.


def group(rows: list[dict[str, Any]]) -> list[Item]:
    """One item for each name, with every address it stands for."""
    found: dict[str, dict[str, None]] = {}
    refused: dict[str, bool] = {}
    for r in rows:
        name = (text(r.get("name"), 200) or "").rstrip(".").lower()
        # The other way round, from an address to a name, is asked by tools and not by people.
        if not name or name.endswith((".in-addr.arpa", ".ip6.arpa")):
            continue
        addresses = found.setdefault(name, {})
        if address := _address(r.get("data")):
            addresses[address] = None
        refused[name] = refused.get(name, True) and r.get("status") != 0
    return [
        {
            "key": name, "name": name, "exists": not refused[name],
            "addresses": ", ".join(list(addresses)[:MOST_ADDRESSES])[:500] or None,
        }
        for name, addresses in found.items()
    ]  # fmt: skip


def names() -> Listing:
    items = group(powershell(_CACHE) or [])
    return Listing(
        items,
        f"{len(items)} names. Programs with their own encrypted lookups are missing.",
        "LIMITED",
    )
