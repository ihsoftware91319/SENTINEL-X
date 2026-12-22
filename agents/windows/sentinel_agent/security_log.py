"""Sign-ins and account changes from the Windows Security log, counted over the last 24 hours.

Only the few event types below are read, and nothing is changed: not the log, and not the setting
that decides what Windows records in it.
"""

import ctypes
import ipaddress
import logging
import sys
import uuid
from typing import Any

from .capabilities import is_elevated, powershell
from .listing import Item, Listing, text

log = logging.getLogger("sentinel.security_log")

MAX_EVENTS = 2000
FAILED, SIGNED_IN = 4625, 4624
EVENTS = {
    SIGNED_IN: "signin",
    FAILED: "signin_failed",
    4720: "account_created",
    4732: "admin_added",
    4740: "account_locked",
    1102: "log_cleared",
}
METHODS = {
    "2": "console", "3": "network", "7": "unlock", "8": "network", "10": "remote_desktop",
    "11": "console",
}  # fmt: skip
ADMINISTRATORS = "S-1-5-32-544"
# Reasons Windows gives only for accounts that exist. For any other failure the name is dropped:
# people type passwords into the name field by accident, and Windows records that text.
ACCOUNT_EXISTS = {
    "0xc000006a", "0xc000006e", "0xc000006f", "0xc0000070", "0xc0000071", "0xc0000072",
    "0xc0000193", "0xc0000224", "0xc0000234",
}  # fmt: skip

# Sign-ins that succeeded are read only for the network and Remote Desktop. Windows records
# thousands of internal ones.
_SCRIPT = r"""
$day = 'TimeCreated[timediff(@SystemTime) <= 86400000]'
function Find-Events([string]$where) {
  try { Get-WinEvent -LogName Security -FilterXPath $where -MaxEvents LIMIT }
  catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
}
$found = @(Find-Events ('*[System[(EventID=4625 or EventID=4720 or EventID=4732 or ' +
  'EventID=4740 or EventID=1102) and ' + $day + ']]'))
$entered = @(Find-Events ('*[System[EventID=4624 and ' + $day + '] and ' +
  'EventData[Data[@Name=''LogonType'']=''10'' or Data[@Name=''LogonType'']=''3'']]'))
$rows = @($found + $entered | ForEach-Object {
  $values = @{}
  foreach ($d in ([xml]$_.ToXml()).Event.EventData.Data) {
    if ($d.Name) { $values[$d.Name] = [string]$d.InnerText }
  }
  $member = $null
  if ($_.Id -eq 4732 -and $values.TargetSid -eq 'S-1-5-32-544') {
    try {
      $sid = New-Object Security.Principal.SecurityIdentifier $values.MemberSid
      $member = $sid.Translate([Security.Principal.NTAccount]).Value
    } catch { $member = $values.MemberSid }
  }
  @{id=$_.Id; at=$_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ');
    user=$values.TargetUserName; group=$values.TargetSid; member=$member;
    source=$values.IpAddress; type=$values.LogonType; why=$values.SubStatus}
})
@{full=($found.Count -ge LIMIT -or $entered.Count -ge LIMIT); rows=$rows} |
  ConvertTo-Json -Compress -Depth 4
""".replace("LIMIT", str(MAX_EVENTS))


def remote_address(value: Any) -> str | None:
    """The other device's address, or None when the sign-in came from this computer."""
    try:
        ip = ipaddress.ip_address(str(value or "").strip().split("%")[0])
    except ValueError:
        return None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return None if ip.is_loopback or ip.is_unspecified else str(ip)


def account_name(value: Any) -> str | None:
    """Microsoft accounts are email addresses, which are shortened to what you can recognise."""
    name = text(value, 200)
    if name is None or name == "-":
        return None
    user, at, domain = name.partition("@")
    return f"{user[:2]}***@{domain}" if at else name


def summarize(rows: list[dict[str, Any]]) -> list[Item]:
    """One item per sort of event, account, address and method, with a count."""
    items: dict[str, Item] = {}
    for r in rows:
        event = EVENTS.get(r["id"])
        source = remote_address(r["source"])
        account = account_name(r["member"] if event == "admin_added" else r["user"])
        method = None
        if event in ("signin", "signin_failed"):
            method = METHODS.get(str(r["type"]), "other")
        if event is None or (event == "admin_added" and r["group"] != ADMINISTRATORS):
            continue
        if event == "signin" and source is None:
            continue
        if event == "signin_failed" and str(r["why"]).lower() not in ACCOUNT_EXISTS:
            account = None
        key = "|".join([event, account or "", source or "", method or ""]).lower()
        item = items.setdefault(
            key,
            {
                "key": key, "event": event, "account": account, "source": source,
                "method": method, "count": 0, "first_at": r["at"], "last_at": r["at"],
            },
        )  # fmt: skip
        item["count"] += 1
        # The format is fixed and always UTC, so text order is time order.
        item["first_at"] = min(item["first_at"], r["at"])
        item["last_at"] = max(item["last_at"], r["at"])
    return list(items.values())


def records_failures() -> bool | None:
    """Whether Windows is set to record failed sign-ins at all. None when it will not say."""
    if sys.platform != "win32":
        return None

    class Policy(ctypes.Structure):
        _fields_ = [
            ("subcategory", ctypes.c_ubyte * 16),
            ("setting", ctypes.c_ulong),
            ("category", ctypes.c_ubyte * 16),
        ]

    # The "Logon" subcategory. Its name is translated on non-English Windows, its id is not.
    logon = uuid.UUID("0cce9215-69ae-11d9-bed3-505054503030").bytes_le
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi.AuditQuerySystemPolicy.argtypes = [
        ctypes.c_char_p, ctypes.c_ulong, ctypes.POINTER(ctypes.POINTER(Policy)),
    ]  # fmt: skip
    advapi.AuditQuerySystemPolicy.restype = ctypes.c_ubyte
    advapi.AuditFree.argtypes = [ctypes.c_void_p]
    found = ctypes.POINTER(Policy)()
    if not advapi.AuditQuerySystemPolicy(logon, 1, ctypes.byref(found)):
        log.warning("audit policy not readable (error %s)", ctypes.get_last_error())
        return None
    try:
        return bool(found[0].setting & 2)  # POLICY_AUDIT_EVENT_FAILURE
    finally:
        advapi.AuditFree(found)


def security_log() -> Listing:
    if not is_elevated():
        return Listing(
            [],
            "Reading sign-ins needs the agent to run as administrator.",
            "PERMISSION_REQUIRED",
        )
    result = powershell(_SCRIPT)
    items = summarize(result["rows"] or [])
    failed = sum(i["count"] for i in items if i["event"] == "signin_failed")
    detail = f"{failed} failed {'sign-in' if failed == 1 else 'sign-ins'} in the last 24 hours."
    gaps = []
    recorded = records_failures()
    if recorded is False:
        gaps.append("Windows is not set to record failed sign-ins, so guessing would not show.")
    elif recorded is None:
        gaps.append("It is not known whether Windows records failed sign-ins.")
    if result["full"]:
        gaps.append("There were too many events to read them all.")
    return Listing(items, " ".join([detail, *gaps]), "LIMITED" if gaps else "AVAILABLE")
