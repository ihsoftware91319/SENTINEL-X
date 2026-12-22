"""What Microsoft Defender detected on this computer in the last 30 days.

Only reads Defender's own history. Nothing is scanned, removed or allowed from here.
"""

from typing import Any

from .capabilities import is_elevated, powershell
from .listing import Item, Listing, text

MAX_DETECTIONS = 500

# Times are written with the invariant culture, because some languages use other separators.
_SCRIPT = r"""
$culture = [Globalization.CultureInfo]::InvariantCulture
function Format-Time($t) {
  if ($t) { $t.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $culture) }
}
$threats = @{}
Get-MpThreat | ForEach-Object { $threats[[string]$_.ThreatID] = $_ }
$after = (Get-Date).AddDays(-30)
$found = @(Get-MpThreatDetection |
  Where-Object { $_.LastThreatStatusChangeTime -gt $after -or $_.InitialDetectionTime -gt $after } |
  Sort-Object InitialDetectionTime -Descending)
$rows = @($found | Select-Object -First LIMIT | ForEach-Object {
  $threat = $threats[[string]$_.ThreatID]
  @{id=[string]$_.DetectionID; threat=[string]$_.ThreatID; name=$threat.ThreatName;
    severity=$threat.SeverityID; executed=$threat.DidThreatExecute; status=$_.ThreatStatusID;
    resources=@($_.Resources | Select-Object -First 50 | ForEach-Object { [string]$_ });
    first=(Format-Time $_.InitialDetectionTime); last=(Format-Time $_.LastThreatStatusChangeTime)}
})
@{full=($found.Count -gt LIMIT); rows=$rows} | ConvertTo-Json -Compress -Depth 5
""".replace("LIMIT", str(MAX_DETECTIONS))

# Microsoft documents 3 as high and 4 as severe. Defender itself also uses 4 and 5 for them.
_SEVERITY = {1: "low", 2: "moderate", 3: "high", 4: "high", 5: "high"}
# ThreatStatusID: cleaned, quarantined, removed, blocked. 5 is allowed, above 6 something failed.
_STOPPED = {2, 3, 4, 6}


def outcome(status: Any) -> str:
    if status in _STOPPED:
        return "stopped"
    if status == 5:
        return "allowed"
    return "failed" if isinstance(status, int) and status > 6 else "found"


def files(resources: list[Any]) -> list[str]:
    """Paths only. Other entries can hold command lines or web addresses, which are not needed."""
    out: dict[str, None] = {}
    for r in resources:
        kind, _, rest = str(r).partition(":_")
        # "archive.zip->inside.exe" is one file on disk.
        path = text(rest.split("->")[0])
        if kind.lower() in ("file", "containerfile") and path:
            out[path] = None
    return list(out)


def summarize(rows: list[dict[str, Any]]) -> list[Item]:
    items = {}
    for r in rows:
        first, last = r["first"] or r["last"], r["last"] or r["first"]
        if not first:
            continue
        paths = files(r["resources"] or [])
        key = text(r["id"], 100) or f"{r['threat']}|{first}"
        items[key] = {
            "key": key,
            "name": text(r["name"], 200) or f"Threat {r['threat']}",
            "severity": _SEVERITY.get(r["severity"], "unknown"),
            "outcome": outcome(r["status"]),
            "executed": r["executed"],
            "path": paths[0] if paths else None,
            "files": len(paths),
            "first_at": min(first, last),
            "last_at": max(first, last),
        }
    return list(items.values())


def defender() -> Listing:
    result = powershell(_SCRIPT)
    items = summarize(result["rows"] or [])
    detail = f"{len(items)} {'detection' if len(items) == 1 else 'detections'} in the last 30 days."
    if result["full"]:
        return Listing(items, detail + " Older ones were left out.", "LIMITED")
    if not items and not is_elevated():
        # Not known to be hidden on every version, but an empty answer is not trusted either.
        note = " Windows may hide some unless the agent runs as administrator."
        return Listing(items, detail + note, "LIMITED")
    return Listing(items, detail)
