"""What this computer is built from. Serial numbers and hardware addresses are never read."""

import platform
import sys
from pathlib import Path
from typing import Any

import psutil

from .capabilities import powershell
from .listing import Item, Listing, text

# Each part on its own, because old drivers often fail to answer one of these questions.
_PARTS = r"""
function Part($block) { try { @(& $block) } catch { @() } }
$out = @{
  cpu=Part { Get-CimInstance Win32_Processor | ForEach-Object {
    @{name=[string]$_.Name; cores=$_.NumberOfCores; threads=$_.NumberOfLogicalProcessors;
      mhz=$_.MaxClockSpeed} } }
  memory=Part { Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
    @{bytes=[int64]$_.Capacity; mhz=$_.Speed; slot=[string]$_.DeviceLocator} } }
  graphics=Part { Get-CimInstance Win32_VideoController | ForEach-Object {
    @{name=[string]$_.Name; driver=[string]$_.DriverVersion} } }
  disks=Part { Get-PhysicalDisk | ForEach-Object {
    @{name=[string]$_.FriendlyName; kind=[string]$_.MediaType; bus=[string]$_.BusType;
      bytes=[int64]$_.Size; health=[string]$_.HealthStatus} } }
  adapters=Part { Get-NetAdapter -Physical | ForEach-Object {
    @{name=[string]$_.Name; about=[string]$_.InterfaceDescription; state=[string]$_.Status;
      speed=[string]$_.LinkSpeed} } }
  bios=Part { Get-CimInstance Win32_BIOS | ForEach-Object {
    @{version=[string]$_.SMBIOSBIOSVersion; date=$_.ReleaseDate.ToString('yyyy-MM-dd')} } }
  system=Part { Get-CimInstance Win32_OperatingSystem | ForEach-Object {
    @{name=[string]$_.Caption; build=[string]$_.BuildNumber; bits=[string]$_.OSArchitecture;
      installed=$_.InstallDate.ToString('yyyy-MM-dd')} } }
  secure_boot=Part { (Get-ItemProperty `
    'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State').UEFISecureBootEnabled }
  tpm=Part { Get-PnpDevice -Class SecurityDevices -PresentOnly | ForEach-Object {
    [string]$_.FriendlyName } }
}
ConvertTo-Json -Compress -Depth 4 $out
"""


def size(n: Any) -> str | None:
    if not isinstance(n, int | float) or n <= 0:
        return None
    for unit, step in (("TB", 1000**4), ("GB", 1000**3), ("MB", 1000**2)):
        if n >= step:
            return f"{n / step:.0f} {unit}" if n / step >= 10 else f"{n / step:.1f} {unit}"
    return f"{n} bytes"


def memory_size(n: int) -> str:
    # Memory is counted in steps of 1024, unlike disks.
    return f"{n / 1024**3:.0f} GB" if n >= 1024**3 else f"{n / 1024**2:.0f} MB"


class _Parts:
    def __init__(self) -> None:
        self.items: list[Item] = []

    def add(self, group: str, name: Any, value: Any, good: bool | None = None) -> None:
        name, value = text(name, 200), text(value, 500)
        if name and value:
            key = f"{group}|{sum(i['group'] == group for i in self.items):03}"
            self.items.append(
                {"key": key, "group": group, "name": name, "value": value, "good": good}
            )


def _joined(*parts: Any) -> str:
    return ", ".join(str(p).strip() for p in parts if p not in (None, "", "Unspecified"))


def from_windows(r: dict[str, Any]) -> list[Item]:
    # PowerShell hands a list of one back as that one thing, and most computers have one processor.
    r = {k: v if isinstance(v, list) else [v] for k, v in r.items() if v is not None}
    p = _Parts()
    for c in r.get("cpu") or []:
        p.add("processor", c["name"], _joined(
            f"{c['cores']} cores", f"{c['threads']} threads",
            f"up to {c['mhz'] / 1000:.1f} GHz" if c.get("mhz") else None))  # fmt: skip
    for m in r.get("memory") or []:
        speed = f"{m['mhz']} MHz" if m.get("mhz") else None
        p.add("memory", m["slot"] or "Module", _joined(memory_size(m["bytes"]), speed))
    for g in r.get("graphics") or []:
        p.add("graphics", g["name"], f"Driver {g['driver']}" if g["driver"] else "Driver not named")
    for d in r.get("disks") or []:
        healthy = {"Healthy": True, "Warning": False, "Unhealthy": False}.get(d["health"])
        said = f"Windows says: {d['health'].lower()}" if d["health"] else None
        p.add("disk", d["name"], _joined(size(d["bytes"]), d["kind"], d["bus"], said), healthy)
    for a in r.get("adapters") or []:
        up = a["state"] == "Up"
        p.add("network", a["name"], _joined(a["about"], a["speed"] if up else "Not connected"))
    for b in r.get("bios") or []:
        p.add("system", "Firmware (BIOS)", _joined(b["version"], b["date"]))
    for s in r.get("system") or []:
        p.add("system", "System", _joined(s["name"], f"build {s['build']}", s["bits"]))
        p.add("system", "Installed on", s["installed"])
    if boot := r.get("secure_boot"):
        on = boot[0] == 1
        p.add("security", "Secure Boot", "On" if on else "Off", on)
    chips = [t for t in r.get("tpm") or [] if "trusted platform" in str(t).lower()]
    if chips:
        p.add("security", "Security chip (TPM)", chips[0], True)
    return p.items


def from_linux() -> list[Item]:
    p = _Parts()
    model = platform.processor() or platform.machine()
    try:
        lines = Path("/proc/cpuinfo").read_text().splitlines()
        model = next((x.split(":", 1)[1] for x in lines if x.startswith("model name")), model)
    except OSError:
        pass
    p.add("processor", model, _joined(
        f"{psutil.cpu_count(logical=False) or '?'} cores", f"{psutil.cpu_count()} threads",
        platform.machine()))  # fmt: skip
    p.add("memory", "Installed", memory_size(psutil.virtual_memory().total))
    for d in sorted(Path("/sys/block").glob("*")):
        try:
            sectors = int((d / "size").read_text())
            if sectors and not d.name.startswith(("loop", "ram", "zram")):
                spins = (d / "queue/rotational").read_text().strip() == "1"
                p.add("disk", d.name, _joined(size(sectors * 512), "HDD" if spins else "SSD"))
        except (OSError, ValueError):
            continue
    for name, s in sorted(psutil.net_if_stats().items()):
        if name != "lo":
            p.add("network", name, _joined(
                "Connected" if s.isup else "Not connected",
                f"{s.speed} Mbit/s" if s.isup and s.speed else None))  # fmt: skip
    p.add("system", "System", f"{platform.system()} {platform.release()}")
    return p.items


def hardware() -> Listing:
    items = from_windows(powershell(_PARTS) or {}) if sys.platform == "win32" else from_linux()
    return Listing(items, f"{len(items)} parts named by the system.")
