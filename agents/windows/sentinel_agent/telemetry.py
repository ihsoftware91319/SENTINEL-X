"""Host facts and resource readings. Anything that cannot be measured is None, never zero."""

import platform
import sys
import time
from pathlib import Path
from typing import Any

import psutil


def _registry(path: str, name: str) -> str | None:
    if sys.platform != "win32":
        return None
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            return str(winreg.QueryValueEx(key, name)[0]).strip() or None
    except OSError:
        return None


def _dmi(name: str) -> str | None:
    try:
        return Path("/sys/class/dmi/id", name).read_text("utf-8").strip() or None
    except OSError:
        return None


def windows_name(build: int, edition: str | None) -> str:
    """Windows 11 still reports itself as version 10; only the build number tells them apart."""
    family = "Windows 11" if build >= 22000 else "Windows 10"
    suffix = f" {edition}" if edition else ""
    return f"{family}{suffix} (build {build})"


def host_facts() -> dict[str, str | None]:
    if sys.platform == "win32":
        bios = r"HARDWARE\DESCRIPTION\System\BIOS"
        edition = _registry(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID")
        return {
            "platform": "windows",
            "manufacturer": _registry(bios, "SystemManufacturer"),
            "model": _registry(bios, "SystemProductName"),
            "os_version": windows_name(sys.getwindowsversion().build, edition),
        }
    try:
        os_name = platform.freedesktop_os_release().get("PRETTY_NAME")
    except OSError:
        os_name = None
    return {
        "platform": "linux",
        "manufacturer": _dmi("sys_vendor"),
        "model": _dmi("product_name"),
        "os_version": os_name or f"Linux {platform.release()}",
    }


def reading() -> dict[str, Any]:
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage(Path.home().anchor)
    net = psutil.net_io_counters()
    battery = psutil.sensors_battery() if hasattr(psutil, "sensors_battery") else None
    return {
        "cpu_percent": psutil.cpu_percent(interval=1),
        "memory_percent": memory.percent,
        "memory_total_bytes": memory.total,
        "disk_percent": disk.percent,
        "disk_total_bytes": disk.total,
        "battery_percent": min(100.0, max(0.0, round(battery.percent, 1))) if battery else None,
        "battery_charging": bool(battery.power_plugged) if battery else None,
        "net_sent_bytes": net.bytes_sent if net else None,
        "net_recv_bytes": net.bytes_recv if net else None,
        "uptime_seconds": max(0, int(time.time() - psutil.boot_time())),
    }
