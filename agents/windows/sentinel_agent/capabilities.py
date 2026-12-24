"""Capability detection. Each probe tries the real thing and reports what happened.

A probe answers "could this device support the feature?", not "is the feature built?". The one
exception is firewall.manage, which also lists the changes this version can make.
Probes only read. None of them changes a setting.
"""

import json
import logging
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import psutil

from .store import KEY_STORAGE

log = logging.getLogger("sentinel.capabilities")
WINDOWS = sys.platform == "win32"

# Every change firewall.py can make. The backend asks for nothing that is not in this list.
ACTIONS = ("block_address", "block_port", "block_program", "firewall_on", "unblock")


@dataclass(frozen=True)
class Result:
    status: str
    detail: str
    data: dict[str, Any] = field(default_factory=dict)


class ProbeError(Exception):
    """The probe itself could not run, so nothing is known about the capability."""


def is_elevated() -> bool:
    if WINDOWS:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def powershell(script: str, argument: Any = None) -> Any:
    """Run one of this package's fixed scripts and parse its JSON.

    Scripts are never put together from outside input. Values travel as JSON in an environment
    variable, so PowerShell cannot take them for code.
    """
    exe = Path(os.environ.get("SystemRoot", r"C:\Windows")).joinpath(
        "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
    )
    prefix = (
        "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
    )
    try:
        run = subprocess.run(
            [str(exe), "-NoProfile", "-NonInteractive", "-Command", prefix + script],
            capture_output=True,
            timeout=45,
            env={**os.environ, "SENTINEL_ARGUMENT": json.dumps(argument)},
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProbeError(type(exc).__name__) from exc
    if run.returncode != 0:
        lines = run.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ProbeError(lines[0][:200] if lines else f"exit code {run.returncode}")
    try:
        return json.loads(run.stdout.decode("utf-8") or "null")
    except ValueError as exc:
        raise ProbeError("unreadable output") from exc


PROBES: dict[str, Callable[[], Result]] = {}


def probe(key: str, *, windows_only: bool = False) -> Callable[..., Callable[[], Result]]:
    def register(fn: Callable[[], Result]) -> Callable[[], Result]:
        def guarded() -> Result:
            if windows_only and not WINDOWS:
                return Result("NOT_TESTED", "This check exists only for Windows.")
            try:
                return fn()
            except psutil.AccessDenied:
                return Result("PERMISSION_REQUIRED", "The operating system denied access.")
            except ProbeError as exc:
                return Result("NOT_TESTED", f"The check could not run: {exc}")
            except Exception as exc:
                log.exception("probe %s failed", key)
                return Result("NOT_TESTED", f"The check failed: {type(exc).__name__}")

        PROBES[key] = guarded
        return guarded

    return register


@probe("system.info")
def _info() -> Result:
    cores = psutil.cpu_count()
    return Result(
        "AVAILABLE",
        f"{cores} logical processors.",
        {"logical_processors": cores, "elevated": is_elevated()},
    )


@probe("system.processes")
def _processes() -> Result:
    total = readable = 0
    for p in psutil.process_iter():
        total += 1
        try:
            p.exe()
            readable += 1
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass
    data = {"visible": total, "path_readable": readable}
    if readable < total:
        return Result(
            "LIMITED", f"{total} processes visible, {readable} with a readable path.", data
        )
    return Result("AVAILABLE", f"{total} processes visible.", data)


@probe("net.connections")
def _connections() -> Result:
    rows = psutil.net_connections("inet")
    owned = sum(1 for c in rows if c.pid)
    data = {"connections": len(rows), "with_process": owned}
    text = f"{len(rows)} connections, {owned} linked to a process."
    return Result("LIMITED" if rows and owned < len(rows) else "AVAILABLE", text, data)


@probe("net.bandwidth")
def _bandwidth() -> Result:
    nics = psutil.net_io_counters(pernic=True)
    if not nics:
        return Result("UNAVAILABLE", "No network interface reports traffic counters.")
    return Result("AVAILABLE", f"Counters on {len(nics)} interfaces.", {"interfaces": len(nics)})


@probe("power.battery")
def _battery() -> Result:
    battery = psutil.sensors_battery() if hasattr(psutil, "sensors_battery") else None
    if battery is None:
        return Result("HARDWARE_REQUIRED", "No battery was found.")
    return Result("AVAILABLE", "Battery level and charging state are readable.")


@probe("files.watch")
def _files() -> Result:
    from . import watch  # Not at the top: it needs Result from here.

    return watch.report()


@probe("identity.key")
def _key() -> Result:
    if WINDOWS:
        return Result(
            "LIMITED",
            "The device key is encrypted for your Windows account (DPAPI), not held in a TPM.",
            {"storage": KEY_STORAGE},
        )
    return Result(
        "LIMITED", "The device key is a file only this account can read.", {"storage": KEY_STORAGE}
    )


@probe("system.services")
def _services() -> Result:
    if WINDOWS:
        count = sum(1 for _ in psutil.win_service_iter())
        return Result("AVAILABLE", f"{count} services visible.", {"services": count})
    if shutil.which("systemctl") and Path("/run/systemd/system").exists():
        return Result("AVAILABLE", "systemd is running.")
    return Result("UNAVAILABLE", "No supported service manager is running.")


@probe("system.startup", windows_only=True)
def _startup() -> Result:
    data = powershell(
        "@{run=@(Get-CimInstance Win32_StartupCommand).Count;"
        "tasks=@(Get-ScheduledTask).Count} | ConvertTo-Json -Compress"
    )
    text = f"{data['run']} startup entries and {data['tasks']} scheduled tasks visible."
    if not is_elevated():
        return Result("LIMITED", text + " Other accounts' tasks may be hidden.", data)
    return Result("AVAILABLE", text, data)


@probe("system.software", windows_only=True)
def _software() -> Result:
    import winreg

    base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    count = 0
    for hive, view in (
        (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
        (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
        (winreg.HKEY_CURRENT_USER, 0),
    ):
        try:
            with winreg.OpenKey(hive, base, 0, winreg.KEY_READ | view) as key:
                count += winreg.QueryInfoKey(key)[0]
        except OSError:
            continue
    return Result("AVAILABLE", f"{count} uninstall entries readable.", {"entries": count})


@probe("defender.status", windows_only=True)
def _defender() -> Result:
    data = powershell(
        "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,"
        "AntivirusSignatureAge,IsTamperProtected,AMRunningMode,QuickScanAge | "
        "ConvertTo-Json -Compress"
    )
    on = data["RealTimeProtectionEnabled"]
    scan_age = data["QuickScanAge"]
    return Result(
        "AVAILABLE",
        f"Defender status is readable. Real-time protection is {'on' if on else 'off'}.",
        {
            "antivirus_enabled": data["AntivirusEnabled"],
            "realtime_enabled": on,
            "signature_age_days": data["AntivirusSignatureAge"],
            "tamper_protected": data["IsTamperProtected"],
            # "Passive Mode" means another antivirus is in charge.
            "running_mode": data["AMRunningMode"],
            # Windows reports a huge number when no quick scan has ever run.
            "quick_scan_age_days": scan_age if scan_age is not None and scan_age < 36500 else None,
        },
    )


@probe("firewall.read", windows_only=True)
def _firewall() -> Result:
    # Casting to string gives True/False; the raw enum would serialise as a number.
    rows = powershell(
        "ConvertTo-Json -Compress @(Get-NetFirewallProfile | "
        "ForEach-Object { @{name=$_.Name; enabled=[string]$_.Enabled} })"
    )
    profiles = {r["name"]: r["enabled"] == "True" for r in rows}
    off = [n for n, enabled in profiles.items() if not enabled]
    text = f"Turned off for: {', '.join(off)}." if off else "On for every network profile."
    return Result("AVAILABLE", f"Firewall state is readable. {text}", {"profiles": profiles})


@probe("firewall.manage", windows_only=True)
def _firewall_manage() -> Result:
    data = {"actions": list(ACTIONS)}
    if is_elevated():
        text = "The agent is running as administrator. Each change still needs your approval."
        return Result("AVAILABLE", text, data)
    text = "Changing rules needs the agent to run as administrator."
    return Result("PERMISSION_REQUIRED", text, data)


@probe("events.security", windows_only=True)
def _events() -> Result:
    if not is_elevated():
        return Result("PERMISSION_REQUIRED", "The Security log needs administrator rights.")
    powershell("Get-WinEvent -LogName Security -MaxEvents 1 | Out-Null; 'true'")
    return Result("AVAILABLE", "The Security log is readable.")


@probe("net.dns", windows_only=True)
def _dns() -> Result:
    count = powershell("@(Get-DnsClientCache).Count | ConvertTo-Json")
    return Result(
        "LIMITED",
        f"{count} cached names readable. Apps with their own encrypted DNS are not visible.",
        {"cached": count},
    )


@probe("net.capture", windows_only=True)
def _capture() -> Result:
    try:
        service = psutil.win_service_get("npcap").as_dict()
    except psutil.NoSuchProcess:
        return Result("UNAVAILABLE", "Npcap is not installed. It is optional.")
    if service["status"] != "running":
        return Result("LIMITED", "Npcap is installed but not running.")
    return Result("AVAILABLE", "Npcap is installed and running.")


@probe("bluetooth.adapter")
def _bluetooth() -> Result:
    if WINDOWS:
        count = powershell(
            "@(Get-PnpDevice -Class Bluetooth -PresentOnly -ErrorAction SilentlyContinue)"
            ".Count | ConvertTo-Json"
        )
        found = bool(count)
    else:
        root = Path("/sys/class/bluetooth")
        found = root.is_dir() and any(root.iterdir())
    if not found:
        return Result("HARDWARE_REQUIRED", "No Bluetooth adapter was found.")
    return Result("AVAILABLE", "A Bluetooth adapter is present.")


@probe("biometric.hello", windows_only=True)
def _hello() -> Result:
    count = powershell(
        "@(Get-PnpDevice -Class Biometric -PresentOnly -ErrorAction SilentlyContinue)"
        ".Count | ConvertTo-Json"
    )
    if not count:
        return Result(
            "HARDWARE_REQUIRED", "No fingerprint or face sensor was found. A Hello PIN may work."
        )
    return Result("NOT_TESTED", "A biometric sensor is present. Sign-in with it was not tested.")


@probe("privacy.usage", windows_only=True)
def _privacy() -> Result:
    from . import privacy  # Not at the top: it needs ProbeError from here.

    listing = privacy.privacy()
    return Result(listing.status, listing.detail)


@probe("agent.autostart", windows_only=True)
def _autostart() -> Result:
    from . import autostart  # Not at the top: it needs powershell() from here.

    on = autostart.state() is not None
    text = "On. The agent starts when you sign in." if on else "Off. You start the agent yourself."
    return Result("AVAILABLE", text, {"on": on})


@probe("agent.alerts", windows_only=True)
def _alerts() -> Result:
    from . import alerts

    if reason := alerts.turned_off():
        return Result("PERMISSION_REQUIRED", reason)
    return Result("AVAILABLE", "This computer can show alerts without the dashboard.")


def detect() -> list[dict[str, Any]]:
    """Run every probe. Four at a time, since PowerShell start-up dominates on Windows."""
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {key: pool.submit(fn) for key, fn in PROBES.items()}
        return [{"key": key, **asdict(f.result())} for key, f in sorted(futures.items())]
