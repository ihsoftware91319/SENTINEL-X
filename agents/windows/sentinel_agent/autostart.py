"""Starting the agent when you sign in to Windows. Off until you turn it on.

It is an ordinary entry in Task Scheduler with a plain name, and the agent shows a notification
each time it starts this way. It runs with normal rights, never as administrator: the program files
are in a folder that any of your programs can change, so malware could use an administrator task to
gain full control without asking.
"""

import os
import sys
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from .capabilities import ProbeError, powershell

NAME = "SENTINEL X agent"

# Started again within five minutes if it stops by itself. A second copy is never started. The
# TimeTrigger does that: the repetition of a LogonTrigger only begins with the next sign-in, so on
# its own it left the agent off after an update until then.
_TASK = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>SENTINEL X</Author>
    <Description>{about}</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
    <TimeTrigger>
      <Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Hidden>false</Hidden>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>
      <Arguments>{arguments}</Arguments>
      <WorkingDirectory>{folder}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>"""
_ABOUT = (
    "Checks this computer for suspicious activity while you are signed in. You turned this on. "
    "To turn it off, run: sentinel-agent autostart off"
)

_WHO = "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value | ConvertTo-Json -Compress"
_ON = r"""
$a = $env:SENTINEL_ARGUMENT | ConvertFrom-Json
[void](Register-ScheduledTask -TaskName $a.name -TaskPath '\' -Xml $a.xml -Force)
Start-ScheduledTask -TaskName $a.name -TaskPath '\'
'true'
"""
_START = r"""
$a = $env:SENTINEL_ARGUMENT | ConvertFrom-Json
Start-ScheduledTask -TaskName $a.name -TaskPath '\'
'true'
"""
_OFF = r"""
$a = $env:SENTINEL_ARGUMENT | ConvertFrom-Json
$found = @(Get-ScheduledTask | Where-Object { $_.TaskName -eq $a.name -and $_.TaskPath -eq '\' })
foreach ($t in $found) { $t | Stop-ScheduledTask; $t | Unregister-ScheduledTask -Confirm:$false }
ConvertTo-Json -Compress $found.Count
"""
_STATE = r"""
$a = $env:SENTINEL_ARGUMENT | ConvertFrom-Json
$found = @(Get-ScheduledTask | Where-Object { $_.TaskName -eq $a.name -and $_.TaskPath -eq '\' })
$out = $null
if ($found.Count) {
  $t = $found[0]
  $out = @{state=[string]$t.State; command=[string]$t.Actions[0].Execute;
    level=[string]$t.Principal.RunLevel;
    returns=@($t.Triggers | Where-Object {
      $_.CimClass.CimClassName -eq 'MSFT_TaskTimeTrigger' }).Count -gt 0}
}
ConvertTo-Json -Compress $out
"""


def task(user: str, python: Path, folder: Path, own_folder: bool) -> str:
    """The Task Scheduler entry. `own_folder` when the agent's data is not in its usual place."""
    # -P keeps Python from loading code from the folder it is started in.
    arguments = "-P -m sentinel_agent.cli run --background"
    if own_folder:
        arguments += f' --dir "{folder}"'
    values = {
        "about": _ABOUT, "user": user, "command": str(python), "arguments": arguments,
        "folder": str(folder),
    }  # fmt: skip
    return _TASK.format(**{k: escape(v) for k, v in values.items()})


def turn_on(folder: Path) -> None:
    if sys.platform != "win32":
        raise ProbeError("Automatic start exists only for Windows.")
    # The variant of Python without a console window.
    python = Path(sys.executable).with_name("pythonw.exe")
    if not python.exists():
        raise ProbeError(f"{python} is missing. Run scripts/setup.sh again.")
    folder.mkdir(parents=True, exist_ok=True)
    xml = task(powershell(_WHO), python, folder, "SENTINEL_AGENT_DIR" in os.environ)
    powershell(_ON, {"name": NAME, "xml": xml})


def resume(folder: Path, running: bool) -> bool:
    """After an update: start the agent again if automatic start is on. Returns whether it is on.

    Entries made before 0.7.1 did not bring the agent back by themselves, so they are replaced.
    """
    found = state()
    if found is None:
        return False
    if not found["returns"]:
        turn_on(folder)
    elif not running:
        powershell(_START, {"name": NAME})
    return True


def turn_off() -> bool:
    """Whether it was on. Also stops the agent that was started this way."""
    if sys.platform != "win32":
        raise ProbeError("Automatic start exists only for Windows.")
    return bool(powershell(_OFF, {"name": NAME}))


def state() -> dict[str, Any] | None:
    """None when automatic start is off, also when someone disabled it in Task Scheduler."""
    found = powershell(_STATE, {"name": NAME})
    return found if found and found["state"] != "Disabled" else None
