"""Alerts on this computer itself, as ordinary Windows notifications. No dashboard is needed."""

import sys

from .capabilities import ProbeError, powershell

# Texts are added as text nodes, so nothing in them can become markup or code. The registry entry
# belongs to this account only and gives the notification its name.
_PREPARE = r"""
[void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime]
$app = 'SentinelX.Agent'
$key = "HKCU:\Software\Classes\AppUserModelId\$app"
if (-not (Test-Path $key)) {
  [void](New-Item $key -Force)
  [void](New-ItemProperty $key -Name DisplayName -Value 'SENTINEL X' -Force)
}
$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app)
$setting = 'Unknown'
try { $setting = [string]$notifier.Setting } catch { }
"""
_SETTING = _PREPARE + "ConvertTo-Json -Compress $setting"
_SHOW = (
    _PREPARE
    + r"""
if ($setting -notlike 'Disabled*') {
  $a = $env:SENTINEL_ARGUMENT | ConvertFrom-Json
  $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
  $xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text/><text/></binding>' +
    '</visual></toast>')
  $texts = $xml.GetElementsByTagName('text')
  [void]$texts.Item(0).AppendChild($xml.CreateTextNode($a.title))
  [void]$texts.Item(1).AppendChild($xml.CreateTextNode($a.body))
  $notifier.Show((New-Object Windows.UI.Notifications.ToastNotification $xml))
  Start-Sleep -Milliseconds 500
}
ConvertTo-Json -Compress $setting
"""
)

OFF = "Notifications for SENTINEL X are turned off in Windows Settings, under Notifications."


def clean(text: str) -> str:
    """Control characters are not allowed in the notification format."""
    return "".join(c if c.isprintable() or c == "\n" else " " for c in text)[:400]


def turned_off() -> str | None:
    """Why no alert would appear, if that is known."""
    return OFF if str(powershell(_SETTING)).startswith("Disabled") else None


def show(title: str, body: str) -> None:
    """Raises ProbeError when Windows did not take it. Do Not Disturb can still keep it quiet."""
    if sys.platform != "win32":
        return  # The log line is the alert there.
    setting = powershell(_SHOW, {"title": clean(title), "body": clean(body)})
    if str(setting).startswith("Disabled"):
        raise ProbeError(OFF)
