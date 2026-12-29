import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import warnings
from pathlib import Path

import httpx
import psutil
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from sentinel_agent import (
    capabilities,
    defender,
    drill,
    guard,
    inventory,
    runner,
    security_log,
    telemetry,
)
from sentinel_agent.client import Client, ServerError, check_server_url
from sentinel_agent.store import Enrollment, Store

STATUSES = {
    "AVAILABLE", "LIMITED", "UNAVAILABLE", "PERMISSION_REQUIRED", "HARDWARE_REQUIRED",
    "OS_RESTRICTED", "FUTURE_COMPATIBLE", "NOT_TESTED",
}  # fmt: skip


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def test_probes_run_on_this_machine():
    found = {c["key"]: c for c in capabilities.detect()}
    assert set(found) == set(capabilities.PROBES)
    for c in found.values():
        assert c["status"] in STATUSES and 0 < len(c["detail"]) <= 500
        json.dumps(c["data"])
    assert found["system.processes"]["data"]["visible"] > 0


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
@pytest.mark.parametrize(
    "key", ["firewall.read", "system.startup", "system.software", "net.dns", "defender.status"]
)
def test_windows_probes_really_answer(key):
    result = capabilities.PROBES[key]()
    assert result.status in ("AVAILABLE", "LIMITED"), result.detail


@pytest.mark.parametrize(
    "error,status",
    [
        (psutil.AccessDenied(), "PERMISSION_REQUIRED"),
        (capabilities.ProbeError("no"), "NOT_TESTED"),
        (KeyError("x"), "NOT_TESTED"),
    ],
)
def test_probe_failure_is_never_reported_as_available(monkeypatch, error, status):
    monkeypatch.setattr(capabilities, "PROBES", {})

    @capabilities.probe("x")
    def _x():
        raise error

    assert capabilities.PROBES["x"]().status == status


def test_missing_battery_is_hardware_required(monkeypatch):
    monkeypatch.setattr(capabilities.psutil, "sensors_battery", lambda: None, raising=False)
    assert capabilities.PROBES["power.battery"]().status == "HARDWARE_REQUIRED"


def fake_run(code, out=b"", err=b""):
    return lambda *a, **k: subprocess.CompletedProcess(a, code, out, err)


def test_powershell_failures_raise(monkeypatch):
    monkeypatch.setattr(subprocess, "run", fake_run(1, err=b"Access denied\nmore"))
    with pytest.raises(capabilities.ProbeError, match="^Access denied$"):
        capabilities.powershell("x")
    monkeypatch.setattr(subprocess, "run", fake_run(0, out=b"not json"))
    with pytest.raises(capabilities.ProbeError, match="unreadable"):
        capabilities.powershell("x")


def test_firewall_parsing(monkeypatch):
    monkeypatch.setattr(capabilities, "WINDOWS", True)
    rows = b'[{"name":"Domain","enabled":"True"},{"name":"Public","enabled":"False"}]'
    monkeypatch.setattr(subprocess, "run", fake_run(0, out=rows))
    result = capabilities.PROBES["firewall.read"]()
    assert result.data == {"profiles": {"Domain": True, "Public": False}}
    assert "Turned off for: Public" in result.detail


def test_reading_shape():
    r = telemetry.reading()
    assert 0 <= r["cpu_percent"] <= 100 and r["memory_total_bytes"] > 0
    assert r["battery_percent"] is None or 0 <= r["battery_percent"] <= 100


@pytest.mark.parametrize("build,name", [(19045, "Windows 10"), (22631, "Windows 11")])
def test_windows_version(build, name):
    assert telemetry.windows_name(build, "Professional").startswith(name)


@pytest.mark.parametrize(
    "url,ok",
    [
        ("http://127.0.0.1:8765", True),
        ("http://localhost:8765/", True),
        ("https://192.168.1.5:8765", True),
        ("http://192.168.1.5:8765", False),
        ("http://127.0.0.1.evil.example", False),
        ("ftp://127.0.0.1", False),
        ("127.0.0.1:8765", False),
    ],
)
def test_plain_http_only_to_this_machine(url, ok):
    if ok:
        check_server_url(url)
    else:
        with pytest.raises(ValueError):
            check_server_url(url)


def test_store_round_trip(tmp_path):
    store, key = Store(tmp_path / "s"), new_key()
    assert store.load() is None
    e = Enrollment("http://127.0.0.1:1", "id", "name", None, 30)
    store.save(e, key)
    loaded, loaded_key = store.load()
    assert loaded == e and loaded_key.private_numbers() == key.private_numbers()
    if sys.platform != "win32":
        assert (tmp_path / "s" / "device.key").stat().st_mode & 0o077 == 0
    store.clear()
    assert store.load() is None


def client_for(handler):
    return Client("http://127.0.0.1:1", new_key(), "id", transport=httpx.MockTransport(handler))


@pytest.mark.parametrize(
    "command,expected",
    [
        ("app.exe --password hunter2 -x", "app.exe --password *** -x"),
        ('app /api-key "a b" /s', "app /api-key *** /s"),
        ("app https://x.example/?token=abc", "app https://x.example/?token=***"),
        ('"C:\\Program Files\\Password Manager\\pm.exe" /start', None),
        ("svchost.exe -k netsvcs -p", None),
    ],
)
def test_secrets_are_masked_before_sending(command, expected):
    assert inventory.redact(command) == (expected or command)


def test_per_user_services_keep_one_name():
    names = ["cbdhsvc_5a3f2", "OneSyncSvc_5a3f2", "WpnUserService_5a3f2", "Tool_2024", "Spooler"]
    suffixes = inventory.session_suffixes(names)
    assert [inventory.stable_name(n, suffixes) for n in names] == [
        "cbdhsvc", "OneSyncSvc", "WpnUserService", "Tool_2024", "Spooler",
    ]  # fmt: skip


def test_startup_rows_become_items():
    run = {"source": "run", "name": "Sync", "location": "HKCU", "command": "a.exe", "enabled": None}
    task = {
        "source": "task", "name": "Update", "location": "\\Vendor\\", "command": "",
        "user": "SYSTEM", "enabled": False,
    }  # fmt: skip
    items = inventory.startup_items([{**run, "user": "a"}, {**run, "user": "b"}, task])
    assert len({i["key"] for i in items}) == 3
    assert items[2]["command"] is None and items[2]["enabled"] is False


def test_large_lists_are_cut_and_say_so():
    items = [{"key": f"{n:05}", "name": "x" * 400} for n in range(2999, -1, -1)]
    kept, truncated = inventory.fit(items)
    assert truncated and kept[0]["key"] == "00000"
    assert len(json.dumps(kept, separators=(",", ":"))) <= inventory.MAX_BYTES + 2
    assert inventory.fit(items[:5]) == (sorted(items[:5], key=lambda i: i["key"]), False)


def test_failed_list_is_not_reported_as_empty(monkeypatch):
    def broken():
        raise KeyError("x")

    monkeypatch.setitem(inventory.COLLECTORS, "processes", inventory.Collector(broken, 60))
    r = inventory.report("processes")
    assert r["status"] == "NOT_TESTED" and "KeyError" in r["detail"]


def test_process_list_contains_this_test():
    r = inventory.report("processes")
    me = [i for i in r["items"] if i["pid"] == psutil.Process().pid]
    assert len(me) == 1 and me[0]["path"] and "command" not in me[0]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
# Windows Server may keep no privacy record. test_privacy.py reads one of its own.
@pytest.mark.parametrize(
    "kind", [k for k in inventory.COLLECTORS if k not in ("privacy", "neighbors")]
)
def test_windows_lists_really_answer(kind):
    r = inventory.report(kind)
    assert r["status"] in ("AVAILABLE", "LIMITED"), r["detail"]
    # A healthy computer has no detections.
    assert r["items"] or kind == "defender", r["detail"]
    assert len({i["key"] for i in r["items"]}) == len(r["items"])


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
@pytest.mark.parametrize("kind", ["services", "startup", "software"])
def test_windows_lists_are_stable(kind):
    first, second = ({i["key"] for i in inventory.report(kind)["items"]} for _ in range(2))
    assert first == second


@pytest.fixture
def no_checks(monkeypatch):
    monkeypatch.setattr(guard, "COLLECTORS", {})
    monkeypatch.setattr(guard, "WINDOWS", False)
    monkeypatch.setattr(runner, "detect", lambda: [])
    monkeypatch.setattr(runner, "reading", dict)
    monkeypatch.setattr(runner, "backoff", lambda n: 0)
    monkeypatch.setattr(runner, "pause", lambda *_: False)


def test_revocation_stops_reporting_but_not_the_checks(monkeypatch, no_checks):
    body, sent, checks = {"error": {"code": "device_revoked", "message": "revoked"}}, [], []
    stop, revoked = threading.Event(), []

    def handler(request):
        sent.append(request.url.path)
        return httpx.Response(403, json=body)

    def check(self, stop, linked, after_each):
        checks.append(linked)
        if len(checks) == 3:
            stop.set()

    monkeypatch.setattr(guard.Guard, "check", check)
    with pytest.raises(runner.Revoked):
        runner.run(client_for(handler), 0, stop, once=True)
    sent.clear()
    checks.clear()
    runner.run(client_for(handler), 0, stop, connect=revoked.append)
    assert len(sent) == 1 and checks == [True, False, False]
    assert set(revoked) == {"id"}, "a revoked identity must be recognised, not used again"


def test_loop_recovers_after_an_outage(no_checks):
    stop, calls = threading.Event(), []

    def handler(request):
        calls.append(request.url.path)
        if len(calls) == 1:
            raise httpx.ConnectError("down")
        if len(calls) == 2:
            return httpx.Response(502, text="<html>")
        if request.method == "PUT":
            return httpx.Response(204)
        stop.set()
        return httpx.Response(200, json={"heartbeat_interval_seconds": 30})

    runner.run(client_for(handler), 30, stop)
    assert [c.rsplit("/", 1)[1] for c in calls] == ["capabilities"] * 3 + ["heartbeat"]


def test_once_reports_failure(no_checks):
    with pytest.raises((ServerError, httpx.HTTPError)):
        runner.run(client_for(lambda _: httpx.Response(500)), 30, threading.Event(), once=True)


def test_backoff_is_bounded():
    assert 3.5 <= runner.backoff(1) <= 5
    assert runner.backoff(1000) <= runner.MAX_BACKOFF_SECONDS


def test_lists_wait_until_they_are_delivered():
    sent = []

    def handler(request):
        kind = json.loads(request.content)["kind"]
        sent.append(kind)
        # "b" is refused for good, "c" fails for now.
        return httpx.Response({"a": 204, "b": 422, "c": 503}[kind])

    client, outbox = client_for(handler), {k: {"kind": k} for k in "abc"}
    for _ in range(2):
        with pytest.raises(ServerError):
            runner.send_lists(client, outbox, threading.Event())
    assert sent == ["a", "b", "c", "c"] and list(outbox) == ["c"]


def log_row(id=4625, at="2026-12-22T10:00:00Z", **over):
    return {
        "id": id, "at": at, "user": "sam", "group": None, "member": None, "source": "-",
        "type": "2", "why": "0xC000006A", **over,
    }  # fmt: skip


def test_security_log_is_counted_per_account_and_address():
    lan = {"source": "::ffff:192.168.1.9", "type": "3"}
    items = security_log.summarize(
        [log_row(**lan), log_row(**lan, at="2026-12-22T09:00:00Z"), log_row(source="127.0.0.1")]
    )
    assert [(i["source"], i["method"], i["count"]) for i in items] == [
        ("192.168.1.9", "network", 2), (None, "console", 1),
    ]  # fmt: skip
    assert items[0]["first_at"] < items[0]["last_at"]


def test_a_password_typed_as_the_name_never_leaves_the_computer():
    items = security_log.summarize([log_row(user="hunter2", why="0xC0000064")])
    assert items[0]["account"] is None and "hunter2" not in json.dumps(items)
    [item] = security_log.summarize([log_row(user="samantha@example.com")])
    assert item["account"] == "sa***@example.com" and "samantha" not in json.dumps(item)


def test_security_log_skips_what_the_rules_do_not_need():
    rows = [
        log_row(4624, type="3"),  # from this computer
        log_row(4732, group="S-1-5-32-545", member="PC\\bob"),  # ordinary users group
        log_row(9999),
    ]
    assert security_log.summarize(rows) == []
    [item] = security_log.summarize([log_row(4732, group="S-1-5-32-544", member="PC\\bob")])
    assert (item["event"], item["account"], item["method"]) == ("admin_added", "PC\\bob", None)


@pytest.mark.parametrize("recorded,status", [(True, "AVAILABLE"), (False, "LIMITED")])
def test_security_log_says_when_windows_records_no_failures(monkeypatch, recorded, status):
    monkeypatch.setattr(security_log, "is_elevated", lambda: True)
    monkeypatch.setattr(security_log, "powershell", lambda _: {"full": False, "rows": []})
    monkeypatch.setattr(security_log, "records_failures", lambda: recorded)
    listing = security_log.security_log()
    assert listing.status == status and ("not set to record" in listing.detail) != recorded


def test_security_log_needs_administrator(monkeypatch):
    monkeypatch.setattr(security_log, "is_elevated", lambda: False)
    assert security_log.security_log().status == "PERMISSION_REQUIRED"


@pytest.mark.skipif(
    sys.platform != "win32" or not os.environ.get("CI"),
    reason="makes a failed sign-in and a user account, so only on a throwaway Windows machine",
)
def test_windows_security_log_shows_real_events():
    import ctypes

    assert security_log.records_failures() is True
    advapi, token = ctypes.WinDLL("advapi32"), ctypes.c_void_p()
    made_up = "sentinel-no-such-user"
    for _ in range(3):
        assert not advapi.LogonUserW(made_up, ".", "wrong", 2, 0, ctypes.byref(token))
    password = "Aa1!" + os.urandom(12).hex()[:10]
    subprocess.run(["net", "user", "sentineltest", password, "/add"], check=True)
    group = ["net", "localgroup", "Administrators", "sentineltest", "/add"]
    try:
        subprocess.run(group, check=True)
        # Windows writes these a moment later.
        for _ in range(10):
            listing = security_log.security_log()
            if any(i["event"] == "admin_added" for i in listing.items):
                break
            time.sleep(2)
    finally:
        subprocess.run(["net", "user", "sentineltest", "/delete"], check=True)
    assert listing.status == "AVAILABLE", listing.detail
    found = {(i["event"], (i["account"] or "").lower().split("\\")[-1]) for i in listing.items}
    assert ("account_created", "sentineltest") in found
    assert ("admin_added", "sentineltest") in found
    failed = [i for i in listing.items if i["event"] == "signin_failed" and not i["source"]]
    assert sum(i["count"] for i in failed) >= 3
    assert made_up not in json.dumps(listing.items)


def detection_row(**over):
    return {
        "id": "{A}", "threat": "1", "name": "Trojan:Win32/Example", "severity": 5,
        "executed": False, "status": 3, "resources": [r"file:_C:\x\a.exe"],
        "first": "2026-12-20T10:00:00Z", "last": "2026-12-20T10:01:00Z", **over,
    }  # fmt: skip


@pytest.mark.parametrize(
    "status,expected",
    [
        (None, "found"),
        (0, "found"),
        (1, "found"),
        (2, "stopped"),
        (3, "stopped"),
        (4, "stopped"),
        (5, "allowed"),
        (6, "stopped"),
        (102, "failed"),
        (107, "failed"),
    ],
)
def test_defender_outcome(status, expected):
    [item] = defender.summarize([detection_row(status=status)])
    assert item["outcome"] == expected


def test_defender_sends_paths_but_no_commands_or_web_addresses():
    resources = [
        r"CmdLine:_C:\x\a.exe --password hunter2", r"webfile:_C:\x\b.exe|https://example.com/b",
        r"containerfile:_C:\x\a.zip", r"file:_C:\x\a.zip->inside.exe", "process:_pid:12",
    ]  # fmt: skip
    [item] = defender.summarize([detection_row(resources=resources)])
    assert (item["path"], item["files"]) == (r"C:\x\a.zip", 1)
    assert "hunter2" not in json.dumps(item) and "example.com" not in json.dumps(item)


def test_defender_rows_with_gaps():
    empty = detection_row(name=None, severity=None, executed=None, status=None, resources=None)
    [item] = defender.summarize([{**empty, "last": None}])
    assert item["name"] == "Threat 1" and item["severity"] == "unknown" and item["path"] is None
    assert item["first_at"] == item["last_at"]
    assert defender.summarize([detection_row(first=None, last=None)]) == []


@pytest.mark.parametrize("admin,status", [(True, "AVAILABLE"), (False, "LIMITED")])
def test_no_detections_is_only_trusted_from_an_administrator(monkeypatch, admin, status):
    monkeypatch.setattr(defender, "powershell", lambda _: {"full": False, "rows": []})
    monkeypatch.setattr(defender, "is_elevated", lambda: admin)
    assert defender.defender().status == status


@pytest.mark.skipif(
    sys.platform != "win32" or not os.environ.get("CI"),
    reason="writes the harmless EICAR test file, so only on a throwaway Windows machine",
)
def test_windows_defender_detection_is_read_for_real(tmp_path):
    # Put together here, so that no antivirus reacts to this source file.
    eicar = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!$H+H*"
    # Windows shortens the temporary folder to RUNNER~1, which a scanner may not accept.
    folder = tmp_path.resolve() / "scan"
    folder.mkdir()

    def powershell(script):
        command = ["powershell", "-NoProfile", "-Command", script]
        run = subprocess.run(command, capture_output=True, text=True)
        return f"{run.stdout}{run.stderr}"

    # GitHub turns most of Defender off and excludes whole drives. Turn it back on
    # before the file is written, so that nothing remembers the file as excluded.
    turn_on = """
      # Defender restarts itself now and then, and answers 0x800106ba meanwhile.
      foreach ($i in 1..8) {
        foreach ($p in (Get-MpPreference).ExclusionPath) { Remove-MpPreference -ExclusionPath $p }
        Set-MpPreference -DisableRealtimeMonitoring $false -DisableIOAVProtection $false
        Start-Sleep 10
        $on = (Get-MpComputerStatus).RealTimeProtectionEnabled
        if ($on -and -not (Get-MpPreference).ExclusionPath) { break }
      }
      Get-MpComputerStatus | Format-List AM*, *Enabled, AntivirusSignature*
      Get-MpPreference | Format-List Excl*, Disable*, *Action*, *Threat*, MAPS*
    """
    log = powershell(turn_on)
    (folder / "test.com").write_text(eicar)
    log += powershell(f"""
      foreach ($i in 1..3) {{
        & "$env:ProgramFiles\\Windows Defender\\MpCmdRun.exe" -Scan -ScanType 3 -File '{folder}'
        "exit code $LASTEXITCODE, file still there: $(Test-Path '{folder}\\test.com')"
        if (Get-MpThreatDetection) {{ break }}
        Start-Sleep 10
      }}
      Get-MpThreatDetection | Format-List *
      Get-MpThreat | Format-List *
      Get-WinEvent 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 15 |
        Format-List TimeCreated, Id, Message
    """)
    for _ in range(20):
        listing = defender.defender()
        found = [i for i in listing.items if "EICAR" in i["name"].upper()]
        if found:
            break
        time.sleep(3)
    assert found, f"{listing.detail} {log}"
    warnings.warn(str(found), stacklevel=1)
    assert found[0]["severity"] == "high" and found[0]["path"].lower().endswith("test.com")

    # Defender is on now, which is the only chance to try the drill with the test virus.
    # It can restart during the drill, which then rightly says that it could not try. A miss counts.
    for _ in range(3):
        result = []
        drill.run(tmp_path / "agent", result.append, virus=True)
        [virus] = [r for r in result if r.id == "virus"]
        warnings.warn(str(virus), stacklevel=1)
        if virus.outcome != "untried":
            break
        log = powershell(turn_on)
    assert virus.outcome == "caught" and "EICAR" in virus.detail, log
    assert not list(Path(tempfile.gettempdir()).glob("sentinel-x-drill-*"))
