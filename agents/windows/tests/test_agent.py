import json
import subprocess
import sys
import threading

import httpx
import psutil
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from sentinel_agent import capabilities, runner, telemetry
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
@pytest.mark.parametrize("key", ["firewall.read", "system.startup", "system.software", "net.dns"])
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


def test_revocation_stops_the_loop(monkeypatch):
    monkeypatch.setattr(runner, "detect", lambda: [])
    body = {"error": {"code": "device_revoked", "message": "revoked"}}
    with pytest.raises(runner.Revoked):
        runner.run(client_for(lambda _: httpx.Response(403, json=body)), 30, threading.Event())


def test_loop_recovers_after_an_outage(monkeypatch):
    monkeypatch.setattr(runner, "detect", lambda: [])
    monkeypatch.setattr(runner, "reading", dict)
    monkeypatch.setattr(runner, "backoff", lambda n: 0)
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


def test_once_reports_failure():
    with pytest.raises((ServerError, httpx.HTTPError)):
        runner.run(client_for(lambda _: httpx.Response(500)), 30, threading.Event(), once=True)


def test_backoff_is_bounded():
    assert 3.5 <= runner.backoff(1) <= 5
    assert runner.backoff(1000) <= runner.MAX_BACKOFF_SECONDS
