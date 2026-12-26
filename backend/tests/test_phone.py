"""The door for phones: a real server with both listeners, and what it refuses."""

import asyncio
import contextlib
import hashlib
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import time

import httpx
import pytest
from conftest import API, CSRF, PASSWORD, FakeDevice
from sentinel_core.local import ProbeError

from sentinel_backend import cli, phone
from sentinel_backend.app import create_app
from sentinel_backend.config import Settings, home_only

EVENT = {
    "fingerprint": "ab" * 32, "rule": "app.accessibility", "level": "suspicious",
    "evidence": "INFERRED", "title": "An app can control the screen", "reason": "r", "action": "a",
    "facts": [], "seen": [], "subjects": ["app:com.example.bad"],
    "first_at": "2026-12-01T10:00:00Z", "last_at": "2026-12-01T10:00:00Z",
    "noticed_at": "2026-12-01T10:00:00Z",
}  # fmt: skip


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.parametrize("address", ["8.8.8.8", "0.0.0.0", "127.0.0.1", "laptop", "::1", ""])
def test_only_home_network_addresses(address):
    with pytest.raises(ValueError):
        home_only(address)


def test_home_addresses_are_accepted():
    assert [home_only(a) for a in ("192.168.1.10", "10.0.0.2")]


def test_events_of_a_phone_join_by_app(owner, new_code, app):
    d = FakeDevice(owner)
    assert d.enroll(new_code(), platform="android").status_code == 201
    other = {**EVENT, "fingerprint": "cd" * 32, "rule": "app.hidden"}
    for _ in range(2):  # Sent again after a lost answer.
        assert d.send("POST", "events", {"events": [EVENT, other]}).status_code == 200
    [incident] = owner.get(f"{API}/incidents").json()["items"]
    assert incident["shared"] == ["app:com.example.bad"] and len(incident["events"]) == 2


@pytest.fixture
def server(tmp_path, monkeypatch):
    """Both listeners on this machine. Loopback stands in for the home network address."""
    ports = free_port(), free_port()
    env = {
        **os.environ, "SENTINEL_DATA_DIR": str(tmp_path / "data"),
        "SENTINEL_PHONE_HOST": "127.0.0.1", "SENTINEL_PORT": str(ports[0]),
        "SENTINEL_PHONE_PORT": str(ports[1]),
    }  # fmt: skip
    process = subprocess.Popen(
        [sys.executable, "-m", "sentinel_backend.cli", "serve"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )  # fmt: skip
    token = None
    for line in process.stdout:
        if found := re.search(r"Setup token: (\S+)", line):
            token = found[1]
        if "Uvicorn running" in line:
            break
    assert token, "server did not start"
    for _ in range(50):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", ports[1])) == 0:
                break
        time.sleep(0.1)
    yield process, f"http://127.0.0.1:{ports[0]}", f"https://127.0.0.1:{ports[1]}", token, tmp_path
    if process.poll() is None:
        process.terminate()
    process.communicate(timeout=10)


def test_dashboard_stays_home_and_the_phone_gets_in(server):
    process, home, door, token, tmp = server
    pem = (tmp / "data" / "phone-cert.pem").read_text()
    context = ssl.create_default_context(cadata=pem)
    with (
        httpx.Client(base_url=home, headers=CSRF, trust_env=False) as owner,
        httpx.Client(base_url=door, headers=CSRF, verify=context, trust_env=False) as lan,
    ):
        body = {"setup_token": token, "username": "owner", "password": PASSWORD}
        # Nothing but the agent endpoints exists behind the door, not even with the right token.
        assert lan.post(f"{API}/auth/setup", json=body).status_code == 404
        assert owner.post(f"{API}/auth/setup", json=body).status_code == 201
        cookies = dict(owner.cookies)
        for path in ("/", f"{API}/health", f"{API}/devices", f"{API}/agent/../devices"):
            assert lan.get(path, cookies=cookies).status_code == 404, path

        system = owner.get(f"{API}/system").json()
        assert system["phone_address"] == door.removeprefix("https://")
        served = ssl.get_server_certificate(("127.0.0.1", lan.base_url.port))
        actual = hashlib.sha256(ssl.PEM_cert_to_DER_cert(served)).hexdigest()
        assert system["phone_fingerprint"] == actual
        assert not system["tls"] and system["phone_problem"] is None

        code = owner.post(f"{API}/enrollment/codes").json()["code"]
        d = FakeDevice(lan)
        assert d.enroll(code, platform="android").status_code == 201
        assert d.send("POST", "heartbeat", {}).status_code == 200
        assert owner.get(f"{API}/devices/{d.id}").json()["presence"] == "online"

    if sys.platform != "win32":
        process.send_signal(signal.SIGINT)
        started = time.monotonic()
        output, _ = process.communicate(timeout=10)
        assert time.monotonic() - started < 8 and "Traceback" not in output, output


def test_the_setting_is_checked_too():
    for address in ("0.0.0.0", "8.8.8.8", "laptop"):
        with pytest.raises(ValueError, match="home network|not an address"):
            Settings(phone_host=address)


def door(tmp_path, find):
    settings = Settings(data_dir=tmp_path / "data", dashboard_dir=tmp_path / "none")
    settings.phone_port = free_port()
    app = create_app(settings)
    made = cli._door(app, settings, "auto", background=False)
    made._find = find
    return made


def test_a_taken_port_does_not_stop_the_dashboard(tmp_path, capsys):
    d = door(tmp_path, lambda: "127.0.0.1")

    async def run():
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", d._settings.phone_port))
            taken.listen()
            await d.look()
            await d.look()
        assert d.address is None and d.problem
        # Free again: it opens by itself.
        await d.look()
        assert d.address == "127.0.0.1" and d.problem is None
        await d.close()

    asyncio.run(run())
    assert capsys.readouterr().err.count("Phones cannot connect") == 1


def test_the_door_follows_the_address(tmp_path, monkeypatch, capsys):
    """Wi-Fi comes late, then the router gives another address, then the listener dies."""
    now = [None]

    def find():
        if now[0] is None:
            raise ValueError("this computer is not connected to a network")
        return now[0]

    d = door(tmp_path, find)

    def reaches(address):
        context = ssl._create_unverified_context()
        url = f"https://{address}:{d._settings.phone_port}{API}/agent/heartbeat"
        # 422 comes from the app itself: the signature headers are missing.
        return httpx.post(url, verify=context, trust_env=False).status_code == 422

    async def run():
        await d.look()
        assert d.address is None and "not connected" in d.problem
        assert not d._settings.phone_cert.exists()
        for address in ("127.0.0.1", "127.0.0.2"):
            now[0] = address
            await d.look()
            assert d.address == address
            assert await asyncio.to_thread(reaches, address)
        with socket.socket() as s:
            assert s.connect_ex(("127.0.0.1", d._settings.phone_port)) != 0
        await d._task_dies()
        await d.look()
        assert await asyncio.to_thread(reaches, "127.0.0.2")
        now[0] = None
        await d.look()
        assert d.address is None and d._task is None

    async def dies():
        d._server.should_exit = True
        await d._task

    d._task_dies = dies
    asyncio.run(run())
    out = capsys.readouterr()
    assert out.out.count("Phones on your home network") == 2 and "Traceback" not in out.err


def test_a_public_address_opens_nothing(tmp_path, capsys):
    settings = Settings(data_dir=tmp_path / "data", dashboard_dir=tmp_path / "none")
    d = cli._door(create_app(settings), settings, "8.8.8.8", background=False)
    asyncio.run(d.look())
    assert d.address is None and not settings.phone_cert.exists()
    assert "not an address in a home network" in capsys.readouterr().err


def test_without_a_window_only_home_networks_count(tmp_path, monkeypatch):
    clock, asked = [1000.0], []
    here = {"address": "192.168.1.10", "net": {"name": "Café", "category": "Public"}}
    monkeypatch.setattr(phone, "home_address", lambda: here["address"])

    def network(address):
        asked.append(address)
        if isinstance(here["net"], Exception):
            raise here["net"]
        return here["net"]

    monkeypatch.setattr(phone, "network", network)
    find = phone.AtHome(tmp_path, lambda: clock[0])

    def later(seconds):
        for _ in range(seconds // 10):
            clock[0] += 10
            with contextlib.suppress(ValueError):
                find()

    with pytest.raises(ValueError, match='"Café" as public'):
        find()
    later(50)
    assert len(asked) == 1  # Windows is not asked every ten seconds.
    find.remember("Café")
    later(20)
    assert find() == "192.168.1.10"
    # Woken up somewhere else, by chance with the same address.
    here["net"] = {"name": "Airport", "category": "Public"}
    assert find() == "192.168.1.10"
    clock[0] += 600
    with pytest.raises(ValueError, match="Airport"):
        find()
    here.update(address="10.0.0.7", net={"name": "Work", "category": "DomainAuthenticated"})
    assert find() == "10.0.0.7"
    # Not knowing is not a yes.
    for net in (None, ProbeError("broken")):
        here["net"] = net
        clock[0] += 600
        with pytest.raises(ValueError, match="did not say"):
            find()


@pytest.mark.skipif(sys.platform != "win32", reason="asks Windows")
def test_windows_names_its_network():
    found = phone.network(phone.home_address())
    assert found and found["name"] and found["category"] in ("Public", "Private")
    assert phone.network("192.0.2.1") is None
