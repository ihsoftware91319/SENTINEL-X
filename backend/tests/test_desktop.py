"""The icon: one server, started and stopped without a window."""

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from conftest import API, CSRF, PASSWORD

from sentinel_backend import cli, desktop, phone
from sentinel_backend.config import Settings
from sentinel_backend.db import Database
from sentinel_backend.models import User
from sentinel_backend.running import Running
from sentinel_backend.security import hash_password, utcnow


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def here(tmp_path, monkeypatch):
    """Settings as the icon finds them: from the environment."""
    values = {"DATA_DIR": tmp_path / "data", "PORT": free_port(), "PHONE_PORT": free_port()}
    for key, value in {**values, "DASHBOARD_DIR": tmp_path / "none"}.items():
        monkeypatch.setenv(f"SENTINEL_{key}", str(value))
    settings = Settings()
    yield settings
    assert Running(settings.data_dir).stop()


@pytest.fixture
def owned(here):
    here.ensure_data_dir()
    db = Database(here.db_url)
    db.migrate()
    with db.write() as s:
        secret = hash_password(PASSWORD)
        s.add(User(username="owner", password_hash=secret, role="owner", created_at=utcnow()))
    db.dispose()
    return here


def health(url):
    return httpx.get(f"{url}{API}/health", trust_env=False)


def log_of(settings):
    return (settings.data_dir / "server.log").read_text("utf-8")


def test_only_one_runs(tmp_path):
    first, second = Running(tmp_path / "d"), Running(tmp_path / "d")
    assert first.holder() is None and first.take()
    assert second.holder() == {}  # Starting.
    assert not second.take()
    first.ready(url="http://x", background=True)
    assert second.holder() == {"url": "http://x", "background": True}
    assert not second.stop(patience=0.3)
    first.release()
    assert second.stop() and second.take()
    second.release()


def test_start_twice_then_stop(owned):
    url = desktop.start(owned)
    assert url == f"http://127.0.0.1:{owned.port}" and health(url).status_code == 200
    assert Running(owned.data_dir).holder()["background"]
    started = time.monotonic()
    assert desktop.start(owned) == url and time.monotonic() - started < 2
    # The same for a window: it says so and leaves the other one alone.
    window = subprocess.run(
        [sys.executable, "-m", "sentinel_backend.cli", "serve"], capture_output=True, text=True
    )
    assert window.returncode == 3 and "already running" in window.stderr
    assert health(url).status_code == 200
    desktop.stop(owned)
    with pytest.raises(httpx.ConnectError):
        health(url)
    assert "Traceback" not in log_of(owned)


def test_an_update_brings_it_back(owned):
    assert not desktop.pause(owned) and not desktop.resume(owned)
    url = desktop.start(owned)
    assert desktop.pause(owned)
    assert Running(owned.data_dir).holder() is None
    assert desktop.resume(owned) and health(url).status_code == 200
    assert not desktop.resume(owned)


def test_a_window_is_not_stopped_by_an_update(owned):
    running = Running(owned.data_dir)
    assert running.take()
    running.ready(url="http://x", background=False)
    assert not desktop.pause(owned)
    running.release()


def test_the_first_start_needs_a_window(here):
    """Its token must not end up in a file or stay unseen."""
    with pytest.raises(desktop.Trouble, match="Create your account first"):
        desktop.start(here)
    assert not (here.data_dir / "server.log").read_text("utf-8").count("token")


def test_a_failure_names_the_file(owned):
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", owned.port))
        taken.listen()
        with pytest.raises(desktop.Trouble, match=r"server\.log"):
            desktop.start(owned)
    assert "address" in log_of(owned).lower()


def test_a_long_log_is_cut(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "stdout", sys.stdout)
    monkeypatch.setattr(sys, "stderr", sys.stderr)
    monkeypatch.setattr(cli.logging, "basicConfig", lambda **k: None)
    log = tmp_path / "server.log"
    log.write_bytes(b"x" * 1_000_001)
    cli.to_file(log)
    print("new")
    sys.stdout.close()
    assert log.read_text() == "new\n" and (tmp_path / "server.old.log").stat().st_size > 1_000_000


def test_shortcuts_are_plain_and_complete():
    all_of_them = desktop.shortcuts(Path("C:/Git"))
    assert [(s["place"], s["name"]) for s in all_of_them] == [
        ("Desktop", "SENTINEL X"), ("Programs", "SENTINEL X"), ("Programs", "Stop SENTINEL X"),
        ("Startup", "SENTINEL X"), ("Programs", "Update SENTINEL X"),
    ]  # fmt: skip
    assert all(Path(s["icon"]).is_file() for s in all_of_them)
    assert (desktop.PROJECT / "scripts" / "update.sh").is_file()
    assert len(desktop.shortcuts()) == 4


def test_home_is_remembered_only_when_windows_calls_it_public(here, monkeypatch):
    here.ensure_data_dir()
    monkeypatch.setattr(phone, "home_address", lambda: "192.168.1.10")
    names = phone.AtHome(here.data_dir).names
    for category, kept in (("Private", []), ("Public", ["Home"])):
        found = {"name": "Home", "category": category}
        monkeypatch.setattr(phone, "network", lambda _, found=found: found)
        assert '"Home"' in desktop.welcome_phones(here) and names() == kept


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has the icon")
def test_no_icon_elsewhere(here, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["icon.sh", "on"])
    assert desktop.main() == 1 and "only for Windows" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform != "win32", reason="makes real shortcuts")
def test_the_icon_for_real(owned, monkeypatch, capfd):
    opened = []
    monkeypatch.setattr(desktop.webbrowser, "open", opened.append)
    root = os.path.realpath(subprocess.check_output(["cygpath", "-w", "/"], text=True).strip())

    def icon(choice):
        monkeypatch.setattr(sys, "argv", ["icon.sh", choice, "--git", root])
        code = desktop.main()
        out = capfd.readouterr()
        print(out.out, out.err)
        assert code == 0, out.err
        return out.out

    try:
        assert "desktop: no" in icon("status")
        icon("on")
        assert opened == [f"http://127.0.0.1:{owned.port}"]
        assert health(opened[0]).status_code == 200
        said = icon("status")
        assert "without a window" in said and "desktop: yes" in said and "Windows: yes" in said
        found = {s["place"]: s["path"] for s in desktop.installed(Path(root))}
        assert len(desktop.installed(Path(root))) == 5
        update = next(s for s in desktop.shortcuts(Path(root)) if "Update" in s["name"])
        assert Path(update["target"]).is_file()

        # What Windows does at the next sign-in, and what a double click does.
        icon("stop")
        os.startfile(found["Startup"])  # noqa: S606
        end = time.monotonic() + 60
        while "url" not in (Running(owned.data_dir).holder() or {}):
            assert time.monotonic() < end, "the Startup shortcut started nothing"
            time.sleep(0.5)
        assert health(opened[0]).status_code == 200

        # The door for phones, on the real address of this machine.
        with httpx.Client(base_url=opened[0], headers=CSRF, trust_env=False) as c:
            body = {"username": "owner", "password": PASSWORD}
            c.post(f"{API}/auth/login", json=body).raise_for_status()
            while not (system := c.get(f"{API}/system").json())["phone_address"]:
                assert time.monotonic() < end, system["phone_problem"]
                time.sleep(0.5)
        assert system["phone_address"] == f"{phone.home_address()}:{owned.phone_port}"
    finally:
        assert "Removed 5" in icon("off")
    assert desktop.installed(Path(root)) == [] and not Path(found["Desktop"]).exists()
    assert Running(owned.data_dir).holder() is None
