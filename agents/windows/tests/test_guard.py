"""Protection without a backend: checks, history, alerts, the queue and automatic start."""

import base64
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
import warnings
from datetime import UTC, datetime, timedelta
from xml.etree import ElementTree

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from sentinel_agent import (
    __version__,
    alerts,
    autostart,
    capabilities,
    cli,
    guard,
    history,
    runner,
)  # fmt: skip
from sentinel_agent.capabilities import ProbeError, Result
from sentinel_agent.client import Client
from sentinel_agent.guard import Guard
from sentinel_agent.history import History, stamp
from sentinel_agent.instance import Instance
from sentinel_agent.inventory import Collector, Listing
from sentinel_agent.store import Enrollment, Store

ON_WINDOWS = pytest.mark.skipif(
    sys.platform != "win32" or not os.environ.get("CI"),
    reason="changes Task Scheduler, so only on a throwaway Windows machine",
)
DISGUISED = r"C:\Users\Public\x.pdf.exe"


def process(name="x.pdf.exe", path=DISGUISED, pid=10):
    return {
        "key": f"{pid}:1", "name": name, "pid": pid, "path": path, "user": "sam",
        "started_at": None, "memory_bytes": None,
    }  # fmt: skip


def peer(address="93.184.216.34", process="x.pdf.exe", pid=10):
    return {
        "key": address, "protocol": "tcp", "local_address": "192.168.1.5", "local_port": 5000,
        "remote_address": address, "remote_port": 443, "state": "established", "pid": pid,
        "process": process,
    }  # fmt: skip


class Backend:
    """Stands in for the backend: takes everything and signs its verdicts."""

    def __init__(self):
        self.key = ed25519.Ed25519PrivateKey.generate()
        self.up, self.events, self.requests, self.verdicts = True, [], [], {}
        self.status, self.purpose, self.device = 200, "SENTINELX-VERDICTS-V1", "id"
        self.signer = self.key

    def client(self):
        raw = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return Client(
            "http://127.0.0.1:1", ec.generate_private_key(ec.SECP256R1()), "id",
            transport=httpx.MockTransport(self), server_key=base64.b64encode(raw).decode(),
        )  # fmt: skip

    def __call__(self, request):
        if not self.up:
            raise httpx.ConnectError("down")
        what = request.url.path.rsplit("/", 1)[1]
        self.requests.append(what)
        if what == "heartbeat":
            return httpx.Response(200, json={"heartbeat_interval_seconds": 0})
        if what != "events":
            return httpx.Response(204)
        body = json.loads(request.content)["events"]
        if self.status != 200 and (body or self.status == 404):
            return httpx.Response(self.status)
        self.events += body
        payload = json.dumps(
            {
                "purpose": self.purpose, "device": self.device, "verdicts": self.verdicts,
                "issued": datetime.now(UTC).isoformat(),
            }
        )  # fmt: skip
        signature = base64.b64encode(self.signer.sign(payload.encode())).decode()
        return httpx.Response(200, json={"payload": payload, "signature": signature})

    def judge(self, event, state, at=None):
        self.verdicts[event.fingerprint] = [state, (at or datetime.now(UTC)).isoformat()]


@pytest.fixture
def computer(monkeypatch):
    """A computer on which `lists` holds what is running and connected."""

    class Computer:
        lists: dict = {"processes": [], "connections": []}
        alerts: list = []

    c = Computer()
    c.lists, c.alerts = {"processes": [], "connections": []}, []
    collectors = {k: Collector(lambda k=k: Listing(c.lists[k], "ok"), 0) for k in c.lists}
    monkeypatch.setattr(guard, "COLLECTORS", collectors)
    monkeypatch.setattr("sentinel_agent.inventory.COLLECTORS", collectors)
    monkeypatch.setattr(guard, "WINDOWS", False)
    monkeypatch.setattr(runner, "detect", lambda: [])
    monkeypatch.setattr(runner, "reading", dict)
    c.history = History()
    c.guard = Guard(c.history, lambda *a: c.alerts.append(a))
    c.check = lambda: c.guard.check(threading.Event(), linked=True)
    return c


def test_threats_are_found_joined_and_alerted_without_any_backend(computer):
    computer.lists = {"processes": [process()], "connections": [peer()]}
    runner.run(None, 30, threading.Event(), once=True, guard=computer.guard)
    found = computer.history.events()
    assert {e.rule for e in found} == {"process.double_extension", "network.drop_folder"}
    assert len({e.incident_id for e in found}) == 1 and found[0].incident_id is not None
    [(title, body)] = computer.alerts
    assert "suspicious" in title and "x.pdf.exe" in body
    computer.check()
    assert len(computer.alerts) == 1, "the same thing alerts once"
    assert len(computer.history.events()) == 2


def test_merely_unusual_things_are_kept_without_an_alert(computer):
    computer.lists["connections"] = [peer(process="powershell.exe")]
    computer.check()
    assert [e.level for e in computer.history.events()] == ["unusual"] and computer.alerts == []


def test_an_alert_that_windows_refused_is_tried_again(computer, monkeypatch):
    def refuse(*_):
        raise ProbeError("off")

    computer.guard._alert = refuse
    computer.lists["processes"] = [process()]
    computer.check()
    computer.guard._alert = lambda *a: computer.alerts.append(a)
    computer.check()
    assert computer.alerts == []
    computer.guard._alert_again = 0
    computer.check()
    assert len(computer.alerts) == 1


def test_one_broken_check_does_not_stop_the_others(computer, monkeypatch):
    real = computer.history.checked

    def broken(kind, *a):
        if kind == "connections":
            raise OSError("disk full")
        real(kind, *a)

    monkeypatch.setattr(computer.history, "checked", broken)
    computer.lists["processes"] = [process()]
    computer.check()
    assert len(computer.alerts) == 1


def test_checks_go_on_while_the_backend_is_away_and_everything_arrives_later(computer, monkeypatch):
    backend, stop, rounds = Backend(), threading.Event(), []
    backend.up = False
    monkeypatch.setattr(runner, "backoff", lambda n: 0)
    monkeypatch.setattr(runner, "pause", lambda *_: rounds.append(1) or stop.is_set())
    real = computer.guard.check

    def check(*a, **k):
        n = len(rounds)
        # Something bad runs only while the backend is away.
        computer.lists["processes"] = [process()] if n == 1 else []
        backend.up = n >= 3
        real(*a, **k)
        if n == 5:
            stop.set()

    computer.guard.check = check
    runner.run(backend.client(), 0, stop, guard=computer.guard)
    assert len(computer.alerts) == 1, "alerted although the backend was away"
    [event] = backend.events
    assert event["rule"] == "process.double_extension" and event["noticed_at"]
    assert computer.history.waiting() == [], "sent once, then done"
    assert "inventory" in backend.requests


def test_a_finished_list_does_not_wait_for_the_next_one(computer, monkeypatch):
    backend = Backend()
    first, *_ = guard.COLLECTORS
    slow = Collector(lambda: Listing([], str(backend.requests.count("inventory"))), 0)
    monkeypatch.setitem(guard.COLLECTORS, "connections", slow)
    assert first == "processes"
    runner.run(backend.client(), 0, threading.Event(), once=True, guard=computer.guard)
    details = {c[0]: c[2] for c in computer.history.checks()}
    assert details["connections"] == "1", "processes were sent before connections were read"


def test_the_queue_survives_a_restart(computer, tmp_path):
    path = tmp_path / "a" / "history.db"
    first = Guard(History(path), lambda *_: None)
    computer.lists["processes"] = [process()]
    first.check(threading.Event(), linked=True)
    first.history.close()
    again, backend = History(path), Backend()
    runner.catch_up(backend.client(), again, threading.Event())
    assert len(backend.events) == 1 and again.waiting() == []
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0


def sync(computer, backend):
    runner.catch_up(backend.client(), computer.history, threading.Event())


def test_the_owners_verdicts_reach_the_computer(computer):
    backend = Backend()
    computer.lists["processes"] = [process()]
    computer.check()
    [e] = computer.history.events()
    backend.judge(e, "expected")
    sync(computer, backend)
    computer.check()
    assert computer.history.events() == [] and len(computer.alerts) == 1

    backend.judge(e, "resolved", datetime.now(UTC) + timedelta(minutes=5))
    sync(computer, backend)
    computer.check()
    assert computer.history.events() == [], "seen before it was dealt with"
    backend.judge(e, "resolved")
    sync(computer, backend)
    time.sleep(0.01)
    computer.check()
    assert len(computer.history.events()) == 1 and len(computer.alerts) == 2, "it came back"

    backend.verdicts = {}
    sync(computer, backend)
    computer.check()
    assert len(computer.alerts) == 2


def test_what_was_expected_before_the_update_does_not_alert(computer):
    """After an update the history is empty, but the backend knows what the owner said."""
    backend = Backend()
    computer.lists["processes"] = [process()]
    other = Guard(History(), lambda *_: None)
    other.check(threading.Event(), linked=True)
    backend.judge(other.history.events()[0], "expected")
    runner.run(backend.client(), 0, threading.Event(), once=True, guard=computer.guard)
    assert computer.alerts == [] and computer.history.events() == []
    assert [e.state for e in computer.history.events(everything=True)] == ["expected"]


@pytest.mark.parametrize("trick", ["signer", "purpose", "device"])
def test_only_the_real_backend_can_empty_the_queue_or_silence_events(computer, trick):
    backend = Backend()
    computer.lists["processes"] = [process()]
    computer.check()
    backend.judge(computer.history.events()[0], "expected")
    client = backend.client()
    if trick == "signer":
        backend.signer = ed25519.Ed25519PrivateKey.generate()
    else:
        setattr(backend, trick, "other")
    with pytest.raises(runner.ServerError):
        runner.catch_up(client, computer.history, threading.Event())
    assert len(computer.history.events()) == 1


def test_an_older_answer_is_ignored(computer):
    computer.lists["processes"] = [process()]
    computer.check()
    [e] = computer.history.events()
    computer.history.confirmed([e])
    now = datetime.now(UTC)
    computer.history.judged(now, {})
    computer.history.judged(now - timedelta(1), {e.fingerprint: ("expected", now)})
    assert len(computer.history.events()) == 1


@pytest.mark.parametrize("status,left", [(422, 0), (404, 3), (503, 3)])
def test_refused_events(computer, status, left):
    """Refused for good: dropped from the queue. An old or troubled backend: kept."""
    backend = Backend()
    backend.status = status
    computer.lists["processes"] = [process(path=f"C:\\{n}\\x.pdf.exe", pid=n) for n in range(3)]
    link = runner.Link(backend.client(), 0, computer.guard, lambda _: None)
    problem = runner.attempt(link.greet, threading.Event())
    computer.check()
    problem = problem or runner.attempt(link.deliver, threading.Event())
    assert (problem is not None) == (status == 503)
    assert len(computer.history.waiting()) == left and len(computer.history.events()) == 3


def test_an_answer_that_makes_no_sense_does_not_end_the_protection(computer):
    client = Client(
        "http://127.0.0.1:1", ec.generate_private_key(ec.SECP256R1()), "id",
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=["?"])),
    )  # fmt: skip
    link = runner.Link(client, 0, computer.guard, lambda _: None)
    assert isinstance(runner.attempt(link.greet, threading.Event()), runner.ServerError)


def test_a_new_enrollment_gets_the_whole_history(computer):
    backend = Backend()
    computer.lists["processes"] = [process()]
    computer.check()
    sync(computer, backend)
    computer.history.belongs_to("another id")
    assert len(computer.history.waiting()) == 1


def test_history_forgets_after_90_days_and_survives_damage(computer, tmp_path):
    computer.lists = {"processes": [process()], "connections": [peer()]}
    computer.check()
    computer.history.purge(datetime.now(UTC) + timedelta(days=89))
    assert len(computer.history.events()) == 2
    computer.history.purge(datetime.now(UTC) + timedelta(days=91))
    assert computer.history.events() == []
    assert computer.history._db.execute("SELECT count(*) FROM incidents").fetchone()[0] == 0

    path = tmp_path / "history.db"
    path.write_bytes(b"not a database" * 100)
    assert History(path).events() == []
    assert (tmp_path / "history.damaged.db").exists()


def test_stamps_sort_as_text():
    at = datetime(2026, 1, 1, tzinfo=UTC)
    assert stamp(at) < stamp(at + timedelta(microseconds=1)) < stamp(at + timedelta(seconds=1))


def protection(monkeypatch, defender, firewall):
    probes = {
        "defender.status": lambda: Result(*defender), "firewall.read": lambda: Result(*firewall),
    }  # fmt: skip
    monkeypatch.setattr(guard, "WINDOWS", True)
    monkeypatch.setattr(guard, "PROBES", probes)


FIREWALL_ON = ("AVAILABLE", "", {"profiles": {"Public": True}})


@pytest.mark.parametrize(
    "defender,firewall,count",
    [
        (("AVAILABLE", "", {"realtime_enabled": True}), FIREWALL_ON, 0),
        (("AVAILABLE", "", {"realtime_enabled": False, "running_mode": "Normal"}), FIREWALL_ON, 1),
        # Another antivirus is in charge.
        (("AVAILABLE", "", {"realtime_enabled": False, "running_mode": "Passive Mode"}),
         FIREWALL_ON, 0),
        (("NOT_TESTED", "no", {}), FIREWALL_ON, 0),
        (("AVAILABLE", "", {"realtime_enabled": True}),
         ("AVAILABLE", "", {"profiles": {"Public": False, "Private": False, "Domain": True}}), 2),
    ],
)  # fmt: skip
def test_protection_that_is_off_is_noticed_here(computer, monkeypatch, defender, firewall, count):
    protection(monkeypatch, defender, firewall)
    computer.check()
    assert len(computer.history.events()) == count and len(computer.alerts) == min(count, 1)


def test_one_agent_at_a_time_and_a_window_takes_over(tmp_path):
    stop = threading.Event()
    background, window, third = (Instance(tmp_path) for _ in range(3))
    assert window.holder() is None
    assert background.take(True, stop) and window.holder()["background"]
    assert not third.take(True, stop)
    leaving = threading.Thread(
        target=lambda: (
            [time.sleep(0.05) for _ in iter(background.asked_to_leave, True)],
            background.release(),
        )
    )
    leaving.start()
    assert window.take(False, stop)
    leaving.join()
    assert not window.asked_to_leave()
    assert not third.take(False, stop) and not third.take(True, stop)
    window.release()
    assert third.take(True, stop)
    third.release()


def test_command_line_without_a_dashboard(computer, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("SENTINEL_AGENT_DIR", str(tmp_path / "agent"))
    monkeypatch.setattr(alerts, "show", lambda *_: None)
    monkeypatch.setattr(cli.autostart, "state", lambda: None)

    def command(*args):
        monkeypatch.setattr(sys, "argv", ["sentinel-agent", *args])
        return cli.main(), capsys.readouterr().out

    assert command("events")[0] == 1
    computer.lists["processes"] = [process()]
    code, out = command("run", "--once")
    assert code == 0 and "not linked to a dashboard" in out
    code, out = command("events")
    assert code == 0 and "x.pdf.exe" in out and "What to do:" in out
    code, out = command("status")
    assert code == 0 and "Running: no" in out and "Events to look at: 1" in out


def test_an_update_of_an_enrolled_computer_needs_no_new_enrollment(tmp_path):
    """The file that 0.4.0 wrote has no server_key. 0.5.0 added it."""
    store = Store(tmp_path)
    store.save(
        Enrollment("http://127.0.0.1:1", "id", "n", None, 30),
        ec.generate_private_key(ec.SECP256R1()),
    )
    old = json.loads((tmp_path / "agent.json").read_text())
    del old["server_key"]
    (tmp_path / "agent.json").write_text(json.dumps(old))
    assert Store(tmp_path).load()[0].server_key is None
    assert cli.installed_version() == __version__


def test_the_task_is_visible_limited_and_well_formed(tmp_path):
    text = autostart.task("S-1-5-21-1", tmp_path / "a & b" / "pythonw.exe", tmp_path, True)
    root = ElementTree.fromstring(text.split("?>", 1)[1])
    space = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
    values = {e.tag.removeprefix(space): e.text for e in root.iter()}
    assert values["RunLevel"] == "LeastPrivilege" and values["Hidden"] == "false"
    assert values["ExecutionTimeLimit"] == "PT0S" and values["UserId"] == "S-1-5-21-1"
    assert values["DisallowStartIfOnBatteries"] == values["StopIfGoingOnBatteries"] == "false"
    assert "a & b" in values["Command"] and str(tmp_path) in values["Arguments"]


def test_an_update_never_leaves_the_agent_off_silently(tmp_path, monkeypatch, capsys):
    done = []
    task = {"state": "Ready", "returns": True}
    monkeypatch.setattr(autostart, "state", lambda: task)
    monkeypatch.setattr(autostart, "powershell", lambda *a: done.append("start"))
    monkeypatch.setattr(autostart, "turn_on", lambda folder: done.append("replace"))
    assert autostart.resume(tmp_path, running=False) and done == ["start"]
    assert autostart.resume(tmp_path, running=True) and done == ["start"]
    task["returns"] = False  # as made by 0.6.0 and 0.7.0
    assert autostart.resume(tmp_path, running=True) and done == ["start", "replace"]

    def refused(folder):
        raise ProbeError("Access is denied.")

    monkeypatch.setattr(autostart, "turn_on", refused)
    assert cli.resume_autostart(Store(tmp_path)) == 1
    assert "ATTENTION" in (said := capsys.readouterr().err) and "autostart on" in said
    monkeypatch.setattr(autostart, "state", lambda: None)  # off, or disabled by the owner
    assert cli.resume_autostart(Store(tmp_path)) == 0
    assert capsys.readouterr() == ("", "")


def test_alert_texts():
    assert alerts.clean("a\0b\x1bc\nd") == "a b c\nd"
    assert len(alerts.clean("x" * 1000)) == 400


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_windows_takes_a_real_notification():
    try:
        alerts.show("SENTINEL X test", "<b>&amp; \"quotes\" $(no) 'code'")
        warnings.warn(f"notification taken; turned off: {alerts.turned_off()}", stacklevel=1)
    except ProbeError as exc:
        # A server without a desktop may have no notification service. Say so, never pretend.
        warnings.warn(f"notification refused: {exc}", stacklevel=1)
        assert os.environ.get("CI"), exc


@ON_WINDOWS
def test_windows_autostart_for_real(tmp_path, monkeypatch):
    def scheduler(script):
        run = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script], capture_output=True, text=True
        )
        return f"{run.stdout}{run.stderr}".strip()

    folder = tmp_path.resolve() / "agent data"
    monkeypatch.setenv("SENTINEL_AGENT_DIR", str(folder))
    assert autostart.state() is None
    # Every minute instead of every five, to keep this test short.
    monkeypatch.setattr(autostart, "_TASK", autostart._TASK.replace("PT5M", "PT1M"))
    autostart.turn_on(folder)
    try:
        found = autostart.state()
        assert found["level"] == "Limited" and found["command"].endswith("pythonw.exe"), found
        assert capabilities.PROBES["agent.autostart"]().data == {"on": True}
        end = time.monotonic() + 90
        while Instance(folder).holder() is None and time.monotonic() < end:
            time.sleep(1)
        info = scheduler(f"Get-ScheduledTaskInfo '{autostart.NAME}' | Format-List")
        log = folder / "agent.log"
        holder = Instance(folder).holder()
        warnings.warn(
            f"autostart: {holder} {found} {info} "
            f"{log.read_text('utf-8')[-1500:] if log.exists() else 'no log'}",
            stacklevel=1,
        )
        assert holder and holder["background"], info

        # An update makes it leave. It must come back in the same session, without a new sign-in.
        (folder / "agent.wish").touch()
        end = time.monotonic() + 90
        while Instance(folder).holder() and time.monotonic() < end:
            time.sleep(0.5)
        assert Instance(folder).holder() is None
        (folder / "agent.wish").unlink()
        end = time.monotonic() + 100
        while Instance(folder).holder() is None and time.monotonic() < end:
            time.sleep(1)
        info = scheduler(f"Get-ScheduledTaskInfo '{autostart.NAME}' | Format-List")
        assert Instance(folder).holder(), f"did not come back: {info}"
    finally:
        assert autostart.turn_off() is True
    assert autostart.state() is None and autostart.turn_off() is False
    end = time.monotonic() + 20
    while Instance(folder).holder() and time.monotonic() < end:
        time.sleep(0.5)
    assert Instance(folder).holder() is None, "turning it off also stops it"


def test_the_history_is_encrypted_and_an_older_one_is_taken_over(tmp_path, caplog):
    path = tmp_path / "history.db"
    old = sqlite3.connect(path)
    old.executescript(f"BEGIN; {history._SCHEMA} PRAGMA user_version = 1; COMMIT;")
    old.execute("INSERT INTO meta VALUES ('recognisable', 'yes')")
    old.commit()
    old.close()
    assert b"recognisable" in path.read_bytes()
    for _ in range(2):
        h = History(path)
        assert h._db.execute("SELECT value FROM meta").fetchall()[0]["value"] == "yes"
        h.close()
        assert b"recognisable" not in path.read_bytes() and b"SQLite" not in path.read_bytes()


def test_a_history_that_lost_its_key_starts_again(tmp_path):
    History(tmp_path / "history.db").close()
    (tmp_path / "history.key").write_bytes(b"SXDPAPI1 of another account")
    History(tmp_path / "history.db").close()
    assert (tmp_path / "history.locked.db").exists()
    History(tmp_path / "history.db").close()
