"""Which reports become security events, which must not, and what the owner can do with them."""

import itertools
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from conftest import API, PASSWORD
from sentinel_core.events import MAX_SEEN
from sentinel_core.rules import RULES, Lists, evaluate
from sqlalchemy import func, select, text, update
from test_inventory import body, service

from sentinel_backend import db as database
from sentinel_backend.models import DeviceInventory, SecurityEvent
from sentinel_backend.security import utcnow
from sentinel_backend.services import detection, maintenance

_ids = itertools.count(1)


def task(command, **over):
    return {
        "key": "task|x", "name": "Updater", "source": "task", "location": "\\", "command": command,
        "user": "sam", "enabled": True, **over,
    }  # fmt: skip


def process(name, path, pid=10):
    return {
        "key": f"{pid}:1", "name": name, "pid": pid, "path": path, "user": "sam",
        "started_at": None, "memory_bytes": None,
    }  # fmt: skip


def peer(program, address, port=443, pid=10, **over):
    return {
        "key": f"k{next(_ids)}", "protocol": "tcp", "local_address": "192.168.1.5",
        "local_port": 50000, "remote_address": address, "remote_port": port,
        "state": "established", "pid": pid, "process": program, **over,
    }  # fmt: skip


def listening(port, address="0.0.0.0"):
    return peer("x.exe", None, None, local_address=address, local_port=port, state="listen")


def entry(event, count=1, source=None, minutes_ago=5, **over):
    at = (datetime.now(UTC) - timedelta(minutes=minutes_ago)).isoformat()
    return {
        "key": f"k{next(_ids)}", "event": event, "account": None, "source": source, "method": None,
        "count": count, "first_at": at, "last_at": at, **over,
    }  # fmt: skip


def found(kind, *items, processes=()):
    return [
        (rule, f.level.value) for rule, f in evaluate(kind, Lists(list(items), list(processes)))
    ]


DROP, SCRIPT = "autostart.drop_folder", "autostart.script"
B64 = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA"


@pytest.mark.parametrize(
    "command,expected",
    [
        (r"C:\Users\Sam Lee\AppData\Local\Temp\a b.exe /q", [(DROP, "suspicious")]),
        (r'"%PUBLIC%\x.exe"', [(DROP, "suspicious")]),
        (r"rundll32.exe C:\Users\sam\Downloads\x.dll,Start", [(DROP, "suspicious")]),
        (rf"powershell.exe -NoP -enc {B64}", [(SCRIPT, "suspicious")]),
        ("mshta.exe https://example.com/a.hta", [(SCRIPT, "suspicious")]),
        ("powershell -WindowStyle Hidden -File C:\\Tools\\a.ps1", [(SCRIPT, "unusual")]),
        # Ordinary software, including the kinds that look a little alike.
        (r"C:\Users\sam\AppData\Local\Microsoft\OneDrive\OneDrive.exe /background", []),
        (r'"C:\Program Files\App\app.exe" --log C:\Windows\Temp\app.log', []),
        (r"%windir%\system32\rundll32.exe sysmain.dll,Start", []),
        (r"powershell.exe -ExecutionPolicy Bypass -File C:\Windows\a.ps1", []),
        ('"C:\\Program Files\\App\\app.exe" --server https://example.com', []),
        (r"C:\Program Files\Templates\temp.exe", []),
        ("COM handler {0000}", []),
        (None, []),
    ],
)
def test_startup_commands(command, expected):
    assert found("startup", task(command)) == expected
    assert found("services", service(path=command)) == expected
    assert found("startup", task(command, enabled=False)) == []
    assert found("services", service(path=command, start_type="disabled")) == []


def test_disabled_protection():
    rule = [("protection.disabled", "suspicious")]
    assert found("services", service("WinDefend", start_type="disabled")) == rule
    assert found("services", service("WinDefend", start_type="manual")) == []
    assert found("services", service("WinDefend", start_type=None, path=None)) == []
    assert found("services", service("Fax", start_type="disabled")) == []


@pytest.mark.parametrize(
    "name,path,flagged",
    [
        ("svchost.exe", r"C:\Users\sam\svchost.exe", True),
        ("svchost.exe", r"C:\Users\sam\Windows\System32\svchost.exe", True),
        ("Svchost.exe", r"C:\WINDOWS\System32\svchost.exe", False),
        ("svchost.exe", r"D:\Windows\SysWOW64\svchost.exe", False),
        ("svchost.exe", None, False),
        ("explorer.exe", r"C:\Windows\explorer.exe", False),
        ("explorer.exe", r"C:\Windows\Temp\explorer.exe", True),
        ("svchost.exe", "/usr/bin/wine", False),
        ("invoice.pdf.exe", r"C:\Users\sam\Downloads\invoice.pdf.exe", True),
        ("node.js.exe", r"C:\Tools\node.js.exe", False),
    ],
)
def test_processes(name, path, flagged):
    assert bool(found("processes", process(name, path))) == flagged


PUBLIC = "93.184.216.34"


def test_an_address_alone_is_never_a_reason():
    addresses = [PUBLIC, "2606:2800:220:1::1", "5.255.255.5", "1.0.1.1", "::ffff:8.8.8.8", "x"]
    assert found("connections", *(peer("chrome.exe", a) for a in addresses)) == []
    assert found("connections", *(peer(None, a, 4444) for a in addresses)) == []
    # A rule about programs, not places: the result is the same for every public address.
    results = {tuple(found("connections", peer("mshta.exe", a))) for a in addresses[:5]}
    assert results == {(("network.script_tool", "suspicious"),)}


def test_connections():
    assert found("connections", peer("powershell.exe", "192.168.1.1")) == []
    assert found("connections", peer("powershell.exe", PUBLIC)) == [
        ("network.script_tool", "unusual")
    ]
    assert found("connections", peer("nc.exe", "192.168.1.9", 4444)) == [
        ("network.tool_port", "unusual")
    ]
    setup = process("setup.exe", r"C:\Users\sam\Downloads\setup.exe")
    online = peer("setup.exe", PUBLIC)
    assert found("connections", online, processes=[setup]) == [("network.drop_folder", "unusual")]
    # The process id now belongs to another program.
    assert found("connections", {**online, "process": "other.exe"}, processes=[setup]) == []


def test_open_ports():
    rule = [("network.open_service", "unusual")]
    assert found("connections", listening(3389)) == rule
    assert found("connections", listening(3389, "127.0.0.1"), listening(3389, "::1")) == []
    assert found("connections", listening(445), listening(8080)) == []


def test_sign_ins():
    lan = "192.168.1.9"
    guess = ("signin.guessing", "suspicious")
    six, other = entry("signin_failed", 6, lan), entry("signin_failed", 6, "::2")
    assert found("security_log", entry("signin_failed", 9, lan)) == []
    assert found("security_log", six, six) == [guess]
    assert found("security_log", six, other) == []
    assert found("security_log", entry("signin_failed", 5)) == [("signin.guessing", "unusual")]
    failed = entry("signin_failed", 20, lan, minutes_ago=30)

    def titles(*items):
        return [f.title for _, f in evaluate("security_log", Lists(list(items), []))]

    assert titles(failed, entry("signin", 1, lan)) == [
        f"A sign-in succeeded after many failures from {lan}"
    ]
    earlier = entry("signin", 1, lan, minutes_ago=60)
    assert titles(failed, earlier) == [f"Repeated failed sign-ins from {lan}"]
    assert titles(entry("signin", 1, lan, method="network")) == []
    assert titles(entry("signin", 1, lan, method="remote_desktop")) == [
        f"Remote Desktop sign-in from {lan}"
    ]
    assert titles(entry("log_cleared"), entry("admin_added", account="bob")) == [
        "The Windows Security log was cleared", "An account became an administrator: bob",
    ]  # fmt: skip


def test_rules_accept_lists_full_of_unreadable_values():
    """The API allows null in all of these, so no rule may stumble over one."""
    empty = {
        "services": service(
            display_name=None, state=None, start_type=None, path=None, account=None
        ),
        "startup": task(None, location=None, user=None, enabled=None),
        "processes": {**process("svchost.exe", None), "user": None},
        "connections": peer(None, None, None, None, state=None),
        "software": {"key": "a", "name": "a", "version": None, "publisher": None},
        "security_log": entry("signin_failed", 50),
    }  # fmt: skip
    for kind, item in empty.items():
        found(kind, item)
    for name in ("account_created", "admin_added", "account_locked", "log_cleared", "signin"):
        found("security_log", entry(name))
    assert found("processes", {**empty["processes"], "path": r"C:\x\svchost.exe"})


@pytest.fixture
def send(device):
    def _send(kind, *items, **over):
        r = device.send("PUT", "inventory", body(*items, kind=kind, **over))
        assert r.status_code == 204, r.text

    return _send


@pytest.fixture
def events(owner):
    def _events(**params):
        return owner.get(f"{API}/events", params=params).json()["items"]

    return _events


BAD = r"C:\Users\Public\x.exe"


def test_a_repeat_is_the_same_event_and_a_new_command_is_not(send, events, device):
    # Found in the very first list too: malware may be older than the agent.
    send("startup", task(BAD))
    [e] = events()
    assert e["device_id"] == device.id and e["state"] == "open"
    assert e["evidence"] == "INFERRED" and e["level"] == "suspicious"
    assert {"label": "Command", "value": BAD} in e["facts"]
    send("startup", task(BAD))
    [again] = events()
    assert again["id"] == e["id"] and again["last_at"] > e["last_at"]
    assert again["first_at"] == e["first_at"]
    send("startup", task(r"C:\Users\Public\y.exe"))
    assert len(events()) == 2


def test_verdicts(owner, send, events, state):
    def review(verdict, status=200):
        r = owner.post(f"{API}/events/{e['id']}/review", json={"state": verdict})
        assert r.status_code == status, r.text

    send("startup", task(BAD))
    [e] = events()
    review("expected")
    send("startup", task(BAD))
    assert events() == [] and events(reviewed=True)[0]["state"] == "expected"
    review("resolved")
    assert events() == []
    send("startup", task(BAD))
    assert events()[0]["id"] == e["id"], "still there after it was dealt with"
    review("nonsense", 422)
    assert owner.post(f"{API}/events/999/review", json={"state": "open"}).status_code == 404
    log = owner.get(f"{API}/audit").json()["items"][0]
    assert log["action"] == "event.reviewed" and log["detail"]["to"] == "resolved"


def test_an_old_log_entry_does_not_reopen_what_was_dealt_with(owner, send, events):
    old = entry("log_cleared", minutes_ago=30)
    send("security_log", old)
    [e] = events()
    assert e["evidence"] == "REAL_OBSERVATION" and e["first_at"] < e["noticed_at"]
    owner.post(f"{API}/events/{e['id']}/review", json={"state": "resolved"})
    send("security_log", old)
    assert events() == []


def test_a_device_clock_in_the_future_is_not_believed(send, events):
    send("security_log", entry("log_cleared", minutes_ago=-600))
    [e] = events()
    assert e["last_at"] <= e["noticed_at"]


def test_addresses_are_collected_up_to_a_limit(send, events):
    send("connections", *(peer("mshta.exe", f"93.184.216.{n}") for n in range(1, 4)))
    send("connections", *(peer("mshta.exe", f"93.184.216.{n}") for n in range(3, 60)))
    [e] = events()
    assert e["seen"][:2] == ["Connected to 93.184.216.1:443", "Connected to 93.184.216.2:443"]
    assert len(e["seen"]) == len(set(e["seen"])) == MAX_SEEN


def test_one_device_cannot_flood_the_list(monkeypatch, send, events):
    monkeypatch.setattr(detection, "MAX_OPEN_PER_DEVICE", 3)
    send("startup", *(task(BAD, key=f"task|{n}") for n in range(10)))
    assert len(events()) == 3


def test_paging_filter_and_access(owner, send, events):
    send("startup", *(task(BAD, key=f"task|{n}") for n in range(3)))
    send("connections", listening(3389))
    assert len(events(level="unusual")) == 1 and events(level="malicious") == []
    first = owner.get(f"{API}/events?level=suspicious&limit=2").json()
    rest = owner.get(f"{API}/events?level=suspicious&before={first['next_before']}").json()
    assert len(first["items"]) == 2 and len(rest["items"]) == 1 and rest["next_before"] is None
    owner.cookies.clear()
    for path in ("events", "detection"):
        assert owner.get(f"{API}/{path}").status_code == 401
    assert owner.post(f"{API}/events/1/review", json={"state": "open"}).status_code == 401


def test_overview_says_what_was_and_was_not_checked(owner, device, send):
    send("startup", task(BAD))
    send("security_log", status="PERMISSION_REQUIRED", detail="Needs administrator.", scope="user")
    d = owner.get(f"{API}/detection").json()
    assert d["open"] == {"malicious": 0, "suspicious": 1, "unusual": 0}
    assert len(d["rules"]) == len(RULES) == len({r["id"] for r in d["rules"]})
    seen = {c["kind"]: c["status"] for c in d["coverage"] if c["device_id"] == device.id}
    assert seen == {
        "startup": "AVAILABLE", "security_log": "PERMISSION_REQUIRED", "services": None,
        "processes": None, "connections": None, "defender": None, "privacy": None,
    }  # fmt: skip


def test_events_expire_and_go_with_the_device(owner, device, send, state):
    send("startup", task(BAD), task(BAD, key="task|2"))
    with state.db.write() as db:
        db.execute(
            update(SecurityEvent)
            .where(SecurityEvent.id == 1)
            .values(last_at=utcnow() - timedelta(days=91))
        )
    assert maintenance.purge(state)["events"] == 1
    assert owner.get(f"{API}/detection").json()["open"]["suspicious"] == 1
    owner.post(f"{API}/devices/{device.id}/revoke", json={"password": PASSWORD})
    assert owner.get(f"{API}/detection").json()["open"]["suspicious"] == 0
    assert owner.get(f"{API}/events").json()["items"] == []
    owner.post(f"{API}/devices/{device.id}/delete", json={"password": PASSWORD})
    with state.db.read() as db:
        assert db.scalar(select(func.count()).select_from(SecurityEvent)) == 0


@pytest.fixture
def go(state):
    def _go(move, revision):
        cfg = Config()
        folder = Path(database.__file__).parent / "migrations"
        cfg.set_main_option("script_location", str(folder))
        with state.db.engine.begin() as conn:
            cfg.attributes["connection"] = conn
            move(cfg, revision)

    return _go


def test_update_from_0_3_keeps_events_and_verdicts(owner, send, events, go):
    send("startup", task(BAD), task(r"C:\Users\Public\y.exe", key="task|y"))
    owner.post(f"{API}/events/{events()[0]['id']}/review", json={"state": "expected"})
    go(command.downgrade, "0003")
    go(command.upgrade, "head")
    assert [e["state"] for e in events() + events(reviewed=True)] == ["open", "expected"]
    # Subjects are filled in the next time the finding is seen.
    send("startup", task(BAD))
    send("processes", process("a.pdf.exe", BAD))
    assert len(owner.get(f"{API}/incidents").json()["items"]) == 1


def test_update_from_0_2_keeps_the_lists(owner, device, send, state, go):
    """SQLite rebuilds two tables for this update, so prove that nothing in them is lost."""
    send("services", service("old"))
    send("services", service("new"))

    def rows():
        with state.db.engine.connect() as conn:
            return [
                conn.execute(text(f"SELECT * FROM {t} ORDER BY 1, 2")).all()
                for t in ("device_changes", "device_inventories")
            ]

    before = rows()
    assert len(before[0]) == 2
    go(command.downgrade, "0002")
    assert rows() == before
    go(command.upgrade, "head")
    assert rows() == before
    with pytest.raises(Exception, match="ck_device_inventories_status"), state.db.write() as db:
        db.execute(update(DeviceInventory).values(status="nonsense"))
