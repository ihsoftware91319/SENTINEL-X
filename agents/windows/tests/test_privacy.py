"""Who used the camera, microphone and location: reading, judging and telling the owner."""

import json
import sys
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sentinel_core.events import gather
from sentinel_core.rules import Lists

from sentinel_agent import cli, guard, inventory, privacy
from sentinel_agent.capabilities import ProbeError
from sentinel_agent.guard import Guard
from sentinel_agent.history import History
from sentinel_agent.privacy import Consent, Entry, Record

NOW = datetime.now(UTC)
CHROME = "C:#Program Files#Google#Chrome#chrome.exe"
CAMERA_APP = "Microsoft.WindowsCamera_8wekyb3d8bbwe"


def ticks(at):
    return int((at - datetime(1601, 1, 1, tzinfo=UTC)).total_seconds() * 10_000_000)


def used(name, minutes_ago=60, seconds=30, access=None):
    start = NOW - timedelta(minutes=minutes_ago)
    stop = 0 if seconds is None else ticks(start + timedelta(seconds=seconds))
    return Entry(name, access, ticks(start), stop)


def desktop(*programs, resource="microphone"):
    return Consent({}, {resource: Record("Allow", "Allow", [], list(programs))})


def by_name(items):
    return {i["name"]: i for i in items if i["entry"] != "switch"}


def test_the_record_is_read_as_windows_means_it():
    never = Entry("Contoso.Maps_abc", "Deny", None, None)
    consent = Consent(
        {"camera": Record("Allow"), "microphone": Record("Deny")},
        {"camera": Record("Allow", "Deny", [used(CAMERA_APP, 5, access="Allow"), never],
                          [used(CHROME, 90, 120)])},
    )  # fmt: skip
    items = privacy.summarize(consent, [])
    switches = {i["key"]: i["access"] for i in items if i["entry"] == "switch"}
    assert switches == {
        "camera|switch|computer": "allowed", "camera|switch|account": "allowed",
        "camera|switch|desktop": "denied", "microphone|switch|computer": "denied",
    }  # fmt: skip
    found = by_name(items)
    chrome, camera = found["chrome.exe"], found["Microsoft.WindowsCamera"]
    assert chrome["path"] == r"C:\Program Files\Google\Chrome\chrome.exe"
    length = datetime.fromisoformat(chrome["last_stop"]) - datetime.fromisoformat(
        chrome["last_start"]
    )
    assert abs(length.total_seconds() - 120) < 0.01 and chrome["access"] is None
    assert camera["path"] is None and camera["access"] == "allowed"
    assert found["Contoso.Maps"]["last_start"] is None
    assert found["Contoso.Maps"]["access"] == "denied"


@pytest.mark.parametrize(
    "path, started, expected",
    [
        (CHROME.replace("#", "\\"), 100, True),
        (CHROME.replace("#", "\\"), 1, False),  # Started after the use began: it crashed before.
        (r"C:\Windows\notepad.exe", 100, False),
        ("", 100, True),  # Windows hides the path, so the name decides.
    ],
)
def test_a_use_without_an_end_counts_only_while_the_program_runs(path, started, expected):
    at = (NOW - timedelta(minutes=started)).timestamp()
    name = path.split("\\")[-1] or "chrome.exe"
    [item] = by_name(
        privacy.summarize(desktop(used(CHROME, 10, None)), [(name, path.lower(), at)])
    ).values()
    assert item["in_use"] is expected and item["last_stop"] is None


def test_a_store_app_is_found_by_its_folder():
    folder = r"C:\Program Files\WindowsApps\Microsoft.WindowsCamera_2020.5.4_x64__8wekyb3d8bbwe"
    e = used(CAMERA_APP, 10, None)
    process = ("windowscamera.exe", rf"{folder}\WindowsCamera.exe".lower(), 0)
    assert privacy.still_open(e, True, [process])
    other = process[1].replace("windowscamera_", "windowscalculator_")
    assert not privacy.still_open(e, True, [("x.exe", other, 0)])


def test_an_update_of_a_program_is_not_a_new_program():
    old = used("C:#Users#sam#AppData#Local#Discord#app-1.0.9001#Discord.exe", 5000)
    new = used("C:#Users#sam#AppData#Local#Discord#app-1.0.9002#Discord.exe", 5)
    for order in ([old, new], [new, old]):
        [item] = by_name(privacy.summarize(desktop(*order), [])).values()
        assert "9002" in item["path"]


def test_broken_times_do_not_break_the_list():
    odd = [Entry("a", None, 2**63, 5), Entry("b", None, -1, None), Entry("c", None, ticks(NOW), 9)]
    items = by_name(privacy.summarize(desktop(*odd), []))
    assert items["a"]["last_start"] is None and items["b"]["last_start"] is None
    assert items["c"]["last_stop"] is None and items["c"]["last_start"]


@pytest.fixture
def laptop(monkeypatch):
    """A computer on which `consent` is what Windows recorded."""

    class Laptop:
        consent = desktop(used(CHROME))
        alerts: list = []

    c = Laptop()
    c.alerts = []
    monkeypatch.setattr(privacy, "read_consent", lambda: c.consent)
    monkeypatch.setattr(privacy, "running", list)
    only = {"privacy": inventory.Collector(privacy.privacy, 0)}
    monkeypatch.setattr(guard, "COLLECTORS", only)
    monkeypatch.setitem(inventory.COLLECTORS, "privacy", only["privacy"])
    monkeypatch.setattr(guard, "WINDOWS", False)
    c.history = History()
    c.guard = Guard(c.history, lambda *a: c.alerts.append(a))
    return c


def look(c):
    c.guard._check_one("privacy")
    c.guard.raise_alerts(c.history)
    return [e.title for e in c.history.events()]


def test_only_a_first_use_after_the_start_is_told_once(laptop):
    assert look(laptop) == [] and laptop.alerts == []
    zoom = "C:#Program Files#Zoom#Zoom.exe"
    laptop.consent = desktop(used(CHROME, 1), used(zoom, 2))
    assert look(laptop) == ["Zoom.exe used your microphone for the first time"]
    [(title, body)] = laptop.alerts
    assert title == "SENTINEL X Privacy Guard" and "Zoom.exe" in body
    # The next call is not news, also after the owner dealt with the first one.
    [e] = laptop.history.events()
    laptop.history.confirmed([e])
    laptop.history.judged(datetime.now(UTC), {e.fingerprint: ("resolved", datetime.now(UTC))})
    laptop.consent = desktop(used(CHROME, 1), used(zoom, 0))
    assert look(laptop) == [] and len(laptop.alerts) == 1
    # Linking to another dashboard must not make every program look new, or known ones forgotten.
    laptop.history.belongs_to("another")
    assert laptop.history._meta("privacy")


def test_location_makes_no_event_but_an_odd_program_does(laptop):
    look(laptop)
    laptop.consent = desktop(used("C:#Program Files#Maps#maps.exe"), resource="location")
    assert look(laptop) == []
    laptop.consent = desktop(used("C:#Users#sam#Downloads#free-game.exe"))
    assert look(laptop) == ["An unusual program used your microphone: free-game.exe"]
    assert "suspicious" in laptop.alerts[0][0]


def test_a_script_tool_is_odd_and_an_old_use_is_not_dug_up():
    tool = "C:#Windows#System32#WindowsPowerShell#v1.0#powershell.exe"

    def judge(minutes, resource):
        items = privacy.summarize(desktop(used(tool, minutes), resource=resource), [])
        return [f.finding.level for f in gather("privacy", Lists(items, [])).values()]

    assert judge(5, "camera") == ["suspicious"] and judge(5, "location") == ["unusual"]
    assert judge(60 * 24 * 40, "camera") == []


def test_an_unreadable_record_does_not_become_a_starting_point(laptop, monkeypatch):
    def broken():
        raise ProbeError("no")

    monkeypatch.setattr(privacy, "read_consent", broken)
    assert look(laptop) == [] and laptop.history._meta("privacy") is None
    [check] = laptop.history.checks()
    assert check[1] == "NOT_TESTED"


def test_an_old_windows_says_that_it_keeps_no_record(laptop):
    laptop.consent = Consent({}, {})
    assert inventory.report("privacy")["status"] == "UNAVAILABLE"
    assert look(laptop) == []


def test_the_command_works_without_an_agent(laptop, capsys):
    laptop.consent = desktop(used(CHROME, 5), used("C:#Tools#rec\x1b.exe", 90))
    assert cli.show_privacy() == 0
    out = capsys.readouterr().out
    assert out.index("chrome.exe") < out.index("rec?.exe") and "\x1b" not in out
    assert "Microphone for desktop programs: on" in out and "No use is recorded." in out


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_the_real_registry_is_read():
    """Made-up entries, laid out as Windows does, in a key of our own that is removed again."""
    import winreg

    base = rf"Software\SentinelX-test-{uuid.uuid4().hex}"
    zoom = r"NonPackaged\C:#Program Files#Zoom#Zoom.exe"
    start = ticks(NOW)
    made = {
        r"webcam": {"Value": "Allow"},
        rf"webcam\{CAMERA_APP}": {
            "Value": "Deny", "LastUsedTimeStart": start, "LastUsedTimeStop": start + 10_000_000,
        },
        r"webcam\NonPackaged": {"Value": "Deny"},
        rf"webcam\{zoom}": {"LastUsedTimeStart": start, "LastUsedTimeStop": 0},
    }  # fmt: skip
    hive = winreg.HKEY_CURRENT_USER
    try:
        for name, values in made.items():
            with winreg.CreateKey(hive, rf"{base}\{name}") as key:
                for k, v in values.items():
                    kind = winreg.REG_SZ if isinstance(v, str) else winreg.REG_QWORD
                    winreg.SetValueEx(key, k, 0, kind, v)
        consent = privacy.read_consent(base)
    finally:
        for name in (*sorted(made, key=len, reverse=True), ""):
            winreg.DeleteKey(hive, rf"{base}\{name}".rstrip("\\"))
    camera = consent.account["camera"]
    assert (camera.access, camera.desktop) == ("Allow", "Deny")
    assert camera.store_apps == [Entry(CAMERA_APP, "Deny", start, start + 10_000_000)]
    assert camera.programs == [Entry(zoom.split("\\", 1)[1], None, start, 0)]
    assert "microphone" not in consent.account


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_this_computers_own_record_can_be_read():
    body = inventory.report("privacy")
    assert body["status"] in ("LIMITED", "UNAVAILABLE"), body["detail"]
    json.dumps(body)
