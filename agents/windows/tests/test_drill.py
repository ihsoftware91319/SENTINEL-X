"""The attack drill, for real: it runs harmless copies of programs and, on Windows, writes startup
entries for some seconds."""

import json
import os
import sys
import tempfile
import warnings
from pathlib import Path

import pytest
from sentinel_core.events import gather
from sentinel_core.rules import Lists

from sentinel_agent import cli, drill, inventory, watch
from sentinel_agent.capabilities import Result
from sentinel_agent.instance import Instance

WINDOWS = sys.platform == "win32"


def leftovers():
    folders = [*Path(tempfile.gettempdir()).glob("sentinel-x-drill-*"), drill.ordinary_folder()]
    return [*(f for f in folders if f.exists()), *drill.entries()]


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_AGENT_DIR", str(tmp_path / "agent"))
    monkeypatch.setattr(watch, "current", None)
    return tmp_path / "agent"


def outcomes(report):
    return {r["id"]: r["outcome"] for r in report["results"]}


def test_the_whole_drill(folder, monkeypatch, capsys):
    shown = []
    monkeypatch.setattr(cli.alerts, "show", lambda *a: shown.append(a))
    monkeypatch.setattr(sys, "argv", ["sentinel-agent", "drill"])
    assert drill.last().status == "NOT_TESTED" and drill.revision() == 0
    assert cli.main() == 0
    out = capsys.readouterr().out
    report = drill.last().data
    if WINDOWS:
        warnings.warn(out, stacklevel=1)
    only = "caught" if WINDOWS else "untried"
    assert outcomes(report) == {
        "ransomware": "caught", "ransomware_few": "missed", "kept_file": "caught",
        "disguise": "caught", "imitation": only, "short": "missed",
        "hidden_command": "missed" if WINDOWS else "untried",
        "startup_temp": only, "startup_script": only,
        "startup_plain": only, "startup_signed": "missed" if WINDOWS else "untried",
        "virus": "untried",
        "password": "untried", "door": "untried", "spy": "untried", "protection_off": "untried",
    }, out  # fmt: skip
    assert "MISSED      Ransomware that has reached only 5 files" in out
    assert drill.last().detail in out and "Everything the drill made is removed again." in out
    assert "was not running" in out and "No folder of yours is watched" in out
    assert report["left"] == [] and leftovers() == []
    assert len(shown) == WINDOWS and drill.revision() > 0
    assert not (folder / "history.db").exists(), "a drill is not an event"
    # Names of people and folders stay here.
    assert Path.home().name not in json.dumps(report["results"])


def test_a_broken_rule_shows_as_a_miss(folder, monkeypatch):
    """The result is measured. Nothing in the drill knows what it should be."""
    monkeypatch.setattr(drill, "gather", lambda *_: {})
    monkeypatch.setattr(drill, "startup", lambda _: {k: None for k in drill.ATTACKS})
    report = drill.run(folder, lambda _: None)
    assert "caught" not in outcomes(report).values()


def test_what_cannot_be_imitated_is_not_called_a_miss(folder, monkeypatch):
    def refused(*_, **__):
        raise PermissionError(13, "Denied")

    monkeypatch.setattr(drill.subprocess, "Popen", refused)
    monkeypatch.setattr(drill, "startup", refused)
    report = drill.run(folder, lambda _: None)
    assert outcomes(report)["disguise"] == outcomes(report)["short"] == "untried"
    virus = OSError(22, "virus")
    virus.winerror = 225
    assert isinstance(drill.refusal(virus), drill.Blocked)


def test_it_cleans_up_after_an_interruption_and_a_power_cut(folder, monkeypatch):
    def interrupted(result):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        drill.run(folder, interrupted)
    assert leftovers() == []

    Path(tempfile.mkdtemp(prefix="sentinel-x-drill-"), "file").touch()
    drill.ordinary_folder().mkdir()
    if WINDOWS:
        assert drill.entries({"SENTINEL-X-DRILL old": "nothing"}) == ["SENTINEL-X-DRILL old"]
    monkeypatch.setattr(drill, "_attack", lambda *_: [])
    drill.run(folder, lambda _: None)
    assert leftovers() == []


def test_one_drill_at_a_time_and_warnings_follow_the_setup(folder, monkeypatch, tmp_path):
    monkeypatch.setattr(drill, "_attack", lambda *_: [])
    monkeypatch.setattr(drill.alerts, "turned_off", lambda: None)
    folder.mkdir()
    lock = os.open(folder / "drill.lock", os.O_RDWR | os.O_CREAT)
    assert drill.try_lock(lock)
    with pytest.raises(ValueError, match="already running"):
        drill.run(folder, lambda _: None)
    os.close(lock)

    documents = tmp_path / "documents"
    documents.mkdir()
    watch.Choice(folder).add(documents)
    agent = Instance(folder)
    assert agent.take(False, None)
    assert drill.run(folder, lambda _: None)["warnings"] == []
    agent.release()


def test_windows_not_answering_does_not_stop_the_drill(folder, monkeypatch):
    def silent():
        raise drill.ProbeError("TimeoutExpired")

    monkeypatch.setattr(drill, "WINDOWS", True)
    monkeypatch.setattr(drill, "entries", lambda *_: [])
    monkeypatch.setattr(drill, "_attack", lambda *_: [])
    monkeypatch.setattr(drill.alerts, "turned_off", silent)
    assert "could not be checked" in drill.run(folder, lambda _: None)["warnings"][-1]


def test_an_unreadable_result_is_not_a_result(folder):
    folder.mkdir()
    (folder / drill.LAST).write_text("[]")
    assert drill.last() == Result("NOT_TESTED", "The result of the last drill cannot be read.")


def test_a_regular_check_during_a_drill_says_so():
    """The level stays, because malware could use the same name to hide."""

    def program(folder):
        path = rf"C:\Users\sam\AppData\Local\Temp\{folder}\svchost.exe"
        return {"key": "1", "name": "svchost.exe", "pid": 1, "path": path, "user": "sam"}

    [drilled] = gather("processes", Lists([program("sentinel-x-drill-ab1")], [])).values()
    [real] = gather("processes", Lists([program("other")], [])).values()
    assert drilled.finding.title == f"Drill: {real.finding.title}"
    assert drilled.finding.level == real.finding.level == "suspicious"
    assert "take it seriously" in drilled.finding.action and "Drill" not in real.finding.action


def test_reports_name_the_regular_pace():
    assert drill.every("processes") == "once a minute"
    assert drill.every("startup") == "every 15 minutes"
    assert set(drill._KIND.values()) <= set(inventory.COLLECTORS)
