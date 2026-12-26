"""The report a computer writes by itself, without a dashboard or a network."""

import os
import socket
import sys
from datetime import UTC, datetime, timedelta

import pytest
from sentinel_core.events import Found
from sentinel_core.kinds import EvidenceClass, ThreatLevel
from sentinel_core.rules import Finding

from sentinel_agent import cli, local_report
from sentinel_agent.history import History

NOW = datetime.now(UTC)


def finding(title, level="suspicious"):
    return Found(
        "x",
        Finding(
            ThreatLevel(level), EvidenceClass.REAL_OBSERVATION, title, "It is odd.", "Look at it.",
            [("Path", r"C:\x.exe")], (title,),
        ),
    )  # fmt: skip


@pytest.fixture
def agent(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_AGENT_DIR", str(tmp_path / "agent"))
    if sys.platform == "win32":
        monkeypatch.setattr(os, "startfile", lambda path: opened.append(path))
    opened = []

    def run(*args):
        monkeypatch.setattr(sys, "argv", ["sentinel-agent", *args])
        return cli.main()

    run.dir, run.opened = tmp_path / "agent", opened
    return run


def test_without_a_check_there_is_no_report(agent, capsys):
    assert agent("report") != 0
    assert "Nothing has been checked yet" in capsys.readouterr().err
    assert not (agent.dir / "reports").exists()


def test_it_tells_what_was_found_and_what_was_not_checked(agent, capsys):
    history = History(agent.dir / "history.db")
    history.checked("processes", "AVAILABLE", "ok", NOW)
    history.checked("security_log", "PERMISSION_REQUIRED", "Needs an administrator.", NOW)
    history.record({"a": finding("<b>Odd</b> program")}, NOW - timedelta(hours=3))
    history.close()
    assert agent("report", "--days", "1") == 0
    said = capsys.readouterr().out
    [file] = (agent.dir / "reports").iterdir()
    assert str(file.name) in said
    text = file.read_text("utf-8")
    assert "One serious thing needs you" in text
    assert "&lt;b&gt;Odd&lt;/b&gt; program" in text and "<b>Odd" not in text
    assert "Security log not or only partly checked. Needs an administrator." in text
    assert socket.gethostname() in text and "<script" not in text
    assert "compared by the dashboard only" in text
    if os.name == "posix":
        assert file.stat().st_mode & 0o777 == 0o600
    else:
        assert agent.opened == [file.resolve()]


def test_it_goes_where_you_say_and_an_older_file_is_replaced(agent, tmp_path):
    History(agent.dir / "history.db").close()
    out = tmp_path / "mine.html"
    out.write_text("x" * 500_000)
    assert agent("report", "--out", str(out), "--no-open") == 0
    text = out.read_text("utf-8")
    assert text.startswith("<!DOCTYPE html>") and text.endswith("</html>\n")
    assert "Nothing was checked yet" in text
    assert not agent.opened and not (agent.dir / "reports").exists()


def test_what_you_decided_is_in_it(tmp_path):
    history = History(tmp_path / "history.db")
    history.checked("processes", "AVAILABLE", "ok", NOW)
    history.record({"a": finding("Odd program")}, NOW - timedelta(days=2))
    [event] = history.events()
    with history._db:
        history._db.execute(
            "UPDATE events SET state = 'expected', reviewed_at = ? WHERE id = ?",
            (local_report.stamp(NOW - timedelta(hours=1)), event.id),
        )
    week = local_report.write(tmp_path, history, 7, tmp_path / "7.html").read_text("utf-8")
    day = local_report.write(tmp_path, history, 1, tmp_path / "1.html").read_text("utf-8")
    assert "Nothing waits for you" in week
    assert "1 found, 0 changed, 1 decided" in week
    assert "0 found, 0 changed, 1 decided" in day
