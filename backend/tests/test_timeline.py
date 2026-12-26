"""The timeline, the report and the evidence file: what they say, and admit not to know."""

import hashlib
import json
from datetime import datetime, timedelta

import pytest
from conftest import API
from sentinel_core import report as paper
from sqlalchemy import delete, update
from test_inventory import body, service

from sentinel_backend.models import (
    AuditLog,
    Device,
    DeviceChange,
    DeviceHeartbeat,
    SecurityEvent,
    User,
)
from sentinel_backend.security import utcnow


@pytest.fixture
def timeline(owner):
    def _timeline(days=7, **params):
        now = utcnow()
        params = {
            "start": (now - timedelta(days=days)).isoformat(),
            "end": now.isoformat(),
            **params,
        }
        r = owner.get(f"{API}/timeline", params=params)
        assert r.status_code == 200, r.text
        return r.json()

    return _timeline


@pytest.fixture
def event(state, device):
    def _event(hours_ago=1, **over):
        at = utcnow() - timedelta(hours=hours_ago)
        values = {
            "device_id": device.id, "fingerprint": f"{hours_ago}", "rule": "x",
            "level": "suspicious",
            "evidence": "REAL_OBSERVATION", "title": "A program hides", "reason": "It is odd.",
            "action": "Look at it.", "facts": [{"label": "Path", "value": "C:\\x.exe"}],
            "seen": [], "subjects": [], "first_at": at, "last_at": at, "noticed_at": at,
            "state": "open", **over,
        }  # fmt: skip
        with state.db.write() as db:
            db.add(row := SecurityEvent(**values))
            db.flush()
            return row.id

    return _event


@pytest.fixture
def beats(state, device):
    """Reports at these minutes ago, from a device that has been enrolled for a month."""

    def _beats(*minutes):
        now = utcnow()
        with state.db.write() as db:
            db.execute(update(Device).values(enrolled_at=now - timedelta(days=30)))
            db.execute(delete(DeviceHeartbeat))
            for m in minutes:
                at = now - timedelta(minutes=m)
                db.add(
                    DeviceHeartbeat(
                        device_id=device.id, received_at=at, evidence="REAL_OBSERVATION"
                    )
                )

    return _beats


def test_found_changed_decided_and_access_stand_in_one_order(owner, device, timeline, event):
    device.send("PUT", "inventory", body(service()))
    device.send("PUT", "inventory", body(service(start_type="disabled", account="Bob")))
    n = event(2)
    owner.post(f"{API}/events/{n}/review", json={"state": "expected"})
    got = timeline()["entries"]
    assert [e["at"] for e in got] == sorted((e["at"] for e in got), reverse=True)
    by = {e["kind"]: e for e in reversed(got)}
    assert got[-1]["id"] == f"event-{n}" and by["found"]["state"] == "expected"
    assert by["changed"]["title"] == "Service changed: Print Spooler"
    assert by["changed"]["detail"].startswith("Starts was automatic, now disabled")
    assert "Account was LocalSystem, now Bob" in by["changed"]["detail"]
    assert by["changed"]["since"] <= by["changed"]["at"]
    assert by["decided"]["title"] == "Marked as expected: A program hides"
    assert by["decided"]["device_id"] == device.id
    assert "The owner account was created" in {e["title"] for e in got if e["kind"] == "system"}


def test_a_period_and_a_device_limit_it(device, timeline, event, owner):
    event(1)
    event(30)
    found = lambda t: [e for e in t["entries"] if e["kind"] == "found"]  # noqa: E731
    assert len(found(timeline(1))) == 1
    assert len(found(timeline(7, device_id=device.id))) == 2
    now = utcnow()
    for start, end, status in (
        (now, now, 422), (now, now - timedelta(1), 422), (now - timedelta(93), now, 422),
        (now - timedelta(92), now, 200),
    ):  # fmt: skip
        params = {"start": start.isoformat(), "end": end.isoformat()}
        assert owner.get(f"{API}/timeline", params=params).status_code == status
    params = {"start": "2026-01-01T00:00:00", "end": "2026-01-02T00:00:00"}
    assert owner.get(f"{API}/timeline", params=params).status_code == 422
    assert owner.get(f"{API}/report?device_id=nope").status_code == 404
    assert owner.get(f"{API}/report?days=91").status_code == 422
    assert owner.post(f"{API}/report", json={"days": 5}).status_code == 422


def test_silence_is_said_with_its_time_and_only_where_reports_are_kept(timeline, beats, state):
    beats(*range(300, 200, -4), *range(100, 0, -4))
    [long] = [s for s in timeline(1)["silences"] if _minutes(s) < 600]
    assert 95 < _minutes(long) < 105
    got = timeline(7)
    kept = utcnow() - timedelta(days=state.settings.heartbeat_retention_days)
    assert (
        min(s["start"] for s in got["silences"]) >= (kept - timedelta(minutes=1)).isoformat()[:16]
    )
    assert datetime.fromisoformat(got["silences_from"]) - kept < timedelta(minutes=1)


def _minutes(s):
    a, b = (datetime.fromisoformat(s[k]) for k in ("start", "end"))
    return (b - a).total_seconds() / 60


def test_a_device_that_was_never_there_was_not_silent_before(timeline):
    assert timeline()["silences"] == []


def test_a_very_long_time_says_that_it_was_cut(monkeypatch, timeline, event):
    monkeypatch.setattr("sentinel_backend.services.timeline.MAX_ENTRIES", 3)
    for n in range(1, 6):
        event(n)
    got = timeline()
    assert got["truncated"] and len(got["entries"]) == 3


def test_the_report_leads_with_what_needs_you_and_runs_nothing(owner, device, event):
    html = owner.get(f"{API}/report").json()["html"]
    assert "Nothing was checked yet" in html
    assert "Test laptop was added on" in html
    n = event(3, fingerprint="early")
    assert "One serious thing needs you" in owner.get(f"{API}/report").json()["html"]
    owner.post(f"{API}/events/{n}/review", json={"state": "resolved"})
    device.send("PUT", "inventory", body(service()))
    assert "Nothing waits for you" in owner.get(f"{API}/report").json()["html"]
    event(1, title="<script>alert(1)</script> \u202efdp.exe", fingerprint="bad")
    event(2, level="unusual")
    html = owner.get(f"{API}/report").json()["html"]
    assert "One serious thing needs you" in html and "1 unusual thing waits too" in html
    assert "<script" not in html and "\u202e" not in html
    assert "&lt;script&gt;alert(1)" in html
    assert "default-src 'none'" in html
    assert "http://" not in html and "https://" not in html.replace(
        "https://openfontlicense.org", ""
    )


def test_a_saved_file_can_be_checked_until_a_letter_changes(owner, state):
    saved = owner.post(f"{API}/report", json={"days": 30}).json()
    assert saved["name"].endswith(".html")
    assert hashlib.sha256(saved["content"].encode()).hexdigest() == saved["sha256"]
    check = lambda sha: owner.post(f"{API}/files/check", json={"sha256": sha}).json()  # noqa: E731
    good = check(saved["sha256"])
    assert good["known"] and good["kind"] == "report" and good["log_intact"]
    assert not check(hashlib.sha256(saved["content"].encode() + b" ").hexdigest())["known"]
    assert owner.post(f"{API}/files/check", json={"sha256": "x"}).status_code == 422
    with state.db.write() as db:
        db.execute(update(AuditLog).where(AuditLog.seq == 1).values(actor_label="someone"))
    assert not check(saved["sha256"])["log_intact"]


def test_the_evidence_file_holds_the_records_and_no_secret(owner, device, event, state):
    device.send("PUT", "inventory", body(service()))
    device.send("PUT", "inventory", body(service(path="C:\\Temp\\x.exe")))
    n = event(2)
    owner.post(f"{API}/events/{n}/incident")
    now = utcnow()
    period = {
        "start": (now - timedelta(1)).isoformat(),
        "end": (now + timedelta(minutes=1)).isoformat(),
    }
    saved = owner.post(f"{API}/evidence", json=period).json()
    data = json.loads(saved["content"])
    assert data["format"] == "sentinel-x-evidence" and data["version"] == 1
    assert n in [e["id"] for e in data["events"]]
    assert data["incidents"][0]["events"] == [n]
    assert data["changes"][0]["after"]["path"] == "C:\\Temp\\x.exe"
    assert data["audit_log"][0]["mac"]
    for secret in ("public_key", "password_hash", "token_hash", "PRIVATE KEY"):
        assert secret not in saved["content"]
    known = owner.post(f"{API}/files/check", json={"sha256": saved["sha256"]}).json()
    assert known["kind"] == "evidence" and known["start"][:16] == period["start"][:16]


def test_a_viewer_may_look_but_not_save_and_nobody_else_may_look(owner, state, app):
    with state.db.write() as db:
        db.execute(update(User).values(role="viewer"))
    assert owner.get(f"{API}/report").status_code == 200
    now = utcnow().isoformat()
    for path, data in (
        ("report", {"days": 7}), ("files/check", {"sha256": "0" * 64}),
        ("evidence", {"start": "2026-01-01T00:00:00Z", "end": now}),
    ):  # fmt: skip
        assert owner.post(f"{API}/{path}", json=data).status_code == 403
    owner.cookies.clear()
    assert owner.get(f"{API}/report").status_code == 401
    assert owner.get(f"{API}/timeline").status_code == 401


def test_a_deleted_device_takes_its_past_along(owner, device, event, timeline, state):
    event(1)
    device.send("PUT", "inventory", body(service()))
    device.send("PUT", "inventory", body(service("new")))
    with state.db.write() as db:
        db.execute(delete(Device))
        assert db.query(DeviceChange).count() == 0
    assert {e["kind"] for e in timeline()["entries"]} == {"system"}


@pytest.mark.parametrize("days", [1, 7, 30, 90])
def test_every_day_of_the_period_is_in_the_picture_or_counted(days):
    now = utcnow()
    entries = [
        paper.Entry(
            at=now - timedelta(days=d, minutes=1), kind=paper.EntryKind.CHANGED, title=f"thing {d}"
        )
        for d in range(days)
    ]  # fmt: skip
    html = paper.render(
        paper.Report(
            start=now - timedelta(days=days), end=now, made_by="a test", nodes=[], waiting=[],
            entries=entries, checked=True,
        )
    )  # fmt: skip
    assert f"{days} changed" in html
    assert all(f"thing {d}" in html for d in range(days))
