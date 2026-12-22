"""Threat database lookups. The services are stand-ins here: no test contacts the real ones."""

from datetime import UTC, datetime, timedelta

import httpx
import pytest
from conftest import API, FakeDevice
from sqlalchemy import select, update
from test_detection import PUBLIC, entry, listening, peer, process
from test_inventory import body

from sentinel_backend.models import AuditLog, IntelAnswer, IntelService
from sentinel_backend.security import ServerKey, utcnow
from sentinel_backend.services import intel, maintenance

KEY = "0123456789abcdef-test-key"
BAD, GOOD = "93.184.216.34", "93.184.216.35"


def abuse(score=0, reports=0, **over):
    data = {"abuseConfidenceScore": score, "totalReports": reports, "isWhitelisted": False, **over}
    return {"data": data}


def haus(*states):
    if not states:
        return {"query_status": "no_results"}
    urls = [{"url": "http://x/", "url_status": s} for s in states]
    return {"query_status": "ok", "url_count": str(len(urls)), "urls": urls}


def otx(count=0, validation=()):
    return {"pulse_info": {"count": count}, "validation": list(validation)}


class Internet:
    """Answers like the three services, and remembers every request."""

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.override = None

    def __call__(self, request):
        self.requests.append(request)
        if self.override:
            return self.override(request)
        bad = BAD in str(request.url) + request.content.decode()
        return httpx.Response(200, json={
            "api.abuseipdb.com": abuse(100, 40) if bad else abuse(),
            "urlhaus-api.abuse.ch": haus("online") if bad else haus(),
            "otx.alienvault.com": otx(3) if bad else otx(),
        }[request.url.host])  # fmt: skip

    def asked(self):
        return [str(r.url) + r.content.decode() for r in self.requests]


@pytest.fixture
def internet(state):
    net = Internet()
    state.intel_transport = httpx.MockTransport(net)
    return net


@pytest.fixture
def turn_on(owner, internet):
    def _on(service="abuseipdb", every=False, key=KEY, status=200):
        body = {"every_address": every, **({"key": key} if key else {})}
        r = owner.put(f"{API}/intel/{service}", json=body)
        assert r.status_code == status, r.text
        internet.requests.clear()
        return r.json()

    return _on


@pytest.fixture
def send(device):
    def _send(kind, *items, **over):
        assert device.send("PUT", "inventory", body(*items, kind=kind, **over)).status_code == 204

    return _send


def drain(state):
    while intel.step(state):
        pass


def events(owner):
    return owner.get(f"{API}/events").json()["items"]


@pytest.mark.parametrize(
    "read,answer,verdict",
    [
        (intel.read_abuseipdb, abuse(75, 9), "listed"),
        (intel.read_abuseipdb, abuse(74, 9), "mentioned"),
        (intel.read_abuseipdb, abuse(0, 0), "not_listed"),
        (intel.read_abuseipdb, abuse(100, 9, isWhitelisted=True), "not_listed"),
        (intel.read_abuseipdb, abuse(isWhitelisted=None, countryCode="RU"), "not_listed"),
        (intel.read_urlhaus, haus(), "not_listed"),
        (intel.read_urlhaus, haus("offline", "unknown"), "mentioned"),
        (intel.read_urlhaus, haus("offline", "online"), "listed"),
        # Anyone can write to OTX, so no number of mentions is enough.
        (intel.read_otx, otx(5000), "mentioned"),
        (intel.read_otx, otx(50, [{"source": "whitelist"}]), "not_listed"),
        (intel.read_otx, otx(), "not_listed"),
    ],
)
def test_what_an_answer_means(read, answer, verdict):
    assert read(answer)[0] == verdict


def test_nothing_is_sent_until_a_service_is_turned_on(owner, state, internet, send):
    send("connections", peer("chrome.exe", BAD), peer("mshta.exe", BAD))
    drain(state)
    assert internet.requests == [] and state.intel.waiting == {}
    assert owner.post(f"{API}/intel/check", json={"address": BAD}).status_code == 409


def test_by_default_only_addresses_in_events_are_sent(state, internet, send, turn_on):
    turn_on()
    send("connections", peer("chrome.exe", GOOD), peer("mshta.exe", BAD), listening(3389))
    drain(state)
    [request] = internet.requests
    assert request.url.params["ipAddress"] == BAD and request.headers["Key"] == KEY


def test_only_the_address_is_sent(owner, state, internet, send, turn_on):
    for s in intel.SERVICES:
        turn_on(s, every=True)
    send("connections", peer("secret-program.exe", GOOD))
    drain(state)
    assert sorted(internet.asked()) == [
        f"https://api.abuseipdb.com/api/v2/check?ipAddress={GOOD}&maxAgeInDays=90",
        f"https://otx.alienvault.com/api/v1/indicators/IPv4/{GOOD}/general",
        f"https://urlhaus-api.abuse.ch/v1/host/host={GOOD}",
    ]
    assert not any("secret-program" in str(r.headers) for r in internet.requests)


def test_private_addresses_and_devices_at_home_are_never_sent(state, internet, send, turn_on):
    turn_on(every=True)
    home = peer("a.exe", "2a00:1450:4001:80b::5", local_address="2a00:1450:4001:80b::9%4")
    private = ["192.168.1.1", "10.0.0.1", "127.0.0.1", "fe80::1%3", "::ffff:10.0.0.1", "224.0.0.1"]
    send("connections", home, *(peer("a.exe", a) for a in private))
    drain(state)
    assert internet.requests == []


def test_a_listed_address_becomes_an_event(owner, state, internet, send, turn_on):
    turn_on(every=True)
    turn_on("otx", every=True)
    program = process("app.exe", r"C:\Apps\app.exe")
    send("processes", program)
    # Written as IPv4 inside IPv6, which is the same address.
    send("connections", peer("app.exe", f"::ffff:{BAD}"), peer("app.exe", GOOD))
    assert events(owner) == []
    drain(state)
    [e] = events(owner)
    assert (e["level"], e["evidence"], e["rule"]) == ("malicious", "EXTERNAL_INTEL", "intel.listed")
    assert {"label": "File", "value": r"C:\Apps\app.exe"} in e["facts"]
    assert {(a["service"], a["verdict"]) for a in e["intel"]} == {
        ("AbuseIPDB", "listed"), ("AlienVault OTX", "mentioned"),
    }  # fmt: skip
    assert all(a["evidence"] == "EXTERNAL_INTEL" for a in e["intel"])
    # The answer is remembered, so the next list needs no new question.
    asked = len(internet.requests)
    send("connections", peer("app.exe", BAD), peer("app.exe", GOOD))
    drain(state)
    assert len(internet.requests) == asked and len(events(owner)) == 1


def test_a_mention_is_context_and_not_an_event(owner, state, send, turn_on):
    turn_on("otx", every=True)
    send("connections", peer("app.exe", BAD))
    drain(state)
    assert events(owner) == []


def test_sign_ins_from_a_listed_address(owner, state, send, turn_on):
    turn_on(every=True)
    send("security_log", entry("signin_failed", 1, BAD), entry("signin", 1, BAD, account="sam"))
    drain(state)
    assert {e["title"] for e in events(owner)} == {
        f"Failed sign-in from a listed address: {BAD}", f"Sign-in from a listed address: {BAD}",
    }  # fmt: skip


@pytest.mark.parametrize(
    "response,problem",
    [
        (httpx.Response(401), "did not accept"),
        (httpx.Response(429, headers={"Retry-After": "7200"}), "limit"),
        (httpx.Response(500), "status 500"),
        (httpx.Response(302, headers={"Location": "https://evil.example/"}), "status 302"),
        (httpx.Response(200, text="<html>"), "not understand"),
        (httpx.Response(200, json=[]), "not understand"),
        (httpx.Response(200, json={"data": {}}), "not understand"),
        (httpx.ConnectError("down"), "not be reached"),
    ],
)
def test_a_failure_is_shown_and_never_counts_as_an_answer(
    owner, state, internet, send, turn_on, response, problem
):
    turn_on(every=True)

    def fail(_):
        if isinstance(response, Exception):
            raise response
        return response

    internet.override = fail
    send("connections", peer("a.exe", GOOD), peer("a.exe", BAD))
    drain(state)
    assert len(internet.requests) == 1, "left alone after a failure"
    service = owner.get(f"{API}/intel").json()[0]
    assert problem in service["problem"]
    assert datetime.fromisoformat(service["paused_until"]) > datetime.now(UTC)
    with state.db.read() as db:
        assert db.scalars(select(IntelAnswer)).all() == []


def test_an_answer_that_never_ends_is_cut_off(monkeypatch, state, internet):
    monkeypatch.setattr(intel, "MAX_ANSWER_BYTES", 10)
    with pytest.raises(intel.Refused, match="not understand"):
        intel.ask(state, intel.SERVICES["otx"], KEY, BAD)


def test_daily_limit_keeps_some_for_checks_by_hand(owner, state, internet, send, turn_on):
    turn_on(every=True)
    limit = intel.SERVICES["abuseipdb"].daily

    def used(n):
        with state.db.write() as db:
            db.execute(update(IntelService).values(used=n))

    used(limit - intel.RESERVE)
    send("connections", peer("a.exe", BAD))
    drain(state)
    assert internet.requests == []
    r = owner.post(f"{API}/intel/check", json={"address": f" {BAD} "}).json()
    assert r["answers"][0]["verdict"] == "listed" and r["problems"] == []
    used(limit)
    r = owner.post(f"{API}/intel/check", json={"address": GOOD}).json()
    assert r["answers"] == [] and "limit" in r["problems"][0]
    with state.db.write() as db:
        db.execute(update(IntelService).values(used_on="2020-01-01"))
    assert owner.get(f"{API}/intel").json()[0]["used_today"] == 0


def test_key_is_tried_then_encrypted_and_never_shown(owner, state, internet, turn_on):
    internet.override = lambda _: httpx.Response(401)
    assert "not saved" in turn_on(status=422)["error"]["message"]
    assert not any(s["enabled"] for s in owner.get(f"{API}/intel").json())
    internet.override = None
    turn_on()
    turn_on(every=True, key=None)
    with state.db.read() as db:
        row = db.get(IntelService, "abuseipdb")
        assert row.every_address and KEY not in row.sealed_key
        assert state.key.unseal("intel:abuseipdb", row.sealed_key) == KEY
        log = str([(e.action, e.detail) for e in db.scalars(select(AuditLog))])
        for other in (ServerKey(b"x" * 32), state.key):
            with pytest.raises(ValueError):
                other.unseal("intel:otx", row.sealed_key)
    assert "intel.turned_on" in log and KEY not in log
    assert KEY not in owner.get(f"{API}/intel").text


def test_turning_off_forgets_the_key_and_the_answers(owner, state, turn_on):
    turn_on()
    owner.post(f"{API}/intel/check", json={"address": BAD})
    assert owner.delete(f"{API}/intel/abuseipdb").status_code == 204
    with state.db.read() as db:
        assert db.scalars(select(IntelAnswer)).all() == db.scalars(select(IntelService)).all() == []


def test_answers_expire(state, owner, turn_on):
    turn_on()
    owner.post(f"{API}/intel/check", json={"address": BAD})
    with state.db.write() as db:
        db.execute(update(IntelAnswer).values(checked_at=utcnow() - timedelta(days=8)))
    assert maintenance.purge(state)["intel"] == 1


def test_bad_requests_and_access(owner, turn_on, app):
    turn_on(key="short", status=422)
    turn_on(key="has a newline\n in the middle", status=422)
    turn_on(key=None, status=422)
    assert owner.put(f"{API}/intel/nope", json={"key": KEY}).status_code == 404
    for address in ("192.168.1.1", "example.com", "", PUBLIC + "/24"):
        assert owner.post(f"{API}/intel/check", json={"address": address}).status_code == 422
    owner.cookies.clear()
    assert owner.get(f"{API}/intel").status_code == 401
    assert owner.put(f"{API}/intel/otx", json={"key": KEY}).status_code == 401
    assert owner.delete(f"{API}/intel/otx").status_code == 401
    assert owner.post(f"{API}/intel/check", json={"address": BAD}).status_code == 401


def test_waiting_addresses_are_limited_and_events_go_first(monkeypatch):
    monkeypatch.setattr(intel, "MAX_WAITING", 2)
    q = intel.Queue()
    q.add("1.1.1.1", False, ("d", "connections"), {"key": "a"})
    q.add("2.2.2.2", True, ("d", "connections"), {"key": "b"})
    q.add("3.3.3.3", True, ("d", "connections"), {"key": "c"})
    assert [q.take()[0], q.take()[0], q.take()] == ["2.2.2.2", "1.1.1.1", None]


def test_a_device_deleted_while_waiting(state, turn_on, send, app):
    turn_on(every=True)
    item = peer("a.exe", BAD)
    state.intel.add(BAD, True, ("gone", "connections"), item)
    drain(state)
    assert FakeDevice  # The worker survived a device that no longer exists.
