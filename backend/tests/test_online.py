"""The online AI. Groq is a stand-in here, and it remembers everything that reached it."""

import json
import logging
import threading
import time
from datetime import timedelta

import httpx
import pytest
from conftest import API, BASE, PASSWORD, FakeDevice
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from test_analyst import GOOD, event, ollama, send  # noqa: F401
from test_detection import PUBLIC, process

from sentinel_backend.models import AuditLog, OnlineAI
from sentinel_backend.services import online, redact

KEY = "gsk_0123456789abcdefABCDEF"
URL = f"{API}/analyst"
QUESTION = {"subject": "question", "question": "What is new?"}


class Groq:
    def __init__(self):
        self.asked, self.reached = [], 0
        self.answer, self.reason, self.chat = GOOD, "stop", None
        self.models = [online.MODEL]

    def __call__(self, request):
        assert str(request.url).startswith("https://api.groq.com/openai/v1/")
        self.reached += 1
        if request.headers["Authorization"] != f"Bearer {KEY}":
            return httpx.Response(401, json={"error": {"code": "invalid_api_key"}})
        if request.url.path.endswith("/models"):
            assert request.content == b""
            return httpx.Response(200, json={"data": [{"id": m} for m in self.models]})
        assert request.url.path.endswith("/chat/completions")
        self.asked.append(request.content.decode())
        if self.chat:
            return self.chat(request)
        said = self.answer if isinstance(self.answer, str) else json.dumps(self.answer)
        choice = {"message": {"content": said}, "finish_reason": self.reason}
        return httpx.Response(200, json={"choices": [choice]})


@pytest.fixture
def groq(state):
    fake = Groq()
    state.online_transport = httpx.MockTransport(fake)
    return fake


@pytest.fixture
def on(owner, groq, ollama):  # noqa: F811
    assert owner.put(f"{URL}/online", json={"key": KEY}).status_code == 200
    return groq


@pytest.fixture
def preview(owner):
    def _preview(status=201, **over):
        r = owner.post(f"{URL}/previews", json={**(over or QUESTION)})
        assert r.status_code == status, r.text
        return r.json() if status == 201 else r.json()["error"]

    return _preview


@pytest.fixture
def confirm(owner):
    def _confirm(p, status=201):
        r = owner.post(f"{URL}/previews/{p['token']}/send")
        assert r.status_code == status, r.text
        if status != 201:
            return r.json()["error"]
        for _ in range(200):
            [a, *_] = owner.get(f"{URL}/answers").json()
            if a["state"] != "running":
                return a
            time.sleep(0.02)
        raise AssertionError("no answer")

    return _confirm


# --- Off, on and off again -------------------------------------------------------------------


def test_off_until_a_key_is_saved(owner, groq, ollama, preview, event):  # noqa: F811
    assert owner.get(URL).json()["online"]["enabled"] is False
    assert preview(409)["code"] == "online_off"
    assert owner.post(f"{URL}/answers", json=QUESTION).status_code == 201
    assert groq.reached == 0


def test_the_key_is_tried_sealed_and_never_shown(owner, state, on, caplog):
    caplog.set_level(logging.DEBUG)
    for wrong in ("short", "with space 0123456789", "line\nbreak0123456789", ""):
        assert owner.put(f"{URL}/online", json={"key": wrong}).status_code == 422
    r = owner.put(f"{URL}/online", json={"key": "gsk_wrong0123456789"})
    assert r.json()["error"]["message"] == "Groq did not accept the key. The key was not saved."
    r = owner.put(f"{URL}/online", json={"key": KEY})
    assert r.json()["enabled"] is True and KEY not in r.text
    assert KEY not in owner.get(URL).text
    with state.db.read() as db:
        row = db.get(OnlineAI, "groq")
        assert KEY not in row.sealed_key and online.unseal(state, row) == KEY
        everything = [
            str(db.execute(text(f"SELECT * FROM {t}")).all())  # noqa: S608
            for t in ("audit_logs", "online_ai", "analyst_answers")
        ]
    assert KEY not in "".join(everything) and KEY not in caplog.text
    # Trying the key sent nothing about the devices.
    assert on.asked == []


def test_a_key_without_the_model_is_not_saved(owner, groq):
    groq.models = ["something/else"]
    assert owner.put(f"{URL}/online", json={"key": KEY}).status_code == 422
    assert owner.get(URL).json()["online"]["enabled"] is False


def test_turning_off_deletes_the_key_and_what_was_prepared(owner, state, on, preview, confirm):
    p = preview()
    assert owner.delete(f"{URL}/online").status_code == 204
    with state.db.read() as db:
        assert db.scalars(select(OnlineAI)).all() == []
    assert confirm(p, 410)["code"] == "preview_gone" and on.asked == []


# --- Nothing is sent that was not shown ------------------------------------------------------


def test_only_what_was_shown_is_sent_and_only_once(owner, on, preview, confirm, event):  # noqa: F811
    p = preview(subject="event", subject_id=event["id"])
    assert on.asked == [] and owner.get(f"{URL}/answers").json() == []
    a = confirm(p)
    assert on.asked == [p["body"]]
    assert (a["state"], a["sent_to"], a["model"]) == ("done", "Groq", online.MODEL)
    assert a["result"]["summary"] == GOOD["summary"] and a["title"] == event["title"]
    prompt = json.loads(p["body"])["messages"][1]["content"]
    assert all(json.dumps(r["text"], ensure_ascii=False) in prompt for r in p["records"])
    assert confirm(p, 410)["code"] == "preview_gone" and len(on.asked) == 1


def test_a_double_click_sends_once(owner, on, preview):
    token, codes = preview()["token"], []

    def click():
        codes.append(owner.post(f"{URL}/previews/{token}/send").status_code)

    threads = [threading.Thread(target=click) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert codes.count(201) == 1


def test_an_old_preview_is_not_sent(on, preview, confirm, monkeypatch):
    monkeypatch.setattr(online, "PREVIEW_LIFETIME", timedelta(seconds=-1))
    assert confirm(preview(), 410)["code"] == "preview_gone"
    assert on.asked == []


def test_a_removed_device_is_not_sent(owner, on, preview, confirm, device, event):  # noqa: F811
    p = preview(subject="event", subject_id=event["id"])
    owner.post(f"{API}/devices/{device.id}/revoke", json={"password": PASSWORD})
    assert confirm(p, 410)["code"] == "preview_gone" and on.asked == []


def test_few_previews_are_kept(state, on, preview):
    for _ in range(8):
        preview()
    assert len(state.previews) == online.MAX_PREVIEWS


def test_the_local_ai_never_uses_the_internet(owner, on, ollama):  # noqa: F811
    before = on.reached
    a = owner.post(f"{URL}/answers", json=QUESTION).json()
    assert a["sent_to"] is None and on.reached == before


def test_the_form_fits_the_strict_mode(on, preview):
    sent = json.loads(preview()["body"])
    form = sent["response_format"]["json_schema"]
    assert form["strict"] is True and "tools" not in sent

    def walk(x):
        if isinstance(x, dict):
            assert "minItems" not in x and "maxItems" not in x
            if x.get("type") == "object":
                assert x["additionalProperties"] is False
                assert set(x["required"]) == set(x["properties"])
            [walk(v) for v in x.values()]
        if isinstance(x, list):
            [walk(v) for v in x]

    walk(form["schema"])


# --- Private names ---------------------------------------------------------------------------


def hidden(value, *names):
    r = redact.Redactor()
    for kind, name in names:
        r.know(kind, name)
    out = r.hide(value)
    assert r.restore(out) == value
    return out


@pytest.mark.parametrize(
    "value,out",
    [
        (r"C:\Users\zainab\a.exe", r"C:\Users\user-A\a.exe"),
        (r"C:\Users\Zainab Ali\App Data\a.exe", r"C:\Users\user-A\App Data\a.exe"),
        (r"c:/users/ZAINAB~1/a.exe and more", "c:/users/user-A/a.exe and more"),
        (r"Seen C:\Users\zainab, twice", r"Seen C:\Users\user-A, twice"),
        ("/home/zainab/x", "/home/user-A/x"),
        (r"C:\Users\Public\a.exe", r"C:\Users\Public\a.exe"),
        ("192.168.10.7 to 8.8.8.8", "local-address-A to 8.8.8.8"),
        ("10.0.0.1 and 10.0.0.2 and 10.0.0.1",
         "local-address-A and local-address-B and local-address-A"),
        ("fe80::1c2:3 on ::1, 127.0.0.1, 0.0.0.0", "local-address-A on ::1, 127.0.0.1, 0.0.0.0"),
        ("at 12:34:56, build 10.0.19045", "at 12:34:56, build 10.0.19045"),
        ("aa:bb:cc:dd:ee:ff", "hardware-A"),
        ("write to z.ali@example.com now", "write to email-A now"),
        ("S-1-5-21-1004336348-1177238915-682003330-512", "account-number-A"),
        ("S-1-5-18", "S-1-5-18"),
        ("x.exe --password hunter2 -v", "x.exe --password secret-A -v"),
        ("https://a.example/?token=abc&x=1", "https://a.example/?token=secret-A&x=1"),
        ("https://bob:pw@a.example/", "https://secret-A@a.example/"),
        ("Authorization: Bearer abc.def", "Authorization: Bearer secret-A"),
    ],
)  # fmt: skip
def test_private_parts_are_replaced(value, out):
    assert hidden(value) == out


def test_known_names_are_replaced_everywhere():
    said = "zainab signed in on ZAINAB-PC. zainabs.exe stays, user-A and Zainab too."
    out = hidden("zainab on zainab-pc", ("user", "zainab"), ("computer", "zainab-pc"))
    assert out == "user-A on computer-A"
    r = redact.Redactor()
    r.know("computer", "zainab-pc")
    r.know("user", "zainab")
    assert (
        r.hide(said) == "user-A signed in on computer-A. zainabs.exe stays, user-A and user-A too."
    )


def test_no_private_name_reaches_groq(owner, on, preview, confirm, send):  # noqa: F811
    path = r"C:\Users\Zainab Ali\AppData\Roaming\tool.exe"
    send("processes", {**process("tool.exe", path), "user": r"ZPC\zali"})
    asked = {"subject": "question", "question": "Is tool.exe of zali on ZPC at 192.168.1.9 fine?"}
    on.answer = {
        "summary": {"text": "The program tool.exe ran as user-A on computer-B.",
                    "evidence": ["E3"]},
        "statements": [], "unknown": ["Whether user-A started it."], "steps": [],
    }  # fmt: skip
    p = preview(**asked)
    [name] = [d["name"] for d in owner.get(f"{API}/devices").json()]
    a = confirm(p)
    for private in ("zali", "zainab", "zpc", "192.168.1.9", name.lower()):
        assert private not in on.asked[0].lower()
        assert private not in json.dumps(p["records"]).lower()
    assert p["replaced"] >= 5 and "tool.exe" in on.asked[0]
    # On this computer the answer reads with the real names again.
    assert a["title"] == asked["question"] and any(path in r["text"] for r in a["records"])
    said = a["result"]["summary"]["text"].lower() + a["result"]["unknown"][0].lower()
    assert "zali" in said and "user-" not in said and "computer-" not in said


def test_the_audit_names_the_company_but_not_the_question(state, on, preview, confirm):
    confirm(preview(subject="question", question="Why is my private thing here?"))
    with state.db.read() as db:
        rows = db.scalars(select(AuditLog).where(AuditLog.action.like("analyst.%"))).all()
    assert [r.action for r in rows] == ["analyst.online_on", "analyst.asked"]
    assert rows[1].detail["sent_to"] == "Groq" and "private" not in str(rows[1].detail)


# --- What comes back -------------------------------------------------------------------------


def test_the_answer_is_checked_like_any_other(on, preview, confirm):
    on.answer = {**GOOD, "statements": [
        {"text": "It connected to 203.0.114.77.", "evidence": ["E1"]},
        {"text": "Turn off the firewall.", "evidence": ["E1"]},
    ]}  # fmt: skip
    a = confirm(preview())
    assert a["result"]["statements"] == [] and a["result"]["dropped"] >= 2


def error(status, code="", **headers):
    return lambda _: httpx.Response(status, json={"error": {"code": code}}, headers=headers)


@pytest.mark.parametrize(
    "chat,problem",
    [
        (error(401), "did not accept the key"),
        (error(403), "country"),
        (error(429, **{"retry-after": "7"}), "Try again in 8 seconds"),
        (error(429, **{"retry-after": "3000"}), "about 51 minutes"),
        (error(429), "Try again later"),
        (error(413), "too large"),
        (error(400, "json_validate_failed"), "form"),
        (error(400, "model_decommissioned"), "Update SENTINEL X"),
        (error(400), "did not accept the question"),
        (error(503), "problem of its own"),
        (error(302, Location="https://evil.example/"), "did not accept the question"),
        (lambda _: httpx.Response(200, text="<html>"), "does not understand"),
        (lambda _: httpx.Response(200, json=[]), "does not understand"),
        (lambda _: httpx.Response(200, json={"choices": []}), "does not understand"),
        (lambda _: httpx.Response(200, content=b" " * 1_000_001), "does not understand"),
    ],
)
def test_failures_are_explained(on, preview, confirm, chat, problem):
    on.chat = chat
    a = confirm(preview())
    assert a["state"] == "failed" and problem in a["problem"]
    assert KEY not in a["problem"] and len(on.asked) == 1


def test_no_internet(state, on, preview, confirm):
    def refuse(_):
        raise httpx.ConnectError("refused")

    state.online_transport = httpx.MockTransport(refuse)
    assert "could not be reached" in confirm(preview())["problem"]


def test_a_cut_off_answer_is_not_shown(on, preview, confirm):
    on.reason = "length"
    assert "cut off" in confirm(preview())["problem"]


def test_a_key_that_stops_working_is_shown(owner, on, preview, confirm):
    on.chat = error(401)
    confirm(preview())
    assert "did not accept the key" in owner.get(URL).json()["online"]["problem"]
    on.chat = None
    confirm(preview())
    assert owner.get(URL).json()["online"]["problem"] is None


def test_who_may_use_it(anon, on, app):
    stranger = FakeDevice(TestClient(app, base_url=BASE)).http
    assert stranger.put(f"{URL}/online", json={"key": KEY}).status_code in (401, 403)
    assert stranger.delete(f"{URL}/online").status_code in (401, 403)
    assert stranger.post(f"{URL}/previews", json=QUESTION).status_code in (401, 403)
    assert stranger.post(f"{URL}/previews/x/send").status_code in (401, 403)
    assert PUBLIC and on.asked == []
