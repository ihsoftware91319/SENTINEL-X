"""The leak check: what leaves the computer, and that a bad answer never reads as good news."""

import hashlib

import httpx
import pytest
from conftest import API
from sqlalchemy import func, select

from sentinel_backend.models import AuditLog

FULL = hashlib.sha1(b"password").hexdigest().upper()  # noqa: S324 - the service wants SHA-1
HEAD, TAIL = FULL[:5], FULL[5:]


class Service:
    def __init__(self):
        self.asked = []
        self.reply = httpx.Response(200, text=f"{TAIL}:52256179\r\n{'0' * 35}:0\r\n")

    def __call__(self, request):
        self.asked.append(request)
        return self.reply


@pytest.fixture
def service(state):
    s = Service()
    state.leaks_transport = httpx.MockTransport(s)
    return s


def look(owner, prefix=HEAD):
    return owner.post(f"{API}/leaks/passwords", json={"prefix": prefix})


def test_only_five_characters_leave(owner, service, state):
    with state.db.read() as db:
        before = db.scalar(select(func.count()).select_from(AuditLog))
    r = look(owner)
    assert r.json() == {"found": {TAIL: 52256179}}, "padding is left out"
    [request] = service.asked
    assert str(request.url) == f"https://api.pwnedpasswords.com/range/{HEAD}"
    assert request.headers["add-padding"] == "true" and request.content == b""
    assert "cookie" not in request.headers
    with state.db.read() as db:
        assert db.scalar(select(func.count()).select_from(AuditLog)) == before


@pytest.mark.parametrize("prefix", [FULL, "5baa6", "5BAA", "5BAA/", "../..", ""])
def test_more_than_the_beginning_is_refused(owner, service, prefix):
    assert look(owner, prefix).status_code == 422 and service.asked == []


@pytest.mark.parametrize(
    "reply",
    [
        httpx.Response(200, text=""),
        httpx.Response(200, text="<html>sign in to this Wi-Fi</html>"),
        httpx.Response(302, headers={"location": "https://example.com"}),
        httpx.Response(503),
    ],
)
def test_a_bad_answer_is_not_good_news(owner, service, reply):
    service.reply = reply
    assert look(owner).status_code == 502


def test_needs_a_signed_in_owner(anon, service):
    assert look(anon).status_code == 401 and service.asked == []


def test_is_limited(owner, service):
    assert [look(owner).status_code for _ in range(31)][-1] == 429
