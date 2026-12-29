"""The second step at sign-in."""

import re
from datetime import UTC, datetime, timedelta

import pytest
from conftest import API, BASE, CSRF, PASSWORD
from fastapi.testclient import TestClient
from sqlalchemy import select

from sentinel_backend import cli
from sentinel_backend.api import auth
from sentinel_backend.models import AuditLog, User
from sentinel_backend.services import second_step

NOW = datetime(2026, 12, 29, 12, 0, 10, tzinfo=UTC)


@pytest.fixture
def clock(monkeypatch):
    class Clock:
        now = NOW

        def tick(self, seconds=second_step.STEP):
            self.now += timedelta(seconds=seconds)

    c = Clock()
    monkeypatch.setattr(auth, "utcnow", lambda: c.now)
    return c


def code(secret, clock, steps=0):
    return second_step.code_at(secret, int(clock.now.timestamp()) // second_step.STEP + steps)


def test_the_codes_are_those_of_the_standard():
    # RFC 6238, appendix B, the last six of its eight digits.
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    for at, digits in ((59, "287082"), (1111111109, "081804"), (20000000000, "353130")):
        assert second_step.code_at(secret, at // 30) == digits


@pytest.fixture
def on(owner, clock):
    started = owner.post(f"{API}/auth/second-step", json={"password": PASSWORD}).json()
    secret = started["secret"]
    assert started["link"].startswith("otpauth://totp/SENTINEL%20X:owner?secret=" + secret)
    wrong = owner.post(f"{API}/auth/second-step/confirm", json={"code": "000000"})
    assert wrong.status_code == 403
    assert owner.get(f"{API}/auth/second-step").json()["enabled"] is False
    r = owner.post(f"{API}/auth/second-step/confirm", json={"code": code(secret, clock)})
    assert r.status_code == 200, r.text
    return secret, r.json()["spare_codes"]


@pytest.fixture
def sign_in(app):
    def _sign_in(typed=None, password=PASSWORD):
        with TestClient(app, base_url=BASE, headers=CSRF) as c:
            data = {"username": "owner", "password": password}
            r = c.post(f"{API}/auth/login", json={**data, **({"code": typed} if typed else {})})
            return r.json().get("error", {}).get("code", r.status_code)

    return _sign_in


def test_sign_in_needs_the_code(on, sign_in, clock):
    secret, _ = on
    assert sign_in() == "code_needed"
    assert sign_in(password="not the password") == "bad_credentials", "says nothing about a code"
    assert sign_in(code(secret, clock)) == "wrong_code", "the one that turned it on is used up"
    clock.tick()
    good = code(secret, clock)
    assert sign_in(f"{good[:3]} {good[3:]}") == 200
    assert sign_in(good) == "wrong_code", "nobody can use it a second time"
    clock.tick()
    assert sign_in(code(secret, clock, steps=1)) == 200, "a phone that is 30 seconds ahead"
    clock.tick(90)
    assert sign_in(code(secret, clock, steps=-3)) == "wrong_code"


def test_codes_cannot_be_guessed_quickly(on, sign_in):
    assert [sign_in(f"{n:06}") for n in range(6)][-1] == "rate_limited"


def test_a_spare_code_works_once(on, sign_in, owner, state):
    _, spare = on
    assert len(set(spare)) == 8 and all(re.fullmatch(r"\w{5}-\w{5}", c) for c in spare)
    assert sign_in(spare[0].lower()) == 200
    assert sign_in(spare[0]) == "wrong_code"
    assert owner.get(f"{API}/auth/second-step").json() == {"enabled": True, "spare_codes_left": 7}
    with state.db.read() as db:
        user = db.scalar(select(User))
        rows = db.scalars(select(AuditLog).where(AuditLog.action == "auth.login")).all()
    stored = f"{user.second_step} {user.spare_codes}"
    assert on[0] not in stored and not any(c in stored for c in spare)
    assert [r.detail.get("second_step") or r.outcome for r in rows] == ["spare", "denied"]


def test_turning_it_off_takes_the_password(on, sign_in, owner):
    url = f"{API}/auth/second-step/off"
    assert owner.post(url, json={"password": "not the password"}).status_code == 403
    assert owner.post(url, json={"password": PASSWORD}).status_code == 204
    assert sign_in() == 200


def test_a_lost_phone_does_not_lock_the_owner_out(on, sign_in, settings, monkeypatch, capsys):
    monkeypatch.setattr(cli, "ask_secret", lambda _: "a brand new password")
    assert cli.reset_password(settings, "owner") == 0
    assert "second step at sign-in is off" in capsys.readouterr().out
    assert sign_in(password="a brand new password") == 200


def test_an_unfinished_start_runs_out(owner, clock):
    secret = owner.post(f"{API}/auth/second-step", json={"password": PASSWORD}).json()["secret"]
    clock.tick(601)
    r = owner.post(f"{API}/auth/second-step/confirm", json={"code": code(secret, clock)})
    assert r.status_code == 409
