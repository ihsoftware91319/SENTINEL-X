"""Encryption on disk: what a copy of the disk shows, and the move from a plain database."""

import sqlite3

import pytest
from conftest import API, BASE, CSRF, PASSWORD
from fastapi.testclient import TestClient
from sentinel_core import private

from sentinel_backend import cli
from sentinel_backend.app import create_app
from sentinel_backend.db import Database
from sentinel_backend.models import User
from sentinel_backend.security import ServerKey, hash_password, utcnow

NAME = "somebody-recognisable"


def add_user(db):
    with db.write() as s:
        s.add(
            User(
                username=NAME, password_hash=hash_password(PASSWORD), role="owner",
                created_at=utcnow(),
            )
        )  # fmt: skip


def on_disk(settings):
    return b"".join(p.read_bytes() for p in settings.data_dir.glob("sentinel.db*"))


@pytest.fixture
def plain(settings):
    """As version 0.26.0 left it, with something still in the write-ahead log."""
    settings.ensure_data_dir()
    db = Database(settings.db_url)
    db.migrate()
    add_user(db)
    db.dispose()
    assert NAME.encode() in on_disk(settings)
    return settings


def test_a_new_database_is_unreadable_without_the_key(settings, state):
    add_user(state.db)
    assert state.db.encrypted
    data = on_disk(settings)
    assert NAME.encode() not in data and b"CREATE TABLE" not in data and b"SQLite" not in data
    with pytest.raises(sqlite3.DatabaseError):
        sqlite3.connect(settings.data_dir / "sentinel.db").execute("SELECT * FROM users")
    other = Database(settings.db_url, b"x" * 32)
    with pytest.raises(Exception, match="not a database"), other.read() as s:
        s.get(User, "x")


def test_a_plain_database_is_encrypted_at_the_next_start(plain):
    app = create_app(plain)
    state = app.state.sentinel
    assert state.db.encrypted and state.setup_token is None
    assert NAME.encode() not in on_disk(plain)
    assert sorted(p.name for p in plain.data_dir.glob("*.encrypting*")) == []
    with TestClient(app, base_url=BASE, headers=CSRF) as c:
        r = c.post(f"{API}/auth/login", json={"username": NAME, "password": PASSWORD})
        assert r.status_code == 200, r.text
    state.db.dispose()
    again = create_app(plain)
    assert again.state.sentinel.db.encrypted


def test_a_database_in_use_stays_as_it_is(plain, caplog):
    busy = private.dbapi2.connect(str(plain.data_dir / "sentinel.db"), isolation_level=None)
    busy.execute("BEGIN IMMEDIATE")
    key = ServerKey.load_or_create(plain.data_dir / "server.key")
    with pytest.raises((private.dbapi2.Error, OSError)):
        private.encrypt(plain.data_dir / "sentinel.db", key.database)
    busy.execute("ROLLBACK")
    busy.close()
    assert NAME.encode() in on_disk(plain), "nothing was lost"
    assert private.is_plain(plain.data_dir / "sentinel.db")


def test_a_key_from_before_wrapping_still_works(tmp_path):
    path = tmp_path / "server.key"
    path.write_bytes(b"k" * 32)
    before = ServerKey(b"k" * 32)
    for _ in range(2):
        assert ServerKey.load_or_create(path).mac("x", b"m") == before.mac("x", b"m")
    assert private.WINDOWS != (path.read_bytes() == b"k" * 32), "wrapped on Windows only"


def test_a_key_of_somebody_else_is_explained(tmp_path, settings, capsys):
    settings.ensure_data_dir()
    (settings.data_dir / "server.key").write_bytes(b"SXDPAPI1" + b"not for this account")
    with pytest.raises(ValueError, match=r"server\.key"):
        ServerKey.load_or_create(settings.data_dir / "server.key")


def test_a_backup_is_encrypted_and_brings_its_key(settings, state, tmp_path):
    add_user(state.db)
    assert cli.backup(settings, tmp_path / "copy") == 0
    assert not private.is_plain(tmp_path / "copy" / "sentinel.db")
    assert len((tmp_path / "copy" / "server.key").read_bytes()) == 32
