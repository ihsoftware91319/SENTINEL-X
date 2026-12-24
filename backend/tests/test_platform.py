"""Audit chain, migrations, configuration, catalogue, CLI and static serving."""

import hashlib
import json
import stat
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from conftest import API, BASE
from cryptography import x509
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import delete, select, update

from sentinel_backend import cli
from sentinel_backend.app import Dashboard, create_app
from sentinel_backend.config import Settings
from sentinel_backend.models import AuditLog, Base, CapabilityStatus
from sentinel_backend.security import ServerKey, canonical_request, utcnow
from sentinel_backend.services import audit
from sentinel_backend.services.ratelimit import RateLimiter


def verify(state):
    with state.db.read() as db:
        return audit.verify(db, state.key)


def fill(state, n=5):
    for i in range(n):
        with state.db.write() as db:
            audit.record(db, state.key, audit.SYSTEM, "test", detail={"i": i})


def test_audit_chain_intact_and_paged(owner, state):
    fill(state)
    assert owner.get(f"{API}/audit/verify").json()["ok"] is True
    first = owner.get(f"{API}/audit", params={"limit": 4}).json()
    rest = owner.get(f"{API}/audit", params={"limit": 4, "before": first["next_before"]}).json()
    assert [e["seq"] for e in first["items"] + rest["items"]] == [6, 5, 4, 3, 2, 1]
    assert rest["next_before"] is None


@pytest.mark.parametrize(
    "tamper,broken_at",
    [
        (update(AuditLog).where(AuditLog.seq == 3).values(detail={"i": 99}), 3),
        (update(AuditLog).where(AuditLog.seq == 2).values(at=utcnow() - timedelta(days=1)), 2),
        (delete(AuditLog).where(AuditLog.seq == 3), 3),
        (delete(AuditLog).where(AuditLog.seq == 5), 5),
    ],
)
def test_audit_detects_tampering(state, tamper, broken_at):
    fill(state)
    assert verify(state).ok
    with state.db.write() as db:
        db.execute(tamper)
    result = verify(state)
    assert not result.ok and result.broken_at == broken_at


def test_audit_survives_concurrent_writers(state):
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda _: fill(state, 5), range(8)))
    assert verify(state) == audit.Verification(True, 40)


def test_audit_rolls_back_with_its_action(state):
    with pytest.raises(RuntimeError), state.db.write() as db:
        audit.record(db, state.key, audit.SYSTEM, "test")
        raise RuntimeError
    assert verify(state) == audit.Verification(True, 0)


def test_migrations_match_models(state):
    with state.db.engine.connect() as conn:
        assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []


def test_lan_requires_tls(tmp_path):
    with pytest.raises(ValidationError, match="without TLS"):
        Settings(host="0.0.0.0", data_dir=tmp_path)


def test_server_key_is_private_and_stable(tmp_path):
    path = tmp_path / "server.key"
    a, b = ServerKey.load_or_create(path), ServerKey.load_or_create(path)
    assert a.mac("x", b"m") == b.mac("x", b"m") != a.mac("y", b"m")
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    path.write_bytes(b"short")
    with pytest.raises(ValueError, match="corrupt"):
        ServerKey.load_or_create(path)


def test_rate_limiter_window():
    now = [0.0]
    limiter = RateLimiter(2, 10, clock=lambda: now[0])
    assert limiter.hit("a") is None and limiter.hit("a") is None
    assert limiter.hit("a") == 10
    assert limiter.hit("b") is None
    now[0] = 10.1
    assert limiter.hit("a") is None


def test_catalog_is_consistent(owner):
    c = owner.get(f"{API}/catalog").json()
    modules = {m["id"] for m in c["modules"]}
    assert len(modules) == 22
    assert {f["module"] for f in c["features"]} == modules
    assert {f["state"] for f in c["features"]} <= {"WORKING", "PARTIAL", "PLANNED"}
    assert len(CapabilityStatus) == 8


def test_make_cert(settings, capsys):
    assert cli.make_cert(settings, ["192.168.1.10", "laptop.lan"]) == 0
    cert = x509.load_pem_x509_certificate((settings.data_dir / "tls-cert.pem").read_bytes())
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "laptop.lan" in names.get_values_for_type(x509.DNSName)
    assert cli.make_cert(settings, []) == 1, "must not overwrite an existing key"


def test_backup_restores(settings, state, tmp_path):
    fill(state)
    assert cli.backup(settings, tmp_path / "copy") == 0
    restored = create_app(Settings(data_dir=tmp_path / "copy", dashboard_dir=tmp_path))
    assert verify(restored.state.sentinel) == audit.Verification(True, 5)


def test_dashboard_serving(tmp_path):
    root = tmp_path / "out"
    (root / "_next/static").mkdir(parents=True)
    (root / "index.html").write_text("<script>one()</script><script src='/a.js'></script>")
    (root / "devices.html").write_text("devices")
    (root / "404.html").write_text("missing")
    (root / "_next/static/a.js").write_text("1")
    (tmp_path / "secret.txt").write_text("secret")
    app = create_app(Settings(data_dir=tmp_path / "data", dashboard_dir=root))
    http = TestClient(app, base_url=BASE)
    home = http.get("/")
    csp = home.headers["content-security-policy"]
    assert home.status_code == 200 and csp.count("'sha256-") == 1
    script = next(p for p in csp.split("; ") if p.startswith("script-src"))
    assert "unsafe-inline" not in script
    assert http.get("/devices").text == "devices" == http.get("/devices/").text
    assert "immutable" in http.get("/_next/static/a.js").headers["cache-control"]
    assert http.head("/devices").status_code == 200
    for path in ("/../secret.txt", "/%2e%2e/secret.txt", "/..%2fsecret.txt", "/nope"):
        r = http.get(path)
        assert r.status_code == 404 and "secret" not in r.text
    assert json.loads(http.get("/api/v1/nope").text)["error"]["code"] == "not_found"


@pytest.mark.parametrize(
    "exported", ["__next.devices.view.__PAGE__.txt", "__next.devices/view/__PAGE__.txt"]
)
def test_prefetch_files_have_one_url_on_every_os(tmp_path, exported):
    # Next.js on Windows splits these names into folders, but the browser asks for dots.
    file = tmp_path / "devices/view" / exported
    file.parent.mkdir(parents=True)
    file.write_text("data")
    assert Dashboard(tmp_path).resolve("/devices/view/__next.devices.view.__PAGE__.txt") in (
        Dashboard(tmp_path).files
    )


def test_audit_never_contains_the_password(owner, state):
    owner.post(f"{API}/auth/login", json={"username": "s3cret-typed-here", "password": "x"})
    with state.db.read() as db:
        assert "s3cret" not in str(
            [(e.actor_label, e.detail) for e in db.scalars(select(AuditLog))]
        )


def test_canonical_request_vector():
    # The Kotlin client asserts the same value in ClientTest.kt.
    text = canonical_request(
        "dev-1", "POST", "/api/v1/agent/heartbeat", "1700000000", "abcdefghijklmnop", b"{}"
    )
    assert hashlib.sha256(text).hexdigest() == (
        "f01e7b16b05c9251e017d39d2a51050b5d6e6987a9e7d973ff385999c07092e1"
    )
