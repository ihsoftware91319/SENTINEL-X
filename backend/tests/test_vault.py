"""The vault: what is on the disk, who may open it, and what happens to damaged files."""

import json
import logging
import os
import zipfile
from urllib.parse import quote, unquote

import pytest
from conftest import API, BASE, CSRF, PASSWORD
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from sentinel_backend import cli
from sentinel_backend.app import create_app
from sentinel_backend.services import vault
from sentinel_backend.services.vault import CHUNK, HEADER, Damaged, Folder, Writer, safe_name

SECRET = "a password for the vault"
V = f"{API}/vault"


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    """The real cost, 256 MB of memory, is used in one test below."""
    monkeypatch.setitem(vault.ARGON, "memory_cost", 1024)


@pytest.fixture
def code(owner):
    r = owner.post(V, json={"password": SECRET})
    assert r.status_code == 201, r.text
    return r.json()["recovery_code"]


def add(client, name="passport.pdf", content=b"secret text"):
    return client.post(
        f"{V}/files", content=content,
        headers={"X-Sentinel-Name": quote(name), "Content-Type": "application/pdf"},
    )  # fmt: skip


def sealed(state):
    return sorted(state.vault.folder.path.glob("*.sealed"))


@pytest.mark.parametrize("size", [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK])
def test_a_file_comes_back_unchanged_and_is_unreadable_on_the_disk(owner, state, code, size):
    content = (b"PLAINTEXT-" * (size // 10 + 1))[:size]
    r = add(owner, "Meine Reise - سفر.pdf", content)
    assert r.status_code == 201, r.text
    [item] = owner.get(V).json()["items"]
    assert (item["name"], item["size"], item["damaged"]) == ("Meine Reise - سفر.pdf", size, False)
    back = owner.get(f"{V}/files/{item['id']}")
    assert back.content == content
    assert back.headers["content-type"] == "application/octet-stream"
    name = back.headers["content-disposition"].removeprefix("attachment; filename*=UTF-8''")
    assert unquote(name) == "Meine Reise - سفر.pdf"
    for path in state.vault.folder.path.iterdir():
        raw = path.read_bytes()
        assert b"PLAINTEXT" not in raw and b"Reise" not in raw and SECRET.encode() not in raw
        assert code.encode() not in raw


def test_names_are_neither_logged_nor_audited(owner, state, code, caplog):
    caplog.set_level(logging.DEBUG)
    item = add(owner, "divorce-papers.pdf").json()
    owner.get(f"{V}/files/{item['id']}")
    owner.delete(f"{V}/files/{item['id']}")
    entries = owner.get(f"{API}/audit").text
    assert "vault.file_added" in entries and "vault.file_deleted" in entries
    assert "divorce" not in entries and item["id"] not in entries
    assert "divorce" not in caplog.text
    assert "divorce" not in str([r.url for r in owner.get(V).history])
    database = b"".join(p.read_bytes() for p in state.settings.data_dir.glob("sentinel.db*"))
    assert b"divorce" not in database


def test_locked_means_nothing_is_shown(owner, state, code):
    item = add(owner).json()
    assert owner.post(f"{V}/lock").status_code == 204
    closed = owner.get(V).json()
    assert (closed["state"], closed["items"], closed["locks_at"]) == ("locked", [], None)
    assert owner.get(f"{V}/files/{item['id']}").status_code == 423
    assert owner.delete(f"{V}/files/{item['id']}").status_code == 423
    assert add(owner).status_code == 423
    assert len(sealed(state)) == 1
    assert owner.post(f"{V}/unlock", json={"password": "not this password"}).status_code == 403
    assert owner.get(V).json()["state"] == "locked"
    assert owner.post(f"{V}/unlock", json={"password": SECRET}).status_code == 204
    assert [i["name"] for i in owner.get(V).json()["items"]] == ["passport.pdf"]


def test_only_the_session_that_opened_it_gets_in(owner, app, code):
    item = add(owner).json()
    other = TestClient(app, base_url=BASE, headers=CSRF)
    assert other.get(V).status_code == 401
    assert add(other).status_code == 401
    other.post(f"{API}/auth/login", json={"username": "owner", "password": PASSWORD})
    assert other.get(V).json()["state"] == "locked"
    assert other.get(f"{V}/files/{item['id']}").status_code == 423
    other.post(f"{API}/auth/logout")
    assert owner.get(V).json()["state"] == "open"


def test_a_file_needs_the_header_that_other_websites_cannot_send(owner, code):
    r = owner.post(f"{V}/files", content=b"x", headers={"X-Sentinel-Request": "0"})
    assert r.status_code == 403


def test_it_locks_by_itself_and_looking_does_not_keep_it_open(owner, state, code, monkeypatch):
    now = [vault.now()]
    monkeypatch.setattr(vault, "now", lambda: now[0])
    state.vault.touch()
    now[0] += 500
    assert owner.get(V).json()["state"] == "open"
    assert state.vault.lock_if_idle() is False
    now[0] += 101
    assert owner.get(V).json()["state"] == "locked"
    assert add(owner).status_code == 423
    assert state.vault.lock_if_idle() is True
    assert state.vault._master is None
    assert state.vault.lock_if_idle() is False


def test_signing_out_and_stopping_forget_the_key(owner, state, code):
    owner.post(f"{API}/auth/logout")
    assert state.vault._master is None


def test_a_restart_leaves_it_locked_and_clears_half_files(owner, state, settings, code):
    add(owner)
    (state.vault.folder.path / "abc.part").write_bytes(b"half")
    again = create_app(settings).state.sentinel
    assert again.vault._master is None
    assert len(sealed(again)) == 1
    assert not list(again.vault.folder.path.glob("*.part"))


def test_guessing_is_slowed_down(owner, code):
    owner.post(f"{V}/lock")
    codes = [owner.post(f"{V}/unlock", json={"password": "wrong"}).status_code for _ in range(6)]
    assert codes == [403] * 5 + [429]


def test_the_password_must_differ_from_the_sign_in(owner):
    r = owner.post(V, json={"password": PASSWORD})
    assert r.json()["error"]["code"] == "same_password"
    assert owner.post(V, json={"password": "short"}).status_code == 422
    assert owner.get(V).json()["state"] == "none"


def test_the_code_opens_it_and_a_new_password_replaces_both(owner, code):
    add(owner)
    owner.post(f"{V}/lock")
    typed = code.lower().replace("-", " ").replace("0", "o").replace("1", "l")
    new = "another vault password"
    r = owner.post(f"{V}/password", json={"secret": typed, "recovery": True, "new_password": new})
    assert r.status_code == 200, r.text
    fresh = r.json()["recovery_code"]
    assert fresh != code
    assert [i["name"] for i in owner.get(V).json()["items"]] == ["passport.pdf"]
    assert owner.post(f"{V}/unlock", json={"password": SECRET}).status_code == 403
    old = {"secret": code, "recovery": True, "new_password": new}
    assert owner.post(f"{V}/password", json=old).status_code == 403
    assert owner.post(f"{V}/unlock", json={"password": new}).status_code == 204


def test_a_second_vault_never_replaces_the_first(owner, state, code):
    add(owner)
    assert owner.post(V, json={"password": SECRET}).status_code == 409
    (state.vault.folder.path / "vault.json").unlink()
    assert owner.post(V, json={"password": SECRET}).status_code == 409
    assert "copy of the vault" in owner.post(f"{V}/unlock", json={"password": SECRET}).text


def test_setting_aside_needs_the_sign_in_password_and_keeps_everything(owner, state, code):
    add(owner)
    assert owner.post(f"{V}/set-aside", json={"password": SECRET}).status_code == 403
    assert owner.post(f"{V}/set-aside", json={"password": PASSWORD}).status_code == 204
    assert owner.get(V).json()["state"] == "none"
    old = Folder(state.settings.data_dir / "vault-old-1")
    assert [i.name for i in old.items(old.unlock(SECRET))] == ["passport.pdf"]
    assert owner.post(V, json={"password": SECRET}).status_code == 201


def flip(path, at):
    data = bytearray(path.read_bytes())
    data[at] ^= 1
    path.write_bytes(data)


def test_damage_is_noticed_and_nothing_wrong_is_handed_out(owner, state, code):
    one = add(owner, "a.txt", b"x" * 100).json()
    two = add(owner, "b.txt", b"y" * 100).json()
    folder = state.vault.folder.path
    a, b = folder / f"{one['id']}.sealed", folder / f"{two['id']}.sealed"
    original = a.read_bytes()

    flip(a, HEADER + 5)
    assert owner.get(f"{V}/files/{one['id']}").status_code == 409
    a.write_bytes(original[:-1])
    assert [i["damaged"] for i in owner.get(V).json()["items"]] == [True, False]
    a.write_bytes(original)
    flip(a, 30)
    items = owner.get(V).json()["items"]
    assert [(i["name"], i["damaged"]) for i in items] == [("b.txt", False), (None, True)]
    # One file in the place of another.
    a.write_bytes(b.read_bytes())
    assert [i["name"] for i in owner.get(V).json()["items"]] == ["b.txt", None]
    assert owner.delete(f"{V}/files/{one['id']}").status_code == 204


def test_pieces_cannot_be_dropped_or_moved(tmp_path):
    folder = Folder(tmp_path / "v")
    master, _ = folder.create(SECRET)
    w = Writer(folder, master, "a", "")
    w.add(os.urandom(3 * CHUNK))
    item = w.finish()
    path = folder.path / f"{item.id}.sealed"
    data, step = path.read_bytes(), CHUNK + 16
    parts = [data[HEADER + i * step :][:step] for i in range(3)]
    path.write_bytes(data[:HEADER] + parts[1] + parts[0] + parts[2])
    with pytest.raises(Damaged):
        next(folder.read(item))
    path.write_bytes(data[:HEADER] + parts[0] + parts[1])
    assert folder.describe(master, item.id).damaged
    with pytest.raises(Damaged):
        list(folder.read(item))


def test_too_large_or_interrupted_files_leave_nothing(owner, state, code, monkeypatch):
    monkeypatch.setattr(vault, "MAX_FILE", 10)
    assert add(owner, content=b"x" * 11).status_code == 413
    folder, master = state.vault.folder, state.vault._master
    w = Writer(folder, master, "a", "")
    with pytest.raises(vault.TooLarge):  # More arrives than was announced.
        w.add(b"x" * 11)
    w.discard()
    assert [p.name for p in folder.path.iterdir()] == ["vault.json"]


def test_a_full_disk_is_explained(owner, state, code, monkeypatch):
    usage = vault.shutil.disk_usage(state.settings.data_dir)._replace(free=1000)
    monkeypatch.setattr(vault.shutil, "disk_usage", lambda _: usage)
    assert add(owner).json()["error"]["code"] == "disk_full"


@pytest.mark.parametrize("bad", ["..", "../server.key", "%2e%2e%2fserver.key", "a" * 32])
def test_an_id_never_leads_out_of_the_folder(owner, state, code, bad):
    assert owner.delete(f"{V}/files/{bad}").status_code in (404, 405)
    assert (state.settings.data_dir / "server.key").exists()


@pytest.mark.parametrize(
    "given,kept",
    [
        ("../../etc/passwd", ".._.._etc_passwd"), ("C:\\a.txt", "C__a.txt"), ("", "_"),
        ("..", "_"), ("con.txt", "_con.txt"), ("a. ", "a"),
        ("invoice\u202efdp.exe", "invoice_fdp.exe"),
        ("x" * 300 + ".pdf", "x" * 196 + ".pdf"), ("\ud800a", "?a"),
    ],
)  # fmt: skip
def test_names_are_safe_to_save(given, kept):
    assert safe_name(given) == kept


def test_a_backup_opens_without_the_server(owner, settings, code, tmp_path, monkeypatch, capsys):
    add(owner, "a.txt", b"one")
    add(owner, "A.txt", b"two")
    target = tmp_path / "backup"
    assert cli.backup(settings, target) == 0
    monkeypatch.setattr(cli, "ask_secret", lambda _: SECRET)
    assert cli.open_vault(target / "vault", tmp_path / "out", False) == 0
    files = {p.name: p.read_bytes() for p in (tmp_path / "out").iterdir()}
    assert sorted(files.values()) == [b"one", b"two"] and len(files) == 2
    monkeypatch.setattr(cli, "ask_secret", lambda _: code)
    assert cli.open_vault(target / "vault", tmp_path / "out", True) == 1  # It exists already.
    assert cli.open_vault(target / "vault", tmp_path / "out2", False) == 1
    assert not (tmp_path / "out2").exists()
    assert cli.open_vault(target / "vault", tmp_path / "out2", True) == 0


def test_the_format_as_documented(tmp_path, monkeypatch):
    """Opens a vault with the standard algorithms only, at the real cost."""
    from base64 import b64decode

    from argon2.low_level import Type, hash_secret_raw

    monkeypatch.setitem(vault.ARGON, "memory_cost", 262_144)
    folder = Folder(tmp_path / "v")
    master, _ = folder.create(SECRET)
    w = Writer(folder, master, "a.txt", "text/plain")
    w.add(b"hello")
    item = w.finish()

    head = json.loads((folder.path / "vault.json").read_text())
    slot = {k: b64decode(v) for k, v in head["password"].items()}
    wrapping = hash_secret_raw(SECRET.encode(), slot["salt"], 3, 262_144, 4, 32, Type.ID)
    key = AESGCM(wrapping).decrypt(slot["nonce"], slot["key"], f"{head['id']}:password".encode())
    data = (folder.path / f"{item.id}.sealed").read_bytes()
    assert data[:8] == b"SXVAULT1"
    about = json.loads(AESGCM(key).decrypt(data[8:20], data[20:4132], data[:8] + item.id.encode()))
    assert (about["name"], about["size"]) == ("a.txt", 5)
    content = AESGCM(b64decode(about["key"])).decrypt(bytes(11) + b"\x01", data[4132:], None)
    assert content == b"hello"


def from_a_phone(folder, monkeypatch, **changes):
    """A vault as the phone writes it: the same, except that it names the cost of a guess."""
    cost = {"time_cost": 2, "memory_cost": 512, "parallelism": 4}
    with monkeypatch.context() as m:
        for k, v in cost.items():
            m.setitem(vault.ARGON, k, v)
        master, code = folder.create(SECRET)
    path = folder.path / "vault.json"
    argon = {"rounds": 2, "memory": 512, "lanes": 4, **changes}
    path.write_text(json.dumps(json.loads(path.read_text()) | {"format": 2, "argon2": argon}))
    return master, code


def test_the_copy_of_a_phone_opens_here(tmp_path, monkeypatch, capsys):
    folder = Folder(tmp_path / "v")
    master, code = from_a_phone(folder, monkeypatch)
    w = Writer(folder, master, "a.txt", "text/plain")
    w.add(b"hello")
    w.finish()
    assert folder.unlock(code.lower(), recovery=True) == master
    copy = tmp_path / "copy.zip"
    with zipfile.ZipFile(copy, "w") as z:
        for p in folder.path.iterdir():
            z.write(p, f"sentinel-phone-vault/{p.name}")
        z.writestr("../../outside.txt", "x")
        z.writestr(f"../{'a' * 32}.sealed.exe", "x")
    monkeypatch.setattr(cli, "ask_secret", lambda _: SECRET)
    assert cli.open_vault(copy, tmp_path / "out", False) == 0
    assert [(p.name, p.read_bytes()) for p in (tmp_path / "out").iterdir()] == [("a.txt", b"hello")]
    assert not (tmp_path / "outside.txt").exists()

    broken = tmp_path / "broken.zip"
    broken.write_bytes(copy.read_bytes()[:-200])
    assert cli.open_vault(broken, tmp_path / "out2", False) == 1
    assert "not a copy of a vault" in capsys.readouterr().err
    # A new password makes it an ordinary vault of this computer.
    folder.change_password(master, "another password here")
    assert json.loads((folder.path / "vault.json").read_text())["format"] == 1
    assert folder.unlock("another password here") == master


@pytest.mark.parametrize(
    "changes",
    [{"memory": 2**31}, {"rounds": 10_000}, {"lanes": 0}, {"memory": 8}, {"memory": "512"}],
)
def test_a_file_cannot_ask_for_all_the_memory(tmp_path, monkeypatch, changes):
    folder = Folder(tmp_path / "v")
    from_a_phone(folder, monkeypatch, **changes)
    with pytest.raises(Damaged):
        folder.unlock(SECRET)
