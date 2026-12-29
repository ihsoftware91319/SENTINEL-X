"""The encrypted vault: a folder of encrypted files that needs nothing but a password or a code.

    vault.json      the master key, encrypted twice: with the password, and with the recovery code
    <id>.sealed     one file: magic, sealed description (name, type, size, own key), sealed content

Every file describes itself, so there is no list whose loss would take all files with it, and a copy
of the folder is a complete vault. The master key exists only in memory, while the vault is open.

Nothing here knows about HTTP or the database, because `sentinel-backend open-vault` must be able to
open a copy without either.
"""

import base64
import contextlib
import json
import os
import re
import secrets
import shutil
import threading
import time
import unicodedata
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"SXVAULT1"
CHUNK = 1024 * 1024
NONCE, TAG = 12, 16
# Always the same size, so that the size of a file does not tell how long its name is.
DESCRIPTION = 4096
HEADER = len(MAGIC) + NONCE + DESCRIPTION + TAG
MAX_FILE = 2 * 1024**3
IDLE_SECONDS = 600

# Part of format 1: another value cannot open vaults made with this one.
ARGON = {"time_cost": 3, "memory_cost": 256 * 1024, "parallelism": 4}
# Format 2 comes from the phone, which has less memory, and names its own values. A damaged or
# made-up file must not be able to ask for all the memory of this computer.
_MOST = {"time_cost": 16, "memory_cost": 1024 * 1024, "parallelism": 16}
_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_ID = re.compile(r"[0-9a-f]{32}")
# What Windows does not allow in a name, and characters that are invisible or turn the text around.
_FORBIDDEN = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]')
_DEVICE = re.compile(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\.|$)")


now = time.monotonic


class VaultError(Exception):
    """Something the owner should read."""


class Missing(VaultError):
    pass


class Locked(VaultError):
    pass


class WrongSecret(VaultError):
    pass


class Damaged(VaultError):
    pass


class TooLarge(VaultError):
    pass


def new_recovery_code() -> str:
    """160 bits, in groups that can be copied by hand."""
    raw = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(32))
    return "-".join(raw[i : i + 4] for i in range(0, 32, 4))


def _clean_code(code: str) -> str:
    cleaned = re.sub(r"[\s-]", "", code.upper())
    return cleaned.replace("O", "0").replace("I", "1").replace("L", "1")


def safe_name(name: str) -> str:
    """A name that can be saved on Windows, Linux and a phone, and says what it looks like."""
    name = _FORBIDDEN.sub("_", unicodedata.normalize("NFC", name)).strip().rstrip(". ")
    if len(name) > 200:
        stem, dot, end = name.rpartition(".")
        keep = dot + end if stem and len(end) <= 20 else ""
        name = name[: 200 - len(keep)] + keep
    # Lone surrogates cannot be written as text.
    name = name.encode("utf-8", "replace").decode()
    return f"_{name}" if not name or _DEVICE.match(name) else name


def _stretch(secret: str, salt: bytes, argon: dict[str, int] = ARGON) -> bytes:
    return hash_secret_raw(secret.encode(), salt, hash_len=32, type=Type.ID, **argon)


def _argon(head: dict[str, Any]) -> dict[str, int]:
    if head["format"] == 1:
        return ARGON
    given = head["argon2"]
    argon = {
        "time_cost": given["rounds"], "memory_cost": given["memory"], "parallelism": given["lanes"],
    }  # fmt: skip
    if any(type(argon[k]) is not int or not 1 <= argon[k] <= most for k, most in _MOST.items()):
        raise ValueError
    if argon["memory_cost"] < 8 * argon["parallelism"]:
        raise ValueError
    return argon


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _wrap(master: bytes, secret: str, about: str) -> dict[str, str]:
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(NONCE)
    sealed = AESGCM(_stretch(secret, salt)).encrypt(nonce, master, about.encode())
    return {"salt": _b64(salt), "nonce": _b64(nonce), "key": _b64(sealed)}


def _unwrap(slot: dict[str, str], secret: str, about: str, argon: dict[str, int]) -> bytes | None:
    salt, nonce, sealed = (
        base64.b64decode(slot[k], validate=True) for k in ("salt", "nonce", "key")
    )
    try:
        return AESGCM(_stretch(secret, salt, argon)).decrypt(nonce, sealed, about.encode())
    except InvalidTag:
        return None


def _nonce(number: int, last: bool) -> bytes:
    """Each file has its own key, so counting is safe. The mark at the end shows a cut file."""
    return number.to_bytes(NONCE - 1, "big") + bytes([last])


def _stored_size(size: int) -> int:
    chunks = max(1, -(-size // CHUNK))
    return HEADER + size + chunks * TAG


def _persist(f: BinaryIO) -> None:
    f.flush()
    os.fsync(f.fileno())


@dataclass(frozen=True)
class Item:
    id: str
    name: str | None  # None when the description cannot be read.
    size: int | None
    type: str | None
    added_at: datetime | None
    damaged: bool
    key: bytes = field(default=b"", repr=False)


class Folder:
    """The files on the disk. Without a master key it can only be created or opened."""

    def __init__(self, path: Path) -> None:
        self.path = path

    @property
    def exists(self) -> bool:
        """Also when only files are left, so that no new vault is ever made on top of them."""
        return (self.path / "vault.json").is_file() or any(self.path.glob("*.sealed"))

    def _head(self) -> dict[str, Any]:
        try:
            head = json.loads((self.path / "vault.json").read_text("utf-8"))
            if head["format"] not in (1, 2):
                raise Damaged("This vault was made by a newer version of SENTINEL X.")
            return head
        except FileNotFoundError:
            if self.exists:
                raise Damaged("vault.json is gone. Use the one from a copy of the vault.") from None
            raise Missing("There is no vault here.") from None
        except (ValueError, KeyError, TypeError):
            raise Damaged("vault.json is damaged. Use the one from a copy of the vault.") from None

    def _write_head(self, vault_id: str, master: bytes, password: str) -> str:
        code = new_recovery_code()
        text = unicodedata.normalize("NFKC", password)
        head = {
            "format": 1, "id": vault_id,
            "password": _wrap(master, text, f"{vault_id}:password"),
            "recovery": _wrap(master, _clean_code(code), f"{vault_id}:recovery"),
        }  # fmt: skip
        part = self.path / "vault.json.part"
        with _private(part) as f:
            f.write(json.dumps(head, indent=1).encode())
            _persist(f)
        os.replace(part, self.path / "vault.json")
        return code

    def create(self, password: str) -> tuple[bytes, str]:
        """Returns the master key and the recovery code."""
        if self.exists:
            raise VaultError("There is already a vault.")
        self.path.mkdir(parents=True, exist_ok=True, mode=0o700)
        master = secrets.token_bytes(32)
        return master, self._write_head(secrets.token_hex(16), master, password)

    def unlock(self, secret: str, recovery: bool = False) -> bytes:
        head = self._head()
        slot = "recovery" if recovery else "password"
        text = _clean_code(secret) if recovery else unicodedata.normalize("NFKC", secret)
        try:
            master = _unwrap(head[slot], text, f"{head['id']}:{slot}", _argon(head))
        except (ValueError, KeyError, TypeError):
            raise Damaged("vault.json is damaged. Use the one from a copy of the vault.") from None
        if master is None:
            word = "recovery code" if recovery else "vault password"
            raise WrongSecret(f"That {word} is not correct.")
        return master

    def change_password(self, master: bytes, password: str) -> str:
        """Returns a new recovery code. The old password and the old code stop working here."""
        return self._write_head(self._head()["id"], master, password)

    def clear_leftovers(self) -> None:
        """Files that were being added when the server stopped."""
        for part in self.path.glob("*.part"):
            with contextlib.suppress(OSError):
                part.unlink()

    def _file(self, file_id: str) -> Path:
        if not _ID.fullmatch(file_id):
            raise Missing("That file is not in the vault.")
        return self.path / f"{file_id}.sealed"

    def describe(self, master: bytes, file_id: str) -> Item:
        path = self._file(file_id)
        try:
            with path.open("rb") as f:
                head, stored = f.read(HEADER), os.fstat(f.fileno()).st_size
        except FileNotFoundError:
            raise Missing("That file is not in the vault.") from None
        except OSError:
            return Item(file_id, None, None, None, None, damaged=True)
        nonce, sealed = head[len(MAGIC) :][:NONCE], head[len(MAGIC) + NONCE :]
        try:
            if head[: len(MAGIC)] != MAGIC:
                raise ValueError
            d = json.loads(AESGCM(master).decrypt(nonce, sealed, MAGIC + file_id.encode()))
        except (InvalidTag, ValueError):
            return Item(file_id, None, None, None, None, damaged=True)
        return Item(
            file_id, d["name"], d["size"], d["type"], datetime.fromisoformat(d["added_at"]),
            damaged=stored != _stored_size(d["size"]), key=base64.b64decode(d["key"]),
        )  # fmt: skip

    def items(self, master: bytes) -> list[Item]:
        found = []
        for path in self.path.glob("*.sealed"):
            with contextlib.suppress(Missing):  # Deleted meanwhile, or not one of ours.
                found.append(self.describe(master, path.stem))
        return sorted(found, key=lambda i: (i.name is None, (i.name or "").casefold(), i.id))

    def read(self, item: Item) -> Iterator[bytes]:
        """The content, piece by piece. Each piece is checked before it is handed out."""
        if item.damaged or item.size is None:
            raise Damaged("This file is damaged and cannot be decrypted.")
        chunks = max(1, -(-item.size // CHUNK))
        cipher = AESGCM(item.key)
        with self._file(item.id).open("rb") as f:
            f.seek(HEADER)
            for n in range(chunks):
                try:
                    yield cipher.decrypt(_nonce(n, n == chunks - 1), f.read(CHUNK + TAG), None)
                except (InvalidTag, ValueError):
                    raise Damaged("This file is damaged and cannot be decrypted.") from None

    def delete(self, file_id: str) -> None:
        try:
            self._file(file_id).unlink()
        except FileNotFoundError:
            raise Missing("That file is not in the vault.") from None

    def copy_to(self, target: Path) -> int:
        """A copy while the vault is in use. Finished files never change, so this is safe."""
        target.mkdir(mode=0o700)
        count = 0
        for path in [self.path / "vault.json", *self.path.glob("*.sealed")]:
            with contextlib.suppress(FileNotFoundError):
                shutil.copyfile(path, target / path.name)
                count += path.suffix == ".sealed"
        return count


def _private(path: Path) -> BinaryIO:
    flags = os.O_RDWR | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    return os.fdopen(os.open(path, flags, 0o600), "w+b")


class Writer:
    """Encrypts a file while it arrives. It appears in the vault only once it is complete."""

    def __init__(self, folder: Folder, master: bytes, name: str, kind: str) -> None:
        self._folder, self._master = folder, master
        self._name, self._kind = safe_name(name), kind
        self.id = secrets.token_hex(16)
        self._key = secrets.token_bytes(32)
        self._cipher = AESGCM(self._key)
        self._waiting, self._count, self._size = bytearray(), 0, 0
        self._part = folder.path / f"{self.id}.part"
        self._file = _private(self._part)
        self._file.write(bytes(HEADER))

    def _seal(self, piece: bytes, last: bool) -> None:
        self._file.write(self._cipher.encrypt(_nonce(self._count, last), piece, None))
        self._count += 1

    def add(self, data: bytes) -> None:
        self._size += len(data)
        if self._size > MAX_FILE:
            raise TooLarge("This file is larger than 2 GB.")
        self._waiting += data
        # One piece always waits, because the last one is marked.
        while len(self._waiting) > CHUNK:
            self._seal(bytes(self._waiting[:CHUNK]), last=False)
            del self._waiting[:CHUNK]

    def finish(self) -> Item:
        self._seal(bytes(self._waiting), last=True)
        text = json.dumps(
            {
                "name": self._name, "type": self._kind[:100], "size": self._size,
                "added_at": datetime.now(UTC).isoformat(timespec="seconds"),
                "key": _b64(self._key),
            },
            ensure_ascii=False,
        ).encode()  # fmt: skip
        nonce, about = secrets.token_bytes(NONCE), MAGIC + self.id.encode()
        self._file.seek(0)
        self._file.write(
            MAGIC + nonce + AESGCM(self._master).encrypt(nonce, text.ljust(DESCRIPTION), about)
        )
        _persist(self._file)
        self._file.close()
        os.replace(self._part, self._folder.path / f"{self.id}.sealed")
        return self._folder.describe(self._master, self.id)

    def discard(self) -> None:
        """Does nothing after `finish`."""
        self._file.close()
        with contextlib.suppress(OSError):
            self._part.unlink()


class Vault:
    """The vault of a running server: open for one session, and only for a while."""

    def __init__(self, path: Path) -> None:
        self.folder = Folder(path)
        self.folder.clear_leftovers()
        self._lock = threading.Lock()
        # Held while vault.json is written, so that two requests cannot make two vaults at once.
        self.changing = threading.Lock()
        self._master: bytes | None = None
        self._session: str | None = None
        self._used = 0.0

    def open(self, master: bytes, session: str) -> None:
        with self._lock:
            self._master, self._session, self._used = master, session, now()

    def lock(self, session: str | None = None) -> bool:
        """Forget the key. With a session, only if it was that session that opened the vault."""
        with self._lock:
            if self._master is None or session not in (None, self._session):
                return False
            self._master = self._session = None
            return True

    def lock_if_idle(self) -> bool:
        return self.seconds_left() <= 0 and self.lock()

    def seconds_left(self) -> float:
        return IDLE_SECONDS - (now() - self._used)

    def key(self, session: str, use: bool = True) -> bytes:
        """Looking at the list does not count as use, or an open page would keep the vault open."""
        with self._lock:
            if self._master is None or self._session != session or self.seconds_left() <= 0:
                raise Locked("The vault is locked.")
            if use:
                self._used = now()
            return self._master

    def touch(self) -> None:
        """A long transfer is still going on."""
        with self._lock:
            self._used = now()

    def set_aside(self) -> Path:
        """Make room for a new vault. Nothing is deleted."""
        self.lock()
        for n in range(1, 1000):
            target = self.folder.path.with_name(f"{self.folder.path.name}-old-{n}")
            if not target.exists():
                self.folder.path.rename(target)
                return target
        raise VaultError("There are too many old vaults in the data folder.")


def unpack(copy: Path, target: Path) -> Folder:
    """The copy that a phone saves is one file. Everything in it stays encrypted here."""
    try:
        with zipfile.ZipFile(copy) as z:
            for entry in z.infolist():
                name = entry.filename.rpartition("/")[2]
                stem, dot, end = name.partition(".")
                # Only what belongs to a vault, so no name can lead out of the folder.
                if name == "vault.json" or (dot and end == "sealed" and _ID.fullmatch(stem)):
                    with z.open(entry) as f, _private(target / name) as out:
                        shutil.copyfileobj(f, out, CHUNK)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError):
        raise Damaged("This file is not a copy of a vault, or it is incomplete.") from None
    return Folder(target)


def export(folder: Folder, master: bytes, target: Path) -> tuple[int, list[str]]:
    """Write every file decrypted into a new folder. Returns the count and what was damaged."""
    target.mkdir(parents=True, mode=0o700)
    done, damaged, taken = 0, [], set()
    for item in folder.items(master):
        if item.damaged or item.name is None:
            damaged.append(item.name or item.id)
            continue
        wanted = safe_name(item.name)
        stem, end = os.path.splitext(wanted)
        name, n = wanted, 1
        while name.casefold() in taken:
            n += 1
            name = f"{stem} ({n}){end}"
        taken.add(name.casefold())
        try:
            with _private(target / name) as f:
                for piece in folder.read(item):
                    f.write(piece)
            done += 1
        except Damaged:
            (target / name).unlink()
            damaged.append(item.name)
    return done, damaged
