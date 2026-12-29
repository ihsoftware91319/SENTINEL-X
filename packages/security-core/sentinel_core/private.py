"""Files that only this Windows account, or this user, can read: keys and SQLite databases.

A key is wrapped with DPAPI on Windows, so a copy of the disk is not enough to use it. Elsewhere it
is a file with mode 0600. A database is encrypted page by page with SQLCipher (AES-256 and a MAC for
each page) under such a key.
"""

import ctypes
import os
import secrets
import sys
from contextlib import suppress
from pathlib import Path
from typing import Any

from sqlcipher3 import dbapi2

WINDOWS = sys.platform == "win32"
_WRAPPED = b"SXDPAPI1"
_PLAIN = b"SQLite format 3\0"


class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.POINTER(ctypes.c_char))]


def _dpapi(function: str, data: bytes) -> bytes:
    """Call CryptProtectData or CryptUnprotectData for the current user, without any UI."""
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    buffer = ctypes.create_string_buffer(data, len(data))
    source = _Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    result = _Blob()
    ui_forbidden = 0x1
    call = getattr(crypt32, function)
    if not call(ctypes.byref(source), None, None, None, None, ui_forbidden, ctypes.byref(result)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        kernel32.LocalFree(result.data)


def protect(data: bytes) -> bytes:
    return _dpapi("CryptProtectData", data) if WINDOWS else data


def unprotect(data: bytes) -> bytes:
    return _dpapi("CryptUnprotectData", data) if WINDOWS else data


# --- Keys ---------------------------------------------------------------------------------------


class KeyLocked(ValueError):
    """The key is there, but this Windows account cannot open it."""


def _stored(key: bytes) -> bytes:
    return _WRAPPED + protect(key) if WINDOWS else key


def load_or_create_key(path: Path) -> bytes:
    """32 random bytes, the same ones each time. A key from before wrapping is wrapped now."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    except FileExistsError:
        pass
    else:
        key = secrets.token_bytes(32)
        with os.fdopen(fd, "wb") as f:
            f.write(_stored(key))
        return key
    data = path.read_bytes()
    if data.startswith(_WRAPPED):
        try:
            key = unprotect(data[len(_WRAPPED) :])
        except (OSError, AttributeError) as exc:
            raise KeyLocked(
                f"Windows cannot open {path.name}. It belongs to another Windows account, or "
                "somebody reset the password of this one instead of changing it."
            ) from exc
    else:
        key = data
    if len(key) != 32:
        raise ValueError(f"{path.name} is corrupt: expected a key of 32 bytes")
    if WINDOWS and data == key:
        new = path.with_name(f"{path.name}.new")
        new.write_bytes(_stored(key))
        os.replace(new, path)
    return key


# --- Databases ----------------------------------------------------------------------------------


def is_plain(path: Path) -> bool:
    """Whether this is a database that anybody with the file can read."""
    try:
        with path.open("rb") as f:
            return f.read(len(_PLAIN)) == _PLAIN
    except FileNotFoundError:
        return False


def connect(path: Path, key: bytes, **options: Any) -> dbapi2.Connection:
    """Open a database, encrypted unless it still is a plain one from an earlier version."""
    db = dbapi2.connect(str(path), **options)
    if not is_plain(path):
        # Not a value of a statement, because SQLite allows none here. It holds only hex digits.
        db.execute(f"PRAGMA key = \"x'{key.hex()}'\"")
    return db


def _tables(db: dbapi2.Connection, schema: str) -> dict[str, int]:
    names = [
        r[0]
        for r in db.execute(f"SELECT name FROM {schema}.sqlite_master WHERE type = 'table'")  # noqa: S608
    ]
    return {
        n: db.execute(f'SELECT count(*) FROM {schema}."{n}"').fetchone()[0]  # noqa: S608
        for n in names
    }


def encrypt(path: Path, key: bytes) -> bool:
    """Encrypt a plain database where it is. False when there was nothing to do.

    The plain file is replaced only after the copy was read back in full. Raises when that is not
    possible now, for example because another program has it open. Then nothing has changed.
    """
    if not is_plain(path):
        return False
    new = path.with_name(f"{path.name}.encrypting")
    with suppress(FileNotFoundError):
        new.unlink()
    db = dbapi2.connect(str(path), timeout=5, isolation_level=None)
    try:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        db.execute("ATTACH ? AS sealed KEY ?", (str(new), f"x'{key.hex()}'"))
        db.execute("BEGIN EXCLUSIVE")  # Nobody may add something that the copy would miss.
        db.execute("SELECT sqlcipher_export('sealed')").fetchall()
        db.execute(f"PRAGMA sealed.user_version = {int(version)}")
        same = _tables(db, "main") == _tables(db, "sealed")
        db.execute("COMMIT")
        whole = db.execute("PRAGMA sealed.integrity_check").fetchall() == [("ok",)]
        db.execute("DETACH sealed")
        # Moves what waits in the write-ahead log into the file and removes the log.
        db.execute("PRAGMA journal_mode = DELETE")
    except dbapi2.Error:
        db.close()
        with suppress(OSError):
            new.unlink()
        raise
    db.close()
    if not (same and whole):
        new.unlink()
        raise dbapi2.DatabaseError("the encrypted copy did not match")
    if os.name == "posix":
        new.chmod(0o600)
    try:
        os.replace(new, path)
    except OSError:
        with suppress(OSError):
            new.unlink()
        raise
    return True
