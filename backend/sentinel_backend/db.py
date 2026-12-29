"""Engine, sessions and migrations."""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config
from sentinel_core import private
from sqlalchemy import Engine, create_engine, event, make_url
from sqlalchemy.orm import Session, sessionmaker


def sqlite_file(url: str) -> Path | None:
    """The file behind an address. None for a database in memory or on a server."""
    parsed = make_url(url)
    named = parsed.get_backend_name() == "sqlite" and parsed.database not in (None, "", ":memory:")
    return Path(parsed.database or "") if named else None


def make_engine(url: str, key: bytes | None = None) -> Engine:
    path = sqlite_file(url)
    if key and path:
        # The same address, opened by SQLCipher. Each thread takes a connection from the pool.
        engine = create_engine(
            url, module=private.dbapi2,
            creator=lambda: private.connect(path, key, check_same_thread=False),
        )  # fmt: skip
    else:
        engine = create_engine(url)
    if engine.dialect.name == "sqlite":

        @event.listens_for(engine, "connect")
        def _pragmas(dbapi_conn, _record):  # type: ignore[no-untyped-def]
            # Take transaction control away from pysqlite so _begin below is authoritative.
            dbapi_conn.isolation_level = None
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA busy_timeout=10000")
            cur.execute("PRAGMA synchronous=FULL")
            cur.close()

        @event.listens_for(engine, "begin")
        def _begin(conn):  # type: ignore[no-untyped-def]
            # Writers lock up front: a read that later upgrades to a write can fail with
            # SQLITE_BUSY no matter how long the timeout is.
            read_only = conn.get_execution_options().get("sentinel_read_only", False)
            conn.exec_driver_sql("BEGIN" if read_only else "BEGIN IMMEDIATE")

    return engine


class Database:
    def __init__(self, url: str, key: bytes | None = None) -> None:
        """With a key, a SQLite file is encrypted, unless it still is a plain one."""
        self.file = sqlite_file(url) if key else None
        self.engine = make_engine(url, key)
        self._write = sessionmaker(self.engine, expire_on_commit=False)
        self._read = sessionmaker(
            self.engine.execution_options(sentinel_read_only=True), expire_on_commit=False
        )

    @property
    def encrypted(self) -> bool:
        return self.file is not None and not private.is_plain(self.file)

    @contextmanager
    def write(self) -> Iterator[Session]:
        """Commit on success, roll back on any exception."""
        with self._write.begin() as session:
            yield session

    @contextmanager
    def read(self) -> Iterator[Session]:
        with self._read() as session:
            yield session

    def migrate(self) -> None:
        cfg = Config()
        cfg.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
        with self.engine.begin() as conn:
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "head")

    def dispose(self) -> None:
        self.engine.dispose()
