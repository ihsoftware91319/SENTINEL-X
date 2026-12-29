"""How fast SENTINEL X answers with a full database, and whether its memory grows. About a minute.

Run: .venv/Scripts/python scripts/measure.py (on Linux .venv/bin/python). It uses a new temporary folder with
made-up records and never touches your own. The numbers are for this computer only.
"""

import gc
import itertools
import logging
import statistics
import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path

import psutil
from fastapi.testclient import TestClient
from sqlalchemy import insert

sys.path.insert(0, str(Path(__file__).parents[1] / "backend" / "tests"))
from conftest import API, BASE, CSRF, PASSWORD, FakeDevice
from sentinel_backend.app import create_app
from sentinel_backend.config import Settings
from sentinel_backend.models import (
    ConnectionSpan,
    DeviceChange,
    DeviceHeartbeat,
    SecurityEvent,
)  # fmt: skip
from sentinel_backend.security import utcnow
from sentinel_backend.services import audit

DAYS, BEATS, CHANGES, EVENTS, SPANS, AUDITS, REPORTS = (
    90,
    20_000,
    15_000,
    3_000,
    30_000,
    5_000,
    1_500,
)
REAL = "REAL_OBSERVATION"


def fill(state, devices):
    now = utcnow()

    def at(n, of, days=DAYS):
        return now - timedelta(days=days) * (1 - n / of)

    with state.db.write() as db:
        for d in devices:
            db.execute(insert(DeviceHeartbeat), [
                {"device_id": d, "received_at": at(n, BEATS, 7), "evidence": REAL, "cpu_percent": n % 100,
                 "memory_percent": 50, "net_sent_bytes": n * 1000, "net_recv_bytes": n * 9000, "uptime_seconds": n * 30}
                for n in range(BEATS)
            ])  # fmt: skip
            db.execute(insert(DeviceChange), [
                {"device_id": d, "kind": "software", "since": at(n, CHANGES), "at": at(n + 1, CHANGES),
                 "evidence": REAL, "change": "changed", "name": f"Program {n % 400}",
                 "before": {"key": str(n), "version": "1"}, "after": {"key": str(n), "version": "2"}}
                for n in range(CHANGES)
            ])  # fmt: skip
            db.execute(insert(SecurityEvent), [
                {"device_id": d, "fingerprint": f"{n:064}", "rule": "startup.unsigned", "level": "unusual",
                 "evidence": "INFERRED", "title": f"Made-up finding {n}", "reason": "Made up.", "action": "Nothing.",
                 "facts": [{"label": "File", "value": f"C:\\made\\up{n}.exe"}], "seen": [],
                 "subjects": [f"file:{n}"], "first_at": at(n, EVENTS), "last_at": at(n, EVENTS),
                 "noticed_at": at(n, EVENTS), "state": "open" if n % 100 == 0 else "resolved"}
                for n in range(EVENTS)
            ])  # fmt: skip
            db.execute(insert(ConnectionSpan), [
                {"device_id": d, "program": f"program{n % 60}.exe", "address": f"198.51.100.{n % 250}",
                 "first_at": at(n, SPANS, 3), "last_at": at(n + 1, SPANS, 3)}
                for n in range(SPANS)
            ])  # fmt: skip
        for n in range(AUDITS):
            audit.record(db, state.key, audit.SYSTEM, "test", detail={"n": n})


def main():
    logging.disable(logging.INFO)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        app = create_app(
            Settings(data_dir=Path(folder), dashboard_dir=Path(folder) / "none")
        )
        with TestClient(
            app, base_url=BASE, headers=CSRF, client=("127.0.0.1", 50000)
        ) as http:
            state = app.state.sentinel
            owner = {
                "username": "owner",
                "password": PASSWORD,
                "setup_token": state.setup_token,
            }
            http.post(f"{API}/auth/setup", json=owner).raise_for_status()
            http.post(
                f"{API}/auth/login", json={"username": "owner", "password": PASSWORD}
            ).raise_for_status()
            devices = []
            for _ in range(2):
                code = http.post(f"{API}/enrollment/codes").json()["code"]
                devices.append(FakeDevice(http))
                devices[-1].enroll(code).raise_for_status()
            fill(state, [d.id for d in devices])
            size = sum(f.stat().st_size for f in Path(folder).rglob("*") if f.is_file())
            print(f"{size / 1e6:.0f} MB of made-up records: {DAYS} days, 2 computers\n")

            first, now = f"/devices/{devices[0].id}", utcnow()
            span = {
                "start": (now - timedelta(days=30)).isoformat(),
                "end": now.isoformat(),
            }
            for name, method, path, more in [
                ("Devices", "GET", "/devices", {}), ("Open findings", "GET", "/events", {}),
                ("Protection state", "GET", "/detection", {}), ("Notices", "GET", "/notices", {}),
                ("One day of readings", "GET", f"{first}/heartbeats?minutes=1440", {}),
                ("Data used", "GET", f"{first}/traffic", {}), ("Changes", "GET", f"{first}/changes", {}),
                ("Connections of 3 days", "GET", f"{first}/connection-history", {}),
                ("Timeline of 30 days", "GET", "/timeline", {"params": span}),
                ("Search in everything", "POST", "/search", {"json": {"text": "program 77"}}),
                ("Check of the audit log", "GET", "/audit/verify", {}), ("Diagnostics", "GET", "/diagnostics", {}),
            ]:  # fmt: skip
                took = []
                for _ in range(5):
                    start = time.perf_counter()
                    answer = http.request(method, f"{API}{path}", **more)
                    took.append((time.perf_counter() - start) * 1000)
                    if answer.status_code != 200:
                        sys.exit(f"{name}: {answer.status_code} {answer.text[:300]}")
                print(
                    f"{name:26}{statistics.median(took):8.0f} ms   slowest {max(took):6.0f} ms"
                )

            me = psutil.Process()
            sizes = []
            start = time.perf_counter()
            for n in range(REPORTS * 2):
                if n % REPORTS == 0:
                    gc.collect()
                    sizes.append(me.memory_info().rss)
                sent = devices[n % 2].send(
                    "POST", "heartbeat", {"cpu_percent": n % 100}
                )
                if sent.status_code not in (200, 204):
                    sys.exit(f"Report: {sent.status_code} {sent.text[:300]}")
            took = time.perf_counter() - start
            gc.collect()
            sizes.append(me.memory_info().rss)
            print(
                f"\n{REPORTS * 2} reports in {took:.0f} s, {took / REPORTS / 2 * 1000:.0f} ms each"
            )
            for n, (a, b) in enumerate(itertools.pairwise(sizes)):
                print(f"Memory, half {n + 1}: {a / 1e6:.0f} to {b / 1e6:.0f} MB")


main()
