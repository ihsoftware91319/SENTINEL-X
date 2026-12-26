"""A second, encrypted listener on the home network, so that a phone can reach this computer.

The dashboard stays on 127.0.0.1. Only the signed agent endpoints answer here. The computer can get
another address at any time, or have none yet when it starts, so the door follows its address.
"""

import asyncio
import contextlib
import json
import socket
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI
from sentinel_core.local import ProbeError, powershell

from .config import Settings, home_only
from .middleware import AgentsOnly

LOOK_SECONDS = 10


def home_address() -> str:
    """This computer's address on the network it uses. Nothing is sent to find it out."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.255", 1))
        except OSError:
            raise ValueError("this computer is not connected to a network") from None
        return home_only(s.getsockname()[0])


_NETWORK = r"""
$a = $env:SENTINEL_ARGUMENT | ConvertFrom-Json
$out = $null
$ip = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -eq $a.address } |
  Select-Object -First 1
if ($ip) {
  $n = Get-NetConnectionProfile | Where-Object { $_.InterfaceIndex -eq $ip.InterfaceIndex } |
    Select-Object -First 1
  if ($n) { $out = @{name=[string]$n.Name; category=[string]$n.NetworkCategory} }
}
ConvertTo-Json -Compress $out
"""


def network(address: str) -> dict[str, str] | None:
    """What Windows calls the network of this address, and whether it treats it as public."""
    return powershell(_NETWORK, {"address": address})


class AtHome:
    """Finds the address, but only on a network that is private in Windows or was named as home.

    For a server that starts by itself: nobody then decides that phones may connect in a café.
    """

    # Windows is slow to ask. A new address or a pause, such as sleep, always asks again.
    SURE_SECONDS, UNSURE_SECONDS, PAUSE_SECONDS = 300, 60, 45

    def __init__(self, folder: Path, clock: Callable[[], float] = time.monotonic) -> None:
        self._file, self._clock = folder / "home-networks.json", clock
        self._address: str | None = None
        self._problem: str | None = None
        self._until = self._last = 0.0

    def names(self) -> list[str]:
        try:
            return [str(n) for n in json.loads(self._file.read_text("utf-8"))]
        except (OSError, ValueError, TypeError):
            return []

    def remember(self, name: str) -> None:
        names = dict.fromkeys([*self.names(), name])
        self._file.write_text(json.dumps(list(names)), "utf-8")

    def __call__(self) -> str:
        address, now = home_address(), self._clock()
        slept = now - self._last > self.PAUSE_SECONDS
        self._last = now
        if address != self._address or slept or now >= self._until:
            self._address, self._problem = address, self._judge(address)
            self._until = now + (self.UNSURE_SECONDS if self._problem else self.SURE_SECONDS)
        if self._problem:
            raise ValueError(self._problem)
        return address

    def _judge(self, address: str) -> str | None:
        try:
            found = network(address)
        except ProbeError as exc:
            return f"Windows did not say which network this is ({exc})"
        if not found:
            return "Windows did not say which network this is"
        if found["category"] != "Public" or found["name"] in self.names():
            return None
        return (
            f'Windows treats the network "{found["name"]}" as public. If it is your home, '
            "run there once: bash scripts/icon.sh"
        )


class _Quiet(uvicorn.Server):
    """Leaves Ctrl+C to the main server, which then stops this one."""

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


def _listens(address: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(3)
        return s.connect_ex((address, port)) == 0


class Door:
    """`find` returns the address to use, or raises ValueError with the reason why there is none."""

    def __init__(
        self,
        app: FastAPI,
        settings: Settings,
        find: Callable[[], str],
        certificate: Callable[[], None],
    ) -> None:
        self._app, self._settings, self._find = app, settings, find
        self._certificate = certificate
        self._server: uvicorn.Server | None = None
        self._task: asyncio.Task[Any] | None = None
        # What the dashboard shows. Exactly one of them is set after the first look.
        self.address: str | None = None
        self.problem: str | None = None

    async def keep(self) -> None:
        """Runs until it is cancelled."""
        try:
            while True:
                await self.look()
                await asyncio.sleep(LOOK_SECONDS)
        finally:
            await self.close()

    async def look(self) -> None:
        """Open, move or close the door, whichever fits the address of this moment."""
        before = self.address, self.problem
        try:
            wanted, problem = await asyncio.to_thread(self._find), None
        except ValueError as exc:
            wanted, problem = None, str(exc)
        port = self._settings.phone_port
        if self.address and (
            wanted != self.address
            # The listener can die with the Wi-Fi although the same address comes back.
            or (self._task and self._task.done())
            or not await asyncio.to_thread(_listens, self.address, port)
        ):
            await self.close()
        if wanted and not self.address:
            try:
                self._open(wanted)
            except OSError as exc:
                problem = str(exc)
        self.problem = problem
        if (self.address, self.problem) == before:
            return
        if self.address:
            print(f"\n  Phones on your home network: {self.address}:{port}\n", flush=True)
        else:
            print(f"Phones cannot connect: {problem}. Everything else works.", file=sys.stderr)

    def _open(self, address: str) -> None:
        self._certificate()
        # Loads the certificate now, so that a damaged one is noticed here.
        config = uvicorn.Config(
            AgentsOnly(self._app),
            proxy_headers=False,
            server_header=False,
            lifespan="off",
            ws="none",
            log_config=None,
            access_log=False,
            ssl_certfile=self._settings.phone_cert,
            ssl_keyfile=self._settings.phone_key,
            timeout_graceful_shutdown=3,
        )
        config.load()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if sys.platform != "win32":
                # On Windows this option would let another program share the port.
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((address, self._settings.phone_port))
            sock.listen(128)  # At once, so the next look finds it open.
        except OSError:
            sock.close()
            raise
        self._server = _Quiet(config)
        self._task = asyncio.create_task(self._server.serve(sockets=[sock]))
        self.address = address

    async def close(self) -> None:
        self.address = None
        if self._server and self._task:
            self._server.should_exit = True
            # Ctrl+C arrives here as a cancellation. Then there is no need to wait.
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.wait({self._task}, timeout=5)
        self._server = self._task = None
