"""A second, encrypted listener on the home network, so that a phone can reach this computer.

The dashboard stays on 127.0.0.1. Only the signed agent endpoints answer here.
"""

import asyncio
import contextlib
import socket
import sys
from collections.abc import Iterator

import uvicorn
from fastapi import FastAPI

from .config import Settings
from .middleware import AgentsOnly


def home_address() -> str:
    """This computer's address on the network it uses. Nothing is sent to find it out."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.255", 1))
        except OSError:
            raise ValueError("this computer is not connected to a network") from None
        return s.getsockname()[0]


class _Quiet(uvicorn.Server):
    """Leaves Ctrl+C to the main server, which then stops this one."""

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


def open_door(app: FastAPI, settings: Settings) -> tuple[uvicorn.Server, socket.socket]:
    """Raises OSError when the address or port cannot be used."""
    # Loads the certificate now, so that a damaged one is noticed here.
    config = uvicorn.Config(
        AgentsOnly(app),
        proxy_headers=False,
        server_header=False,
        lifespan="off",
        ws="none",
        ssl_certfile=settings.phone_cert,
        ssl_keyfile=settings.phone_key,
        timeout_graceful_shutdown=3,
    )
    config.load()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if sys.platform != "win32":
            # On Windows this option would let another program share the port.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((settings.phone_host, settings.phone_port))
    except OSError:
        sock.close()
        raise
    return _Quiet(config), sock


def run(main: uvicorn.Server, door: uvicorn.Server, sock: socket.socket) -> None:
    async def both() -> None:
        second = asyncio.create_task(door.serve(sockets=[sock]))
        try:
            await main.serve()
        finally:
            door.should_exit = True
            # Ctrl+C arrives here as a cancellation. Then there is no need to wait.
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.wait({second}, timeout=5)

    with asyncio.Runner(loop_factory=main.config.get_loop_factory()) as runner:
        runner.run(both())
