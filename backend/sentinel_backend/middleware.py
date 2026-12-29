"""Body size limit and security headers, as plain ASGI so WebSockets pass through untouched."""

from collections.abc import Callable, Collection
from typing import Any

from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .errors import body


class BodyLimit:
    def __init__(
        self, app: ASGIApp, max_bytes: int, streamed: Collection[tuple[str, str]] = ()
    ) -> None:
        """`streamed` are the endpoints that read a large body piece by piece and limit it."""
        self.app, self.max_bytes, self.streamed = app, max_bytes, streamed

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or (scope["method"], scope["path"]) in self.streamed:
            return await self.app(scope, receive, send)
        chunks: list[Message] = []
        size, more = 0, True
        # Buffer up front: the cap is small, and rejecting mid-handler would be swallowed.
        while more:
            message = await receive()
            chunks.append(message)
            size += len(message.get("body", b""))
            if size > self.max_bytes:
                response = JSONResponse(body("too_large", "Request body is too large."), 413)
                return await response(scope, receive, send)
            more = message["type"] == "http.request" and message.get("more_body", False)

        async def replay() -> Message:
            return chunks.pop(0) if chunks else await receive()

        await self.app(scope, replay, send)


class AgentsOnly:
    """The door for phones. The dashboard and the owner's sign-in do not exist behind it."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["path"].startswith("/api/v1/agent/"):
            # The app checks the name a browser used. Here every request is signed instead, and this
            # computer's address can change while it runs.
            headers = [(k, v) for k, v in scope["headers"] if k != b"host"]
            scope = {**scope, "headers": [*headers, (b"host", b"127.0.0.1")]}
            return await self.app(scope, receive, send)
        if scope["type"] == "http":
            response = JSONResponse(
                body("not_found", "Only enrolled devices are served here."), 404
            )
            return await response(scope, receive, send)
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})


class SecurityHeaders:
    def __init__(self, app: ASGIApp, csp_for: Callable[[str], str], tls: bool) -> None:
        self.app, self.csp_for, self.tls = app, csp_for, tls

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def wrapped(message: Any) -> None:
            if message["type"] == "http.response.start":
                h = MutableHeaders(scope=message)
                h["X-Content-Type-Options"] = "nosniff"
                h["X-Frame-Options"] = "DENY"
                h["Referrer-Policy"] = "no-referrer"
                h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
                h["Content-Security-Policy"] = self.csp_for(scope["path"])
                if self.tls:
                    h["Strict-Transport-Security"] = "max-age=31536000"
                if scope["path"].startswith("/api/"):
                    h["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, wrapped)
